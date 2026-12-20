//! Direct-to-Edge Solana gRPC Streaming SDK (`pipe-solana-grpc`).
//!
//! Connects directly to public-IP verified Pipe Edge nodes over mutual **PQ TLS 1.3**
//! (`X25519MLKEM768` + `h2`) with **zero sidecars** and **zero `psol_` API key exposure** to
//! untrusted community nodes:
//! - Customer `psol_` key is exchanged strictly with Lattice `POST /v1/solana/stream/session`
//!   for a short-lived Witness-signed `StreamSessionGrant` bound to an ephemeral in-memory
//!   Ed25519 mTLS keypair.
//! - Top-3 nodes are raced on total tip latency (`origin_lag_ms + edge_rtt`), pinning fastest
//!   primary + warm standby (or opt-in active-active dual-stream deduplication).
//! - Every `SignedFrame` and `SlotSummary` is verified against Pipe's origin Ed25519 signature,
//!   and shared feeds enforce strict monotonic `seq_no` censorship detection with instant failover.

pub mod client;
pub mod crypto;
pub mod error;
pub mod proto;
pub mod session;

pub use client::{
    PipeSolanaStreamClient, PipeSolanaStreamConfig, PipeStreamHandle, StreamEvent, StreamStats,
};
pub use crypto::{
    stream_frame_signing_bytes, stream_program_frame_signing_bytes, stream_receipt_signing_message,
    stream_slot_summary_signing_bytes, verify_ed25519_strict, verify_program_frame_node_sig,
    verify_signed_frame_origin_sig, verify_slot_summary_origin_sig, verify_solana_shred_signature,
    EphemeralClientIdentity,
};
pub use error::{Result, StreamError};
pub use proto::{
    DeliveryReceiptMsg, GeyserFilter, PingMsg, PongMsg, ProgramFrame, ProgramLogEvent, SignedFrame,
    SlotSummary, StreamClientMessage, StreamErrorMsg, StreamServerMessage, SubscribeRequest,
    FRAME_FLAG_FILTERED_SUBSET, FRAME_FLAG_LEADER_SIGNED_SHRED, FRAME_FLAG_PROGRAM_EMIT,
    PAYLOAD_KIND_GEYSER_UPDATE, PAYLOAD_KIND_SHRED, PAYLOAD_KIND_TRADER_SIGNAL,
};
pub use session::{
    enroll_stream_session, EdgeNodeCandidate, SessionEnrollmentResponse, StreamSessionGrant,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashSet;

    /// Deterministic golden wire & signing vectors shared across Rust, TypeScript, Go, and Python SDKs.
    #[test]
    fn golden_wire_vectors_and_solana_shred_verification() {
        let origin_key = SigningKey::from_bytes(&[0x11; 32]);
        let origin_pk = hex::encode(origin_key.verifying_key().to_bytes());
        assert_eq!(origin_pk.len(), 64);
        let client_ident = EphemeralClientIdentity::from_seed([0x22; 32]).unwrap();

        // 1. Deterministic SignedFrame signing vector
        let payload =
            br#"{"slot":400123456,"kind":"account","account":"11111111111111111111111111111111"}"#;
        let frame_sign_bytes = stream_frame_signing_bytes(
            "solana-geyser:/geyser.Geyser/Subscribe",
            400_123_456,
            42,
            1_760_000_000_123,
            PAYLOAD_KIND_GEYSER_UPDATE,
            payload,
        );
        let frame_sig = origin_key.sign(&frame_sign_bytes).to_bytes().to_vec();
        let frame = SignedFrame {
            feed_id: "solana-geyser:/geyser.Geyser/Subscribe".into(),
            slot: 400_123_456,
            seq_no: 42,
            origin_ts_ms: 1_760_000_000_123,
            payload_kind: PAYLOAD_KIND_GEYSER_UPDATE,
            payload: payload.to_vec(),
            origin_pubkey: origin_pk.clone(),
            origin_sig: frame_sig,
            flags: FRAME_FLAG_FILTERED_SUBSET,
        };
        let trusted: HashSet<String> = [origin_pk.clone()].into_iter().collect();
        verify_signed_frame_origin_sig(&frame, &trusted).unwrap();

        // Tampered payload MUST be rejected!
        let mut tampered = frame.clone();
        tampered.payload[0] ^= 0xff;
        assert!(verify_signed_frame_origin_sig(&tampered, &trusted).is_err());

        // 2. Deterministic DeliveryReceipt vector
        let receipt = client_ident.sign_delivery_receipt(
            "sess_golden_01",
            &"aa".repeat(32),
            "solana-geyser:/geyser.Geyser/Subscribe",
            42,
            42,
            65_536,
            1_760_000_001_000,
        );
        let r_msg = stream_receipt_signing_message(
            "sess_golden_01",
            &"aa".repeat(32),
            "solana-geyser:/geyser.Geyser/Subscribe",
            42,
            42,
            65_536,
            1_760_000_001_000,
        );
        let pk_bytes: [u8; 32] = hex::decode(client_ident.pubkey_hex())
            .unwrap()
            .try_into()
            .unwrap();
        let sig_bytes: [u8; 64] = receipt.client_sig.clone().try_into().unwrap();
        verify_ed25519_strict(&pk_bytes, &sig_bytes, r_msg.as_bytes()).unwrap();

        // 3. Solana leader shred Ed25519 verification
        let leader = SigningKey::from_bytes(&[0x33; 32]);
        let shred_body = b"SOLANA_SHRED_VARIANT_HEADER_AND_ENTRIES_BYTES";
        let shred_sig = leader.sign(shred_body).to_bytes();
        let mut raw_shred = Vec::with_capacity(64 + shred_body.len());
        raw_shred.extend_from_slice(&shred_sig);
        raw_shred.extend_from_slice(shred_body);
        verify_solana_shred_signature(&raw_shred, &leader.verifying_key().to_bytes()).unwrap();
        raw_shred[70] ^= 0x01;
        assert!(
            verify_solana_shred_signature(&raw_shred, &leader.verifying_key().to_bytes()).is_err()
        );

        // 4. ProgramFrame roundtrip + node_sig verification + tamper rejection
        let node = SigningKey::from_bytes(&[0x44; 32]);
        let node_pk = hex::encode(node.verifying_key().to_bytes());
        let pf_payload = br#"{"swap":"SOL->USDC","amount":123}"#;
        let pf_msg = stream_program_frame_signing_bytes(
            "prog_01",
            &"ab".repeat(32),
            "solana-geyser:/geyser.Geyser/Subscribe",
            400_123_456,
            99,
            12_345,
            1_760_000_002_000,
            pf_payload,
        );
        let pf = ProgramFrame {
            program_id: "prog_01".into(),
            program_sha256: "ab".repeat(32),
            feed_id: "solana-geyser:/geyser.Geyser/Subscribe".into(),
            source_slot: 400_123_456,
            source_seq_no: 99,
            cu_used: 12_345,
            node_ts_ms: 1_760_000_002_000,
            payload: pf_payload.to_vec(),
            node_pubkey: node_pk.clone(),
            node_sig: node.sign(&pf_msg).to_bytes().to_vec(),
        };
        let encoded_pf =
            proto::encode_stream_server_message(&StreamServerMessage::ProgramFrame(pf.clone()));
        let decoded_pf = proto::decode_stream_server_message(&encoded_pf).unwrap();
        assert_eq!(decoded_pf, StreamServerMessage::ProgramFrame(pf.clone()));
        verify_program_frame_node_sig(&pf, &node_pk).unwrap();
        let mut tampered_pf = pf.clone();
        tampered_pf.payload[0] ^= 0x01;
        assert!(verify_program_frame_node_sig(&tampered_pf, &node_pk).is_err());

        // 5. ProgramLogEvent roundtrip
        let pl = ProgramLogEvent {
            program_id: "prog_01".into(),
            source_slot: 400_123_456,
            cu_used: 12_345,
            verdict: 2,
            logs: vec!["matched swap".into()],
            error: String::new(),
        };
        let encoded_pl =
            proto::encode_stream_server_message(&StreamServerMessage::ProgramLog(pl.clone()));
        let decoded_pl = proto::decode_stream_server_message(&encoded_pl).unwrap();
        assert_eq!(decoded_pl, StreamServerMessage::ProgramLog(pl));

        // 4. Proto3 wire roundtrip for Subscribe + Frame
        let sub_wire = proto::encode_stream_client_message(&StreamClientMessage::Subscribe(
            SubscribeRequest::geyser_filtered(GeyserFilter {
                accounts: vec!["11111111111111111111111111111111".into()],
                programs: vec!["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".into()],
                owners: vec![],
                slots: true,
                transactions: true,
                account_updates: true,
                blocks: false,
                include_votes: false,
                include_failed: false,
                commitment: "confirmed".into(),
            }),
        ));
        assert!(!sub_wire.is_empty());

        let srv_wire =
            proto::encode_stream_server_message(&StreamServerMessage::Frame(frame.clone()));
        assert_eq!(
            proto::decode_stream_server_message(&srv_wire).unwrap(),
            StreamServerMessage::Frame(frame.clone())
        );

        // Assert exact golden wire vectors shared byte-for-byte with TypeScript, Go, and Python SDKs.
        let summary_root = [0xab_u8; 32];
        let summary_sign_bytes = stream_slot_summary_signing_bytes(
            "solana-geyser:/geyser.Geyser/Subscribe",
            400_123_456,
            42,
            7,
            &summary_root,
        );
        let summary_sig = origin_key.sign(&summary_sign_bytes).to_bytes();
        let pop_sig = client_ident.sign_pop(1_760_000_000);
        let golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../../sdks/solana-grpc/golden-vectors.json"
        ))
        .unwrap();
        assert_eq!(origin_pk, golden["origin_pubkey"].as_str().unwrap());
        assert_eq!(
            client_ident.pubkey_hex(),
            golden["client_pubkey"].as_str().unwrap()
        );
        assert_eq!(pop_sig, golden["pop_sig_hex"].as_str().unwrap());
        assert_eq!(
            hex::encode(&frame_sign_bytes),
            golden["frame_sign_bytes_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&frame.origin_sig),
            golden["frame_origin_sig_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&summary_sign_bytes),
            golden["summary_sign_bytes_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(summary_sig),
            golden["summary_sig_hex"].as_str().unwrap()
        );
        assert_eq!(r_msg, golden["receipt_sign_msg"].as_str().unwrap());
        assert_eq!(
            hex::encode(&receipt.client_sig),
            golden["receipt_client_sig_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&sub_wire),
            golden["sub_client_msg_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&srv_wire),
            golden["frame_server_msg_hex"].as_str().unwrap()
        );
    }
}
