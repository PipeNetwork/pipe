//! End-to-end integration tests for Privacy Ring routes mounted on `pipe-edge` (port 6882),
//! including real BN254 Groth16 proofs, 3-hop live onion relay, active cover traffic absorption,
//! mock Solana JSON-RPC L1 sync + exit-relayer broadcast, and Yellowstone Geyser `SignedFrame` sync.

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::{EdgeServerHandle, EdgeServerOptions};
use pipe_privacy_ring::{
    encryption::NOTE_MEMO_LEN,
    field::Fr,
    onion::{build_onion_packet, RouteDiversityPolicy},
    proto_wire::{
        decode_grpc_frame, encode_grpc_frame, MerkleRootsResponseProto, NoteSyncRequestProto,
        METHOD_GET_MERKLE_ROOTS, METHOD_SYNC_ENCRYPTED_NOTES,
    },
    prover::{mint_to_asset_fr, ClientProver, OutputSpec, ShieldedKeypair},
    solana_l1::{nullifier_pda, root_buffer_pda, SOLANA_WIRE_MAX_BYTES},
    state::{
        MerkleRootRingBuffer, NullifierMarker, DISCRIMINATOR_NULLIFIER, DISCRIMINATOR_ROOT_BUFFER,
    },
    utxo::{DenominationPolicy, TxContext},
    NOTE_SYNC_BUCKET_SIZE,
};
use pipe_solana_grpc::{SignedFrame, PAYLOAD_KIND_GEYSER_UPDATE};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

fn serialize_root_buffer(buf: &MerkleRootRingBuffer) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + buf.roots.len() * 32);
    out.extend_from_slice(&DISCRIMINATOR_ROOT_BUFFER);
    out.extend_from_slice(&buf.head_index.to_le_bytes());
    out.extend_from_slice(&buf.count.to_le_bytes());
    out.extend_from_slice(&buf._pad);
    for r in &buf.roots {
        out.extend_from_slice(r);
    }
    out
}

async fn start_edge(dir: &std::path::Path, seed_byte: u8) -> EdgeServerHandle {
    let opts = EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        cache_dir: dir.to_path_buf(),
        api_url: "http://127.0.0.1:9".to_string(),
        witness_keys: Vec::new(),
        node_key: Arc::new(SigningKey::from_bytes(&[seed_byte; 32])),
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: Some(8 * 1024 * 1024),
        ram_cache_bytes: 2 * 1024 * 1024,
        initial_policy: None,
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    };
    EdgeServerHandle::start(opts)
        .await
        .expect("start edge server")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_edge_capability_auth_isolation_and_h2c_grpc() {
    let dir = tempfile::tempdir().unwrap();
    let edge = start_edge(dir.path(), 0x11).await;
    let base = format!("http://{}", edge.local_addr());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let cap: Value = client
        .get(format!("{base}/_pipe/privacy/v1/capability"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cap["schema_version"], 1);
    assert_eq!(cap["privacy_ring_enabled"], true);
    assert_eq!(cap["root_history_size"], 1024);
    assert_eq!(cap["note_bucket_size"], 64);
    assert_eq!(cap["envelope_padded_bytes"], 4096);
    assert_eq!(cap["onion_packet_padded_bytes"], 16384);
    assert_eq!(cap["preverifier_elf_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(cap["vk_sha256"].as_str().unwrap().len(), 64);
    assert!(!cap["operator_id"].as_str().unwrap().is_empty());
    assert!(!cap["cpu_hardening"].as_str().unwrap().is_empty());

    let auth_resp = client
        .get(format!("{base}/_pipe/privacy/v1/roots"))
        .header("authorization", "Bearer secret-pipe-token")
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // `/witness?leaf=N` MUST return 410 Gone by default (prevents leaf-index correlation).
    let wit_resp = client
        .get(format!("{base}/_pipe/privacy/v1/witness?leaf=0"))
        .send()
        .await
        .unwrap();
    assert_eq!(wit_resp.status(), reqwest::StatusCode::GONE);

    // Verify hybrid Ed25519 + ML-DSA-65 witness signatures on `/nullifiers?bucket=0`.
    let nfs: Value = client
        .get(format!("{base}/_pipe/privacy/v1/nullifiers?bucket=0"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        nfs["nullifiers"].as_array().unwrap().len(),
        NOTE_SYNC_BUCKET_SIZE
    );
    let nf_ring_id: [u8; 32] = hex::decode(nfs["ring_program_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let nf_head: [u8; 32] = hex::decode(nfs["head_root_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let nf_strs: Vec<&str> = nfs["nullifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let nf_digest = pipe_privacy_ring::encryption::compute_nullifier_bucket_digest(
        &nf_ring_id,
        0,
        nfs["total_nullifiers"].as_u64().unwrap(),
        &nf_head,
        &nf_strs,
    );
    assert_eq!(
        hex::encode(nf_digest),
        nfs["bucket_digest_hex"].as_str().unwrap()
    );
    let nf_msg = pipe_privacy_ring::encryption::nullifier_bucket_sign_message(
        &nf_ring_id,
        0,
        nfs["total_nullifiers"].as_u64().unwrap(),
        &nf_head,
        &nf_digest,
    );
    pipe_pq::mldsa::verify_mldsa65_hex(
        nfs["witness_mldsa65_pubkey"].as_str().unwrap(),
        nfs["witness_mldsa65_sig"].as_str().unwrap(),
        &nf_msg,
    )
    .unwrap();

    let notes: Value = client
        .get(format!("{base}/_pipe/privacy/v1/notes?bucket=0"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        notes["notes"].as_array().unwrap().len(),
        NOTE_SYNC_BUCKET_SIZE
    );
    // Verify witness-signed whole-bucket digest integrity.
    let entries: Vec<pipe_privacy_ring::encryption::NoteBucketDigestEntry<'_>> = notes["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(
            |item| pipe_privacy_ring::encryption::NoteBucketDigestEntry {
                leaf_index: item["leaf_index"].as_u64().unwrap(),
                note_version: item["note_version"].as_u64().unwrap_or(1) as u8,
                commitment_hex: item["commitment_hex"].as_str().unwrap(),
                epk_hex: item["epk_hex"].as_str().unwrap(),
                mlkem_ct_hex: item["mlkem768_ct_hex"].as_str().unwrap_or_default(),
                nonce_hex: item["nonce_hex"].as_str().unwrap(),
                ciphertext_hex: item["ciphertext_hex"].as_str().unwrap(),
            },
        )
        .collect();
    let ring_id: [u8; 32] = hex::decode(notes["ring_program_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let head_root: [u8; 32] = hex::decode(notes["head_root_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let digest = pipe_privacy_ring::encryption::compute_note_bucket_digest(
        &ring_id,
        0,
        notes["total_leaves"].as_u64().unwrap(),
        &head_root,
        &entries,
    );
    assert_eq!(
        hex::encode(digest),
        notes["bucket_digest_hex"].as_str().unwrap()
    );
    let sign_msg = pipe_privacy_ring::encryption::note_bucket_sign_message(
        &ring_id,
        0,
        notes["total_leaves"].as_u64().unwrap(),
        &head_root,
        &digest,
    );
    let wpk: [u8; 32] = hex::decode(notes["witness_ed25519_pubkey"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let wsig: [u8; 64] = hex::decode(notes["witness_ed25519_sig"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&wpk)
        .unwrap()
        .verify(&sign_msg, &Signature::from_bytes(&wsig))
        .unwrap();

    let stream = tokio::net::TcpStream::connect(edge.local_addr())
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let grpc_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("{base}{METHOD_GET_MERKLE_ROOTS}"))
        .header("content-type", "application/grpc")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            encode_grpc_frame(&[]),
        )))
        .unwrap();
    let grpc_roots = sender.send_request(grpc_req).await.unwrap();
    assert_eq!(grpc_roots.status(), http::StatusCode::OK);
    let body = http_body_util::BodyExt::collect(grpc_roots.into_body())
        .await
        .unwrap()
        .to_bytes();
    let decoded = MerkleRootsResponseProto::decode(decode_grpc_frame(&body).unwrap()).unwrap();
    assert_eq!(decoded.root_history.len(), 1);
    assert_eq!(decoded.witness_ed25519_sig.len(), 64);

    let sync_req = NoteSyncRequestProto {
        ring_program_id: vec![0x50; 32],
        bucket_index: 0,
    };
    let grpc_sync_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("{base}{METHOD_SYNC_ENCRYPTED_NOTES}"))
        .header("content-type", "application/grpc")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            encode_grpc_frame(&sync_req.encode()),
        )))
        .unwrap();
    let grpc_sync = sender.send_request(grpc_sync_req).await.unwrap();
    assert_eq!(grpc_sync.status(), http::StatusCode::OK);

    // Validate strict SSRF policy on Solana RPC URLs.
    assert!(pipe_edge::privacy_l1::validate_rpc_url("http://127.0.0.1:8899").is_ok());
    assert!(pipe_edge::privacy_l1::validate_rpc_url("https://api.mainnet-beta.solana.com").is_ok());
    for blocked in [
        "https://10.0.0.1:8899",
        "https://172.16.5.4:8899",
        "https://192.168.1.1:8899",
        "https://100.64.0.10:8899",
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00::1]:8899",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[::ffff:10.0.0.1]/rpc",
    ] {
        assert!(
            pipe_edge::privacy_l1::validate_rpc_url(blocked).is_err(),
            "SSRF policy must block {blocked}"
        );
    }

    // Validate fail-closed Geyser PDA verification for both RootBuffer and NullifierMarker.
    let prog_id = [0x50u8; 32];
    let (expected_root_pda, _) = pipe_privacy_ring::solana_l1::root_buffer_pda(&prog_id).unwrap();
    let mut rb_bytes = vec![0u8; pipe_privacy_ring::state::MerkleRootRingBuffer::SERIALIZED_LEN];
    pipe_privacy_ring::state::MerkleRootRingBuffer::init_in_slice(&mut rb_bytes, [0x77; 32])
        .unwrap();
    let rb_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &rb_bytes);
    let mk_frame = |payload: serde_json::Value| pipe_solana_grpc::SignedFrame {
        feed_id: "test-feed".to_string(),
        slot: 42,
        seq_no: 1,
        origin_ts_ms: 0,
        payload_kind: pipe_solana_grpc::PAYLOAD_KIND_GEYSER_UPDATE,
        payload: serde_json::to_vec(&payload).unwrap(),
        origin_pubkey: String::new(),
        origin_sig: Vec::new(),
        flags: 0,
    };
    let ok_rb = pipe_edge::privacy_l1::parse_geyser_privacy_update(
        &mk_frame(serde_json::json!({
            "slot": 42,
            "account": bs58::encode(expected_root_pda).into_string(),
            "data_base64": rb_b64,
        })),
        &prog_id,
    );
    assert!(matches!(
        ok_rb,
        Some(pipe_edge::privacy_l1::GeyserPrivacyUpdate::RootBuffer { slot: 42, .. })
    ));
    // Spoofed account pubkey, missing account field, and malformed base58 MUST all return None.
    assert!(pipe_edge::privacy_l1::parse_geyser_privacy_update(
        &mk_frame(serde_json::json!({
            "slot": 42,
            "account": bs58::encode([0x99u8; 32]).into_string(),
            "data_base64": rb_b64,
        })),
        &prog_id,
    )
    .is_none());
    assert!(pipe_edge::privacy_l1::parse_geyser_privacy_update(
        &mk_frame(serde_json::json!({
            "slot": 42,
            "data_base64": rb_b64,
        })),
        &prog_id,
    )
    .is_none());
    assert!(pipe_edge::privacy_l1::parse_geyser_privacy_update(
        &mk_frame(serde_json::json!({
            "slot": 42,
            "account": "not-valid-base58!!!",
            "data_base64": rb_b64,
        })),
        &prog_id,
    )
    .is_none());

    edge.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_edge_three_hop_real_groth16_cover_and_l1_sync_submit() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let d3 = tempfile::tempdir().unwrap();
    let hop1 = start_edge(d1.path(), 0x21).await;
    let hop2 = start_edge(d2.path(), 0x22).await;
    let hop3 = start_edge(d3.path(), 0x23).await;

    let ps1 = hop1.privacy_ring_state().unwrap();
    let ps2 = hop2.privacy_ring_state().unwrap();
    let ps3 = hop3.privacy_ring_state().unwrap();
    ps1.set_current_slot(100);
    ps2.set_current_slot(100);
    ps3.set_current_slot(100);

    let mut rng = StdRng::seed_from_u64(2026);
    let alice = ShieldedKeypair::generate(&mut rng);
    let asset = mint_to_asset_fr(&[0xAA; 32]);
    let prover = ClientProver::new_devnet([0x50; 32], DenominationPolicy::Unrestricted);
    let root3 = Fr::from_be_bytes_canonical(&ps3.current_root()).unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Direct shield (is_shield = 1) with REAL BN254 Groth16 proof succeeds.
    let shield_tx = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[OutputSpec {
                recipient: alice.shielded_address(),
                asset,
                amount: 128,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            root3,
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::from_u64(128),
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ONE,
            },
        )
        .unwrap();
    let r_shield = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/relay",
            hop1.local_addr()
        ))
        .body(shield_tx.envelope.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_shield.status(), reqwest::StatusCode::OK);

    // Direct unmixed shielded transfer (is_shield = 0) rejected with 403 on entry PoP.
    let transfer_tx = prover
        .build_transfer(
            &mut rng,
            &alice,
            &[],
            &[],
            root3,
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::ZERO,
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(5_000),
                is_shield: Fr::ZERO,
            },
        )
        .unwrap();
    let r_direct = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/relay",
            hop1.local_addr()
        ))
        .body(transfer_tx.envelope.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_direct.status(), reqwest::StatusCode::FORBIDDEN);

    // 3-hop live onion relay across 3 distinct operators & keys.
    let descs = vec![
        ps1.mix_descriptor(),
        ps2.mix_descriptor(),
        ps3.mix_descriptor(),
    ];
    // Pre-auth replay poisoning immunity: sending a forged frame with the exact same `eph_x || mlkem_ct`
    // MUST fail without poisoning the replay cache, so the honest packet still succeeds afterward!
    let onion = build_onion_packet(&mut rng, &descs, &transfer_tx.envelope).unwrap();
    let mut poisoned = onion.as_bytes().to_vec();
    poisoned[1500] ^= 0xff; // corrupt ephemeral signature byte while preserving replay tag
    let r_poison = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop1.local_addr()
        ))
        .body(poisoned)
        .send()
        .await
        .unwrap();
    assert_eq!(r_poison.status(), reqwest::StatusCode::BAD_REQUEST);
    let r_onion = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop1.local_addr()
        ))
        .body(onion.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_onion.status(), reqwest::StatusCode::OK);
    let body: Value = r_onion.json().await.unwrap();
    assert_eq!(body, json!({"accepted": true}));

    // Wait for decoupled async hop forwarding to complete across 3 hops.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while ps3.exit_envelopes_count() < 1
        || ps1.forwarded_packets_count() < 1
        || ps2.forwarded_packets_count() < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async 3-hop onion forward"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(ps1.forwarded_packets_count(), 1);
    assert_eq!(ps2.forwarded_packets_count(), 1);
    assert_eq!(ps3.exit_envelopes_count(), 1);

    // Replay MUST be rejected immediately at entry hop1 WITHOUT forwarding again.
    let r_replay = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop1.local_addr()
        ))
        .body(onion.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_replay.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(ps1.forwarded_packets_count(), 1);

    // Live 3-hop active cover-traffic packet absorbed cleanly at hop3 without adding exit tx.
    ps1.send_cover_packet(&descs, RouteDiversityPolicy::AllowLocalTest)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while ps3.cover_packets_absorbed() < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async cover packet"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(ps3.cover_packets_absorbed(), 1);
    assert_eq!(ps3.exit_envelopes_count(), 1);

    // 3-hop PRV2 hybrid PQ (ML-KEM-768 + X25519) shield routed cleanly BEFORE mock L1 overwrites roots.
    let v2_tx = prover
        .build_transfer_hybrid(
            &mut rng,
            &alice,
            &[],
            &[pipe_privacy_ring::prover::HybridOutputSpec {
                recipient: alice.shielded_address_v2(),
                asset,
                amount: 128,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            Fr::from_be_bytes_canonical(&ps3.current_root()).unwrap(),
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::from_u64(128),
                public_delta_asset: asset,
                expiry_slot: Fr::from_u64(9_000),
                is_shield: Fr::ONE,
            },
        )
        .unwrap();
    let v2_onion = pipe_privacy_ring::onion::build_onion_packet_v2_with_policy(
        &mut rng,
        &descs,
        &v2_tx.envelope,
        RouteDiversityPolicy::AllowLocalTest,
    )
    .unwrap();
    let v2_resp = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop1.local_addr()
        ))
        .header("content-type", "application/octet-stream")
        .body(v2_onion.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(
        v2_resp.status(),
        reqwest::StatusCode::OK,
        "v2 onion body: {}",
        v2_resp.text().await.unwrap_or_default()
    );
    let v2_body: Value = v2_resp.json().await.unwrap();
    assert_eq!(v2_body, json!({"accepted": true}));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while ps3.exit_envelopes_count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async v2 onion forward"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(ps3.exit_envelopes_count(), 2);

    // Mock Solana JSON-RPC L1 sync & exit-relayer broadcast verification.
    let mock_rpc = MockServer::start().await;
    let l1_roots_buf = {
        let mut b = MerkleRootRingBuffer::default();
        b.initialize(Fr::from_u64(12345).to_be_bytes());
        b
    };
    let l1_root_b64 = BASE64_STD.encode(serialize_root_buffer(&l1_roots_buf));
    let spent_nf = [0x9Au8; 32];
    let (honest_nf_pda, _) = nullifier_pda(&[0x50; 32], &spent_nf).unwrap();
    let honest_nf_pda_b58 = bs58::encode(honest_nf_pda).into_string();
    let marker = NullifierMarker {
        discriminator: DISCRIMINATOR_NULLIFIER,
        spent_slot: 777,
        bump: 254,
        _pad: [0u8; 7],
        nullifier_hash: spent_nf,
        ring_program_id: [0x50; 32],
    };
    let marker_b64 = BASE64_STD.encode(marker.to_bytes());
    let spoofed_marker = NullifierMarker {
        discriminator: DISCRIMINATOR_NULLIFIER,
        spent_slot: 778,
        bump: 253,
        _pad: [0u8; 7],
        nullifier_hash: [0x88u8; 32],
        ring_program_id: [0x50; 32],
    };
    let spoofed_marker_b64 = BASE64_STD.encode(spoofed_marker.to_bytes());
    let spoofed_pda_b58 = bs58::encode([0xEEu8; 32]).into_string();
    let (root_pda, _) = root_buffer_pda(&[0x50; 32]).unwrap();
    let _ = root_pda;
    let blockhash_b58 = bs58::encode([0x44u8; 32]).into_string();
    let submitted_wires: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let wires_cap = submitted_wires.clone();

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &Request| {
            let v: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            match v["method"].as_str().unwrap_or("") {
                "getSlot" => ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":1,"result":999})),
                "getLatestBlockhash" => ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":1,"result":{"value":{"blockhash":blockhash_b58}}})),
                "getAccountInfo" => ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":1,"result":{"value":{"data":[l1_root_b64,"base64"]}}})),
                "getProgramAccounts" => ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":1,"result":[
                    {"pubkey": honest_nf_pda_b58, "account": {"data": [marker_b64, "base64"]}},
                    {"pubkey": spoofed_pda_b58, "account": {"data": [spoofed_marker_b64, "base64"]}}
                ]})),
                "sendTransaction" => {
                    if let Some(tx_b64) = v["params"][0].as_str() {
                        if let Ok(raw) = BASE64_STD.decode(tx_b64) {
                            wires_cap.lock().unwrap().push(raw);
                        }
                    }
                    ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":1,"result":"5MockSolanaSig1111111111111111111111111111"}))
                }
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(&mock_rpc)
        .await;

    // RPC URL TLS/SSRF policy checks.
    assert!(
        pipe_edge::privacy_l1::SolanaL1Client::new("http://example.com:8899".to_string()).is_err()
    );
    assert!(
        pipe_edge::privacy_l1::SolanaL1Client::new("https://169.254.169.254/rpc".to_string())
            .is_err()
    );
    assert!(pipe_edge::privacy_l1::SolanaL1Client::new(
        "https://api.mainnet-beta.solana.com".to_string()
    )
    .is_ok());

    let l1_client = pipe_edge::privacy_l1::SolanaL1Client::new(mock_rpc.uri()).unwrap();
    let report = ps3.sync_from_l1_once(&l1_client).await.unwrap();
    assert_eq!(report.slot, 999);
    assert!(report.root_buffer_loaded);
    // Only the honest PDA entry is accepted; the spoofed PDA entry is rejected.
    assert_eq!(report.nullifiers_synced, 1);

    let relayer_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let sigs = ps3
        .flush_exit_batch_to_l1(&l1_client, &relayer_key, now_ms + 10_000)
        .await
        .unwrap();
    assert_eq!(sigs.len(), 2);
    assert_eq!(ps3.l1_txs_submitted(), 2);
    {
        let wires = submitted_wires.lock().unwrap();
        assert_eq!(wires.len(), 2);
        for w in wires.iter() {
            assert!(w.len() <= SOLANA_WIRE_MAX_BYTES);
        }
        let ed_sig = Signature::from_bytes(wires[0][1..65].try_into().unwrap());
        relayer_key
            .verifying_key()
            .verify(&wires[0][65..], &ed_sig)
            .unwrap();
    }

    // Live Yellowstone Geyser `SignedFrame` ingestion updates spent nullifiers immediately.
    let geyser_nf = [0xBCu8; 32];
    let (geyser_nf_pda, bump) = nullifier_pda(&[0x50; 32], &geyser_nf).unwrap();
    let geyser_marker = NullifierMarker {
        discriminator: DISCRIMINATOR_NULLIFIER,
        spent_slot: 1234,
        bump,
        _pad: [0u8; 7],
        nullifier_hash: geyser_nf,
        ring_program_id: [0x50; 32],
    };
    let frame = SignedFrame {
        feed_id: "solana-geyser:/geyser.Geyser/Subscribe".to_string(),
        slot: 1234,
        seq_no: 1,
        origin_ts_ms: now_ms as i64,
        payload_kind: PAYLOAD_KIND_GEYSER_UPDATE,
        payload: serde_json::to_vec(&json!({
            "slot": 1234,
            "account": bs58::encode(geyser_nf_pda).into_string(),
            "data_base64": BASE64_STD.encode(geyser_marker.to_bytes()),
        }))
        .unwrap(),
        origin_pubkey: String::new(),
        origin_sig: Vec::new(),
        flags: 0,
    };
    assert!(ps3.ingest_geyser_signed_frame(&frame));

    // Optional ZK global-epoch anonymous mix pass enforcement bound to exact packet context.
    let issuer =
        pipe_privacy_ring::privacy_pass::MixPassIssuer::from_seeds([0x81; 32], [0x82; 32]).unwrap();
    let mut epoch_tree = pipe_privacy_ring::privacy_pass::PassEpochTree::new(1);
    let pass_secret = pipe_privacy_ring::privacy_pass::PassSecret::generate(&mut rng);
    let pass_idx = epoch_tree.insert(pass_secret.commitment()).unwrap();
    let cert = issuer
        .sign_epoch_root(1, &epoch_tree.root(), (now_ms / 1000) + 3600)
        .unwrap();
    let pkt_a = b"invalid-onion-a";
    let pkt_b = b"invalid-onion-b";
    let pass_ctx = pipe_privacy_ring::privacy_pass::pass_context_from_packet_bytes(pkt_a);
    let pass = pipe_privacy_ring::privacy_pass::AnonymousMixPass::prove(
        &mut rng,
        &pass_secret,
        pass_idx,
        &epoch_tree.merkle_path(pass_idx).unwrap(),
        &cert,
        pass_ctx,
    )
    .unwrap();
    let pass_b64 = BASE64_STD.encode(serde_json::to_vec(&pass).unwrap());
    let pass_journal = d3.path().join("pass_nullifiers.log");
    ps3.set_pass_nullifier_journal_path(pass_journal.clone())
        .unwrap();
    ps3.set_privacy_pass_issuer(
        issuer.ed25519_pubkey(),
        issuer.mldsa65_pubkey_hex.clone(),
        true,
    );
    let missing_pass = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop3.local_addr()
        ))
        .body(onion.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(missing_pass.status(), reqwest::StatusCode::UNAUTHORIZED);
    // Hijacked pass presented on a different packet MUST fail with 401.
    let stolen_use = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop3.local_addr()
        ))
        .header("x-pipe-privacy-pass", &pass_b64)
        .body(pkt_b.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(stolen_use.status(), reqwest::StatusCode::UNAUTHORIZED);
    // Valid pass bound to `pkt_a` clears the 401 gate (fails downstream onion check with 400),
    // and replay of the exact same pass is rejected with 401.
    let first_use = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop3.local_addr()
        ))
        .header("x-pipe-privacy-pass", &pass_b64)
        .body(pkt_a.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(first_use.status(), reqwest::StatusCode::BAD_REQUEST);
    let replay_use = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop3.local_addr()
        ))
        .header("x-pipe-privacy-pass", &pass_b64)
        .body(pkt_a.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(replay_use.status(), reqwest::StatusCode::UNAUTHORIZED);
    // Restart simulation: fresh PrivacyEdgeState loading the same pass journal MUST still reject replay.
    let restarted = pipe_edge::privacy::PrivacyEdgeState::new(
        [0x50; 32],
        Arc::new(SigningKey::from_bytes(&[0x23; 32])),
        "http://127.0.0.1:0".to_string(),
        pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
        true,
    )
    .unwrap();
    restarted
        .set_pass_nullifier_journal_path(pass_journal)
        .unwrap();
    restarted.set_privacy_pass_issuer(
        issuer.ed25519_pubkey(),
        issuer.mldsa65_pubkey_hex.clone(),
        true,
    );
    assert!(restarted
        .verify_optional_privacy_pass(Some(&pass_b64), pass_ctx)
        .is_err());

    // gRPC ForwardOnionHop MUST enforce the exact same x-pipe-privacy-pass gate (status 16 UNAUTHENTICATED).
    {
        let tcp = tokio::net::TcpStream::connect(hop3.local_addr())
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tcp),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let grpc_onion = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!(
                "http://{}{}",
                hop3.local_addr(),
                pipe_privacy_ring::proto_wire::METHOD_FORWARD_ONION_HOP
            ))
            .header("content-type", "application/grpc")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                encode_grpc_frame(pkt_a),
            )))
            .unwrap();
        let grpc_resp = sender.send_request(grpc_onion).await.unwrap();
        assert_eq!(
            grpc_resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("16")
        );
    }

    // Raw unshield_recipient_pubkey binding + transient RPC error requeue verification.
    let recipient_raw = [0x33u8; 32];
    let recipient_fr = pipe_privacy_ring::prover::pubkey_to_fr(&recipient_raw);
    let mut local_tree = pipe_privacy_ring::utxo::MerkleTree::new();
    let (in_utxo, _) = pipe_privacy_ring::encryption::encrypt_note(
        &mut rng,
        &alice.viewing_pk,
        alice.owner_pk_hash,
        asset,
        Fr::from_u64(64),
        Fr::from_u64(777),
        &[0x50; 32],
        pipe_privacy_ring::prover::pubkey_to_fr(&[0x50; 32]),
        [0u8; NOTE_MEMO_LEN],
    );
    let (leaf_idx, unshield_root) = local_tree
        .insert(pipe_privacy_ring::utxo::utxo_hash(&in_utxo))
        .unwrap();
    let unshield_path = local_tree.proof(leaf_idx).unwrap();
    let unshield_ctx = TxContext {
        relayer_pk_hash: Fr::ZERO,
        relayer_fee: Fr::ZERO,
        unshield_recipient_hash: recipient_fr,
        public_delta_amount: Fr::from_u64(64),
        public_delta_asset: asset,
        expiry_slot: Fr::from_u64(9_000),
        is_shield: Fr::ZERO,
    };
    // Unshield envelope without raw recipient pubkey is rejected by EdgeSbpfPreVerifier.
    let unshield_mint = [0xAAu8; 32];
    let unshield_tx_raw = prover
        .build_transfer_with_l1_meta(
            &mut rng,
            &alice,
            &[pipe_privacy_ring::prover::OwnedNote {
                utxo: in_utxo,
                leaf_index: leaf_idx,
                path: unshield_path,
            }],
            &[],
            unshield_root,
            unshield_ctx,
            Some(recipient_raw),
            Some(unshield_mint),
            Some(pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID),
        )
        .unwrap();
    let unshield_missing_pk = pipe_privacy_ring::prover::PaddedProofEnvelope::pack(
        &unshield_tx_raw.instruction,
        &unshield_tx_raw.encrypted_notes,
    );
    let mut u_roots = MerkleRootRingBuffer::default();
    u_roots.initialize(unshield_root.to_be_bytes());
    let pre = pipe_privacy_ring::sbpf_preverify::EdgeSbpfPreVerifier::new(
        [0x50; 32],
        pipe_privacy_ring::ceremony::devnet_verifying_key().clone(),
    )
    .unwrap();
    assert!(pre
        .preverify(&u_roots, &|_| false, 100, unshield_missing_pk.as_bytes())
        .is_err());
    // Tampered mint metadata in envelope MUST be rejected by EdgeSbpfPreVerifier.
    let mut tampered_mint_env = unshield_tx_raw.envelope.clone();
    tampered_mint_env.bytes[pipe_privacy_ring::prover::ENVELOPE_MINT_OFFSET] ^= 0x01;
    assert!(pre
        .preverify(&u_roots, &|_| false, 100, tampered_mint_env.as_bytes())
        .is_err());

    // Valid unshield envelope routed via 3 hops submits exact raw `[0x33; 32]` pubkey
    // (NOT `pubkey_to_fr(&[0x33; 32])`), and re-queues cleanly on transient RPC failure.
    let d4 = tempfile::tempdir().unwrap();
    let hop_u = start_edge(d4.path(), 0x24).await;
    let psu = hop_u.privacy_ring_state().unwrap();
    psu.set_current_slot(100);
    let (u_idx, _) = psu
        .insert_note_commitment(
            pipe_privacy_ring::utxo::utxo_hash(&in_utxo),
            &pipe_privacy_ring::encryption::EncryptedNotePayload {
                epk: [0u8; 32],
                nonce: [0u8; 12],
                ciphertext: [0u8; pipe_privacy_ring::encryption::NOTE_CIPHERTEXT_LEN],
            },
        )
        .unwrap();
    assert_eq!(u_idx, leaf_idx);
    // Submit directly through onion exit on psu (hop1 -> hop_u).
    let u_onion_ok = build_onion_packet(
        &mut rng,
        &[ps1.mix_descriptor(), psu.mix_descriptor()],
        &unshield_tx_raw.envelope,
    )
    .unwrap();
    let r_u = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop1.local_addr()
        ))
        .body(u_onion_ok.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_u.status(), reqwest::StatusCode::OK);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while psu.exit_envelopes_count() < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for unshield exit"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // Transient RPC failure MUST re-queue the envelope instead of dropping it.
    let fail_rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&fail_rpc)
        .await;
    let flush_now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 10_000;
    let fail_client = pipe_edge::privacy_l1::SolanaL1Client::new(fail_rpc.uri()).unwrap();
    assert!(psu
        .flush_exit_batch_to_l1(&fail_client, &relayer_key, flush_now_ms)
        .await
        .is_err());
    assert_eq!(psu.pending_batch_len(), 1);
    // Retry against healthy mock RPC succeeds and places raw `[0x33; 32]` in wire tx.
    let u_sigs = psu
        .flush_exit_batch_to_l1(&l1_client, &relayer_key, flush_now_ms)
        .await
        .unwrap();
    assert_eq!(u_sigs.len(), 1);
    assert_eq!(psu.pending_batch_len(), 0);
    {
        let wires = submitted_wires.lock().unwrap();
        let last_tx = wires.last().unwrap();
        let decoded_tx = pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(last_tx).unwrap();
        assert_eq!(
            decoded_tx.instructions[2].data[0],
            pipe_privacy_ring::solana_l1::IX_TAG_TRANSACT_VAULT
        );
        let recip_ata = pipe_privacy_ring::solana_l1::associated_token_address_for_program(
            &recipient_raw,
            &unshield_mint,
            &pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID,
        )
        .unwrap();
        assert!(
            decoded_tx.account_keys.contains(&recip_ata),
            "TransactVault wire tx must carry recipient ATA for raw [0x33; 32]"
        );
        assert!(
            !last_tx.windows(32).any(|w| w == recipient_fr.to_be_bytes()),
            "Solana wire tx must NOT use Fr hash as account pubkey"
        );
    }

    // PRV2 hybrid PQ unshield envelope MUST preserve raw mint & token_program through L1 batch flush.
    let mut u2_tree = pipe_privacy_ring::utxo::MerkleTree::new();
    let (in_utxo2, _) = pipe_privacy_ring::encryption::encrypt_note(
        &mut rng,
        &alice.viewing_pk,
        alice.owner_pk_hash,
        asset,
        Fr::from_u64(64),
        Fr::from_u64(888),
        &[0x50; 32],
        pipe_privacy_ring::prover::pubkey_to_fr(&[0x50; 32]),
        [0u8; NOTE_MEMO_LEN],
    );
    let (u2_leaf_idx, u2_root) = u2_tree
        .insert(pipe_privacy_ring::utxo::utxo_hash(&in_utxo2))
        .unwrap();
    let u2_path = u2_tree.proof(u2_leaf_idx).unwrap();
    let d5 = tempfile::tempdir().unwrap();
    let hop_u2 = start_edge(d5.path(), 0x25).await;
    let psu2 = hop_u2.privacy_ring_state().unwrap();
    psu2.set_current_slot(100);
    let (u2_idx, _) = psu2
        .insert_note_commitment(
            pipe_privacy_ring::utxo::utxo_hash(&in_utxo2),
            &pipe_privacy_ring::encryption::EncryptedNotePayload {
                epk: [0u8; 32],
                nonce: [0u8; 12],
                ciphertext: [0u8; pipe_privacy_ring::encryption::NOTE_CIPHERTEXT_LEN],
            },
        )
        .unwrap();
    assert_eq!(u2_idx, u2_leaf_idx);
    let unshield_v2 = prover
        .build_transfer_hybrid_with_l1_meta(
            &mut rng,
            &alice,
            &[pipe_privacy_ring::prover::OwnedNote {
                utxo: in_utxo2,
                leaf_index: u2_leaf_idx,
                path: u2_path,
            }],
            &[],
            u2_root,
            unshield_ctx,
            Some(recipient_raw),
            Some(unshield_mint),
            Some(pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID),
        )
        .unwrap();
    let u2_onion = pipe_privacy_ring::onion::build_onion_packet_v2_with_policy(
        &mut rng,
        &[ps1.mix_descriptor(), psu2.mix_descriptor()],
        &unshield_v2.envelope,
        RouteDiversityPolicy::AllowLocalTest,
    )
    .unwrap();
    let r_u2 = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/onion",
            hop1.local_addr()
        ))
        .body(u2_onion.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_u2.status(), reqwest::StatusCode::OK);
    let deadline2 = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while psu2.exit_envelopes_count() < 1 {
        assert!(
            tokio::time::Instant::now() < deadline2,
            "timed out waiting for PRV2 unshield exit"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let flush2_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 10_000;
    let u2_sigs = psu2
        .flush_exit_batch_to_l1(&l1_client, &relayer_key, flush2_ms)
        .await
        .unwrap();
    assert_eq!(u2_sigs.len(), 1);
    {
        let wires = submitted_wires.lock().unwrap();
        let last_tx = wires.last().unwrap();
        let decoded_tx = pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(last_tx).unwrap();
        assert_eq!(
            decoded_tx.instructions[2].data[0],
            pipe_privacy_ring::solana_l1::IX_TAG_TRANSACT_VAULT
        );
        let recip_ata = pipe_privacy_ring::solana_l1::associated_token_address_for_program(
            &recipient_raw,
            &unshield_mint,
            &pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID,
        )
        .unwrap();
        assert!(
            decoded_tx.account_keys.contains(&recip_ata),
            "PRV2 TransactVault wire tx must carry recipient ATA for raw [0x33; 32]"
        );
    }
    hop_u2.shutdown();
    hop_u.shutdown();
    assert_eq!(ps3.capability().witness_ed25519_pubkey_hex.len(), 64);
    assert_eq!(ps3.capability().witness_mldsa65_pubkey_hex.len(), 3904);

    // Cycle 6: verify strict_l1_confirmed_tree staging + allow_relayer_funded_shields guard.
    let d6 = tempfile::tempdir().unwrap();
    let hop_s = start_edge(d6.path(), 0xA9).await;
    let pss = hop_s.privacy_ring_state().unwrap();
    pss.set_l1_confirmed_only_mode(true);
    pss.set_allow_relayer_funded_shields(false);
    let initial_staged_root = pss.current_root();
    let staged_shield = prover
        .build_transfer_hybrid_with_l1_meta(
            &mut rng,
            &alice,
            &[],
            &[pipe_privacy_ring::prover::HybridOutputSpec {
                recipient: alice.shielded_address_v2(),
                asset: mint_to_asset_fr(&unshield_mint),
                amount: 64,
                memo: [0u8; NOTE_MEMO_LEN],
            }],
            pipe_privacy_ring::utxo::MerkleTree::new().root(),
            TxContext {
                relayer_pk_hash: Fr::ZERO,
                relayer_fee: Fr::ZERO,
                unshield_recipient_hash: Fr::ZERO,
                public_delta_amount: Fr::from_u64(64),
                public_delta_asset: mint_to_asset_fr(&unshield_mint),
                expiry_slot: Fr::from_u64(150),
                is_shield: Fr::ONE,
            },
            None,
            Some(unshield_mint),
            Some(pipe_privacy_ring::state::SPL_TOKEN_PROGRAM_ID),
        )
        .unwrap();
    let r_staged = client
        .post(format!(
            "http://{}/_pipe/privacy/v1/relay",
            hop_s.local_addr()
        ))
        .header("content-type", "application/octet-stream")
        .body(staged_shield.envelope.as_bytes().to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_staged.status(), reqwest::StatusCode::OK);
    // Tree root MUST NOT advance until L1 confirmation promotes the staged batch.
    assert_eq!(pss.current_root(), initial_staged_root);
    // Nor is it queued: anybody can make such proofs, and nothing would ever take them out.
    assert_eq!(pss.pending_batch_len(), 0);
    // Relayer must skip user-funded is_shield=1 envelopes when allow_relayer_funded_shields=false.
    let skipped = pss
        .flush_exit_batch_to_l1(&l1_client, &relayer_key, flush2_ms + 10_000)
        .await
        .unwrap();
    assert!(skipped.is_empty());
    // A deposit this relayer will not fund reserves nothing (such proofs cost nothing to make,
    // so reservations would let anyone fill the pending table); only its ciphertexts are kept.
    let staged_nf = staged_shield.instruction.nullifiers[0];
    assert!(!pss.is_nullifier_pending(&staged_nf));
    assert!(!pss.is_nullifier_spent(&staged_nf));
    // L1 confirmation inserts the 4 staged leaves and updates the root.
    let inserted =
        pss.apply_confirmed_transaction(&pipe_privacy_ring::solana_l1::TransactEffects {
            nullifiers: staged_shield.instruction.nullifiers,
            out_commitments: staged_shield.instruction.out_commitments,
        });
    assert!(pss.is_nullifier_spent(&staged_nf));
    assert!(!pss.is_nullifier_pending(&staged_nf));
    assert_eq!(inserted, 4);
    assert_ne!(pss.current_root(), initial_staged_root);
    hop_s.shutdown();

    hop1.shutdown();
    hop2.shutdown();
    hop3.shutdown();
}
