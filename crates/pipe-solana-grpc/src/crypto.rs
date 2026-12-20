//! Ephemeral in-memory Ed25519 mTLS identity, mutual PQ TLS 1.3 (`X25519MLKEM768` + `h2`)
//! node SPKI pinning, `SignedFrame`/`SlotSummary` origin verification, and Solana leader shred
//! Ed25519 signature verification.

use crate::error::{Result, StreamError};
use crate::proto::{DeliveryReceiptMsg, SignedFrame, SlotSummary};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use zeroize::Zeroize;

pub const STREAM_POP_SIGNING_DOMAIN: &str = "pipe-solana-stream-pop-v1\n";
pub const STREAM_RECEIPT_SIGNING_DOMAIN: &str = "pipe-edge-stream-receipt-v1\n";
pub const STREAM_FRAME_SIGNING_DOMAIN: &str = "pipe-edge-stream-frame-v1\n";
pub const STREAM_SLOT_SUMMARY_SIGNING_DOMAIN: &str = "pipe-edge-stream-slot-v1\n";

/// Ephemeral in-memory Ed25519 keypair + self-signed TLS 1.3 mTLS client certificate.
///
/// The private seed NEVER touches disk and is zeroized on drop.
pub struct EphemeralClientIdentity {
    seed: [u8; 32],
    signing_key: SigningKey,
    pubkey_hex: String,
    tls_certs: Vec<CertificateDer<'static>>,
    tls_key: PrivateKeyDer<'static>,
}

impl Drop for EphemeralClientIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl EphemeralClientIdentity {
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Result<Self> {
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let (tls_certs, tls_key) =
            pipe_pq::tls::generate_node_self_signed_tls_cert(&seed, "pipe-client")
                .map_err(|e| StreamError::Tls(format!("generate ephemeral mTLS cert: {e}")))?;
        Ok(Self {
            seed,
            signing_key,
            pubkey_hex,
            tls_certs,
            tls_key,
        })
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    /// Sign Proof-of-Possession for `POST /v1/solana/stream/session`.
    pub fn sign_pop(&self, ts_unix: i64) -> String {
        let msg = format!("{STREAM_POP_SIGNING_DOMAIN}{}\n{ts_unix}", self.pubkey_hex);
        hex::encode(self.signing_key.sign(msg.as_bytes()).to_bytes())
    }

    /// Countersign a `DeliveryReceipt` proving exact cumulative bytes/frames received from `node_pubkey`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_delivery_receipt(
        &self,
        session_id: &str,
        node_pubkey: &str,
        feed_id: &str,
        seq_high_water: u64,
        frames_received: u64,
        bytes_received: u64,
        ts_ms: i64,
    ) -> DeliveryReceiptMsg {
        let node_norm = node_pubkey.trim().to_ascii_lowercase();
        let msg = stream_receipt_signing_message(
            session_id,
            &node_norm,
            feed_id,
            seq_high_water,
            frames_received,
            bytes_received,
            ts_ms,
        );
        let sig = self.signing_key.sign(msg.as_bytes()).to_bytes().to_vec();
        DeliveryReceiptMsg {
            session_id: session_id.to_owned(),
            node_pubkey: node_norm,
            feed_id: feed_id.to_owned(),
            seq_high_water,
            frames_received,
            bytes_received,
            ts_ms,
            client_sig: sig,
        }
    }

    /// Build a mutual **PQ TLS 1.3 (`X25519MLKEM768` + `h2`)** `rustls::ClientConfig` that pins
    /// the target Pipe Edge node's exact 32-byte Ed25519 leaf SPKI (`expected_node_pubkey`) and
    /// presents this ephemeral Ed25519 mTLS client certificate.
    pub fn build_pinned_node_pq_tls_config(
        &self,
        expected_node_pubkey_hex: &str,
    ) -> Result<Arc<rustls::ClientConfig>> {
        let expected_pk = parse_hex32(expected_node_pubkey_hex)?;
        let verifier = Arc::new(PinnedNodeEd25519ServerVerifier {
            expected_pubkey: expected_pk,
        });
        let mut cfg =
            rustls::ClientConfig::builder_with_provider(pipe_pq::tls::arc_strict_pq_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| StreamError::Tls(format!("PQ TLS 1.3 client versions: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(self.tls_certs.clone(), self.tls_key.clone_key())
                .map_err(|e| StreamError::Tls(format!("mTLS client cert config: {e}")))?;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        cfg.resumption = rustls::client::Resumption::disabled();
        Ok(Arc::new(cfg))
    }
}

pub fn stream_receipt_signing_message(
    session_id: &str,
    node_pubkey: &str,
    feed_id: &str,
    seq_high_water: u64,
    frames_received: u64,
    bytes_received: u64,
    ts_ms: i64,
) -> String {
    format!(
        "{STREAM_RECEIPT_SIGNING_DOMAIN}{session_id}\n{node_pubkey}\n{feed_id}\n{seq_high_water}\n{frames_received}\n{bytes_received}\n{ts_ms}"
    )
}

pub fn stream_frame_signing_bytes_into(
    feed_id: &str,
    slot: u64,
    seq_no: u64,
    origin_ts_ms: i64,
    payload_kind: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let payload_hash = Sha256::digest(payload);
    out.clear();
    out.reserve(STREAM_FRAME_SIGNING_DOMAIN.len() + feed_id.len() + 1 + 8 + 8 + 8 + 4 + 32);
    out.extend_from_slice(STREAM_FRAME_SIGNING_DOMAIN.as_bytes());
    out.extend_from_slice(feed_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(&seq_no.to_be_bytes());
    out.extend_from_slice(&origin_ts_ms.to_be_bytes());
    out.extend_from_slice(&payload_kind.to_be_bytes());
    out.extend_from_slice(&payload_hash);
}

pub fn stream_frame_signing_bytes(
    feed_id: &str,
    slot: u64,
    seq_no: u64,
    origin_ts_ms: i64,
    payload_kind: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        STREAM_FRAME_SIGNING_DOMAIN.len() + feed_id.len() + 1 + 8 + 8 + 8 + 4 + 32,
    );
    stream_frame_signing_bytes_into(
        feed_id,
        slot,
        seq_no,
        origin_ts_ms,
        payload_kind,
        payload,
        &mut out,
    );
    out
}

pub fn stream_slot_summary_signing_bytes_into(
    feed_id: &str,
    slot: u64,
    last_seq_no: u64,
    total_items: u32,
    items_root: &[u8; 32],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(STREAM_SLOT_SUMMARY_SIGNING_DOMAIN.len() + feed_id.len() + 1 + 8 + 8 + 4 + 32);
    out.extend_from_slice(STREAM_SLOT_SUMMARY_SIGNING_DOMAIN.as_bytes());
    out.extend_from_slice(feed_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(&last_seq_no.to_be_bytes());
    out.extend_from_slice(&total_items.to_be_bytes());
    out.extend_from_slice(items_root);
}

pub fn stream_slot_summary_signing_bytes(
    feed_id: &str,
    slot: u64,
    last_seq_no: u64,
    total_items: u32,
    items_root: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        STREAM_SLOT_SUMMARY_SIGNING_DOMAIN.len() + feed_id.len() + 1 + 8 + 8 + 4 + 32,
    );
    stream_slot_summary_signing_bytes_into(
        feed_id,
        slot,
        last_seq_no,
        total_items,
        items_root,
        &mut out,
    );
    out
}

/// Pre-validated cache of non-weak Ed25519 [`VerifyingKey`]s for trusted Pipe origins.
/// Eliminates per-frame hex decoding, Edwards point decompression, `is_weak()` checks, and
/// signing-buffer heap allocations on the SDK hot path.
pub struct OriginKeyCache {
    enforce_trusted: bool,
    keys: HashMap<String, VerifyingKey>,
}

impl OriginKeyCache {
    pub fn from_trusted(trusted_origin_pubkeys: &HashSet<String>) -> Self {
        let enforce_trusted = !trusted_origin_pubkeys.is_empty();
        let mut keys = HashMap::with_capacity(trusted_origin_pubkeys.len().max(4));
        for raw in trusted_origin_pubkeys {
            let norm = raw.trim().to_ascii_lowercase();
            if let Ok(pk) = parse_hex32(&norm) {
                if let Ok(vk) = VerifyingKey::from_bytes(&pk) {
                    if !vk.is_weak() {
                        keys.insert(norm, vk);
                    }
                }
            }
        }
        Self {
            enforce_trusted,
            keys,
        }
    }

    fn resolve_key(&mut self, raw_pubkey: &str) -> Result<VerifyingKey> {
        // Fast zero-alloc hit for canonical lowercase hex pubkeys (99.99%+ of frames).
        if let Some(&vk) = self.keys.get(raw_pubkey) {
            return Ok(vk);
        }
        let norm = raw_pubkey.trim().to_ascii_lowercase();
        if let Some(&vk) = self.keys.get(&norm) {
            return Ok(vk);
        }
        if self.enforce_trusted {
            return Err(StreamError::Integrity(format!(
                "untrusted origin_pubkey '{norm}'"
            )));
        }
        let pk = parse_hex32(&norm)?;
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|_| StreamError::Integrity("invalid Ed25519 public key".into()))?;
        if vk.is_weak() {
            return Err(StreamError::Integrity(
                "rejected weak small-order Ed25519 key".into(),
            ));
        }
        if self.keys.len() < 64 {
            self.keys.insert(norm, vk);
        }
        Ok(vk)
    }

    pub fn verify_signed_frame(
        &mut self,
        frame: &SignedFrame,
        sign_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let vk = self.resolve_key(&frame.origin_pubkey)?;
        let sig_bytes: [u8; 64] = frame.origin_sig.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SignedFrame origin_sig must be 64 bytes".into())
        })?;
        stream_frame_signing_bytes_into(
            &frame.feed_id,
            frame.slot,
            frame.seq_no,
            frame.origin_ts_ms,
            frame.payload_kind,
            &frame.payload,
            sign_buf,
        );
        let signature = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(sign_buf, &signature)
            .map_err(|_| StreamError::Integrity("Ed25519 signature verification failed".into()))
    }

    pub fn verify_slot_summary(
        &mut self,
        summary: &SlotSummary,
        sign_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let vk = self.resolve_key(&summary.origin_pubkey)?;
        let sig_bytes: [u8; 64] = summary.origin_sig.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SlotSummary origin_sig must be 64 bytes".into())
        })?;
        let root: [u8; 32] = summary.items_root.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SlotSummary items_root must be 32 bytes".into())
        })?;
        stream_slot_summary_signing_bytes_into(
            &summary.feed_id,
            summary.slot,
            summary.last_seq_no,
            summary.total_items,
            &root,
            sign_buf,
        );
        let signature = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(sign_buf, &signature)
            .map_err(|_| StreamError::Integrity("Ed25519 signature verification failed".into()))
    }
}

pub fn verify_signed_frame_origin_sig(
    frame: &SignedFrame,
    trusted_origin_pubkeys: &HashSet<String>,
) -> Result<()> {
    let pk_norm = frame.origin_pubkey.trim().to_ascii_lowercase();
    if !trusted_origin_pubkeys.is_empty() && !trusted_origin_pubkeys.contains(&pk_norm) {
        return Err(StreamError::Integrity(format!(
            "untrusted origin_pubkey '{pk_norm}' on SignedFrame"
        )));
    }
    let pk = parse_hex32(&pk_norm)?;
    let sig: [u8; 64] =
        frame.origin_sig.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SignedFrame origin_sig must be 64 bytes".into())
        })?;
    let msg = stream_frame_signing_bytes(
        &frame.feed_id,
        frame.slot,
        frame.seq_no,
        frame.origin_ts_ms,
        frame.payload_kind,
        &frame.payload,
    );
    verify_ed25519_strict(&pk, &sig, &msg)
}

pub fn verify_slot_summary_origin_sig(
    summary: &SlotSummary,
    trusted_origin_pubkeys: &HashSet<String>,
) -> Result<()> {
    let pk_norm = summary.origin_pubkey.trim().to_ascii_lowercase();
    if !trusted_origin_pubkeys.is_empty() && !trusted_origin_pubkeys.contains(&pk_norm) {
        return Err(StreamError::Integrity(format!(
            "untrusted origin_pubkey '{pk_norm}' on SlotSummary"
        )));
    }
    let pk = parse_hex32(&pk_norm)?;
    let sig: [u8; 64] =
        summary.origin_sig.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SlotSummary origin_sig must be 64 bytes".into())
        })?;
    let root: [u8; 32] =
        summary.items_root.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SlotSummary items_root must be 32 bytes".into())
        })?;
    let msg = stream_slot_summary_signing_bytes(
        &summary.feed_id,
        summary.slot,
        summary.last_seq_no,
        summary.total_items,
        &root,
    );
    verify_ed25519_strict(&pk, &sig, &msg)
}

/// Independently verify a raw Solana Shred's Ed25519 leader signature (bytes `0..64` = leader
/// Ed25519 signature over the shred payload starting at byte `64`).
///
/// For Merkle shreds (variant `>= 0x40` / `0x80`), callers may pass the Merkle root directly to
/// [`verify_ed25519_strict`]; for legacy/signed shreds, this checks the full payload directly.
pub fn verify_solana_shred_signature(shred_bytes: &[u8], leader_pubkey: &[u8; 32]) -> Result<()> {
    if shred_bytes.len() <= 64 {
        return Err(StreamError::Integrity(
            "Solana shred payload too short (< 65 bytes)".into(),
        ));
    }
    let sig: [u8; 64] = shred_bytes[..64]
        .try_into()
        .map_err(|_| StreamError::Integrity("invalid shred signature slice".into()))?;
    verify_ed25519_strict(leader_pubkey, &sig, &shred_bytes[64..])
}

pub fn verify_ed25519_strict(pk: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(pk)
        .map_err(|_| StreamError::Integrity("invalid Ed25519 public key".into()))?;
    if vk.is_weak() {
        return Err(StreamError::Integrity(
            "rejected weak small-order Ed25519 key".into(),
        ));
    }
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(msg, &signature)
        .map_err(|_| StreamError::Integrity("Ed25519 signature verification failed".into()))
}

fn parse_hex32(raw: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| StreamError::Integrity("invalid 32-byte hex string".into()))?;
    bytes
        .try_into()
        .map_err(|_| StreamError::Integrity("expected 64 hex chars (32 bytes)".into()))
}

#[derive(Debug)]
struct PinnedNodeEd25519ServerVerifier {
    expected_pubkey: [u8; 32],
}

impl ServerCertVerifier for PinnedNodeEd25519ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(end_entity.as_ref()).ok_or(
            TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        if pk_bytes != self.expected_pubkey {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if vk.is_weak() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(cert.as_ref()).ok_or(
            TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        if pk_bytes != self.expected_pubkey {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let sig_arr: [u8; 64] = dss
            .signature()
            .try_into()
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
