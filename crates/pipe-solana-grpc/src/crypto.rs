//! Ephemeral in-memory Ed25519 mTLS identity, mutual PQ TLS 1.3 (`X25519MLKEM768` + `h2`)
//! node SPKI pinning, `SignedFrame`/`SlotSummary` origin verification, and Solana leader shred
//! Ed25519 signature verification.

use crate::error::{Result, StreamError};
use crate::proto::{
    DeliveryReceiptMsg, ProgramFrame, SignedFrame, SlotSummary, StreamServerMessage,
};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, VartimeMultiscalarMul};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use zeroize::Zeroize;

pub const STREAM_POP_SIGNING_DOMAIN: &str = "pipe-solana-stream-pop-v1\n";
pub const STREAM_RECEIPT_SIGNING_DOMAIN: &str = "pipe-edge-stream-receipt-v1\n";
pub const STREAM_FRAME_SIGNING_DOMAIN: &str = "pipe-edge-stream-frame-v1\n";
pub const STREAM_SLOT_SUMMARY_SIGNING_DOMAIN: &str = "pipe-edge-stream-slot-v1\n";
pub const STREAM_PROGRAM_FRAME_SIGNING_DOMAIN: &str = "pipe-edge-program-frame-v1\n";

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
            program_cu_used: 0,
            frames_dropped: 0,
            frames_emitted: 0,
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
    let payload_hash = pipe_pq::sha256(payload);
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

#[allow(clippy::too_many_arguments)]
pub fn stream_program_frame_signing_bytes(
    program_id: &str,
    program_sha256: &str,
    feed_id: &str,
    source_slot: u64,
    source_seq_no: u64,
    cu_used: u64,
    node_ts_ms: i64,
    payload: &[u8],
) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let hash: [u8; 32] = Sha256::digest(payload).into();
    let mut out = Vec::with_capacity(128 + program_id.len() + program_sha256.len() + feed_id.len());
    out.extend_from_slice(STREAM_PROGRAM_FRAME_SIGNING_DOMAIN.as_bytes());
    out.extend_from_slice(program_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(program_sha256.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(feed_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&source_slot.to_be_bytes());
    out.extend_from_slice(&source_seq_no.to_be_bytes());
    out.extend_from_slice(&cu_used.to_be_bytes());
    out.extend_from_slice(&node_ts_ms.to_be_bytes());
    out.extend_from_slice(&hash);
    out
}

pub fn verify_program_frame_node_sig(
    pf: &ProgramFrame,
    expected_node_pubkey_hex: &str,
) -> Result<()> {
    let expected = expected_node_pubkey_hex.trim().to_ascii_lowercase();
    if pf.node_pubkey.trim().to_ascii_lowercase() != expected {
        return Err(StreamError::Integrity(
            "ProgramFrame node_pubkey mismatch".into(),
        ));
    }
    let pk = parse_hex32(&expected)?;
    let sig: [u8; 64] = pf
        .node_sig
        .as_slice()
        .try_into()
        .map_err(|_| StreamError::Integrity("ProgramFrame node_sig must be 64 bytes".into()))?;
    let msg = stream_program_frame_signing_bytes(
        &pf.program_id,
        &pf.program_sha256,
        &pf.feed_id,
        pf.source_slot,
        pf.source_seq_no,
        pf.cu_used,
        pf.node_ts_ms,
        &pf.payload,
    );
    verify_ed25519_strict(&pk, &sig, &msg)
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

/// Pre-validated non-weak Ed25519 origin public key caching both `VerifyingKey` and its
/// decompressed Curve25519 [`EdwardsPoint`] for zero-decompression randomized batch verification.
#[derive(Clone, Copy)]
pub struct CachedOriginKey {
    pub vk: VerifyingKey,
    pub bytes: [u8; 32],
    pub point: EdwardsPoint,
}

/// Pre-validated cache of non-weak Ed25519 [`CachedOriginKey`]s for trusted Pipe origins.
/// Eliminates per-frame hex decoding, Edwards point decompression, `is_weak()` checks, and
/// signing-buffer heap allocations on the SDK hot path.
pub struct OriginKeyCache {
    enforce_trusted: bool,
    keys: HashMap<String, CachedOriginKey>,
}

impl OriginKeyCache {
    fn build_cached(pk: [u8; 32]) -> Result<CachedOriginKey> {
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|_| StreamError::Integrity("invalid Ed25519 public key".into()))?;
        if vk.is_weak() {
            return Err(StreamError::Integrity(
                "rejected weak small-order Ed25519 key".into(),
            ));
        }
        let point = CompressedEdwardsY(pk)
            .decompress()
            .ok_or_else(|| StreamError::Integrity("invalid Ed25519 curve point".into()))?;
        Ok(CachedOriginKey {
            vk,
            bytes: pk,
            point,
        })
    }

    pub fn from_trusted(trusted_origin_pubkeys: &HashSet<String>) -> Self {
        let enforce_trusted = !trusted_origin_pubkeys.is_empty();
        let mut keys = HashMap::with_capacity(trusted_origin_pubkeys.len().max(4));
        for raw in trusted_origin_pubkeys {
            let norm = raw.trim().to_ascii_lowercase();
            if let Ok(pk) = parse_hex32(&norm) {
                if let Ok(cached) = Self::build_cached(pk) {
                    keys.insert(norm, cached);
                }
            }
        }
        Self {
            enforce_trusted,
            keys,
        }
    }

    pub fn resolve_key(&mut self, raw_pubkey: &str) -> Result<CachedOriginKey> {
        // Fast zero-alloc hit for canonical lowercase hex pubkeys (99.99%+ of frames).
        if let Some(&cached) = self.keys.get(raw_pubkey) {
            return Ok(cached);
        }
        let norm = raw_pubkey.trim().to_ascii_lowercase();
        if let Some(&cached) = self.keys.get(&norm) {
            return Ok(cached);
        }
        if self.enforce_trusted {
            return Err(StreamError::Integrity(format!(
                "untrusted origin_pubkey '{norm}'"
            )));
        }
        let pk = parse_hex32(&norm)?;
        let cached = Self::build_cached(pk)?;
        if self.keys.len() < 64 {
            self.keys.insert(norm, cached);
        }
        Ok(cached)
    }

    pub fn verify_signed_frame(
        &mut self,
        frame: &SignedFrame,
        sign_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let cached = self.resolve_key(&frame.origin_pubkey)?;
        verify_signed_frame_with_vk(&cached.vk, frame, sign_buf)
    }

    pub fn verify_slot_summary(
        &mut self,
        summary: &SlotSummary,
        sign_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let cached = self.resolve_key(&summary.origin_pubkey)?;
        verify_slot_summary_with_vk(&cached.vk, summary, sign_buf)
    }
}

/// Verify a contiguous slice `start..end` of decoded server messages using single-key randomized
/// 128-bit Ed25519 multi-scalar batch verification (Straus/Pippenger over `N + 2` points +
/// hardware SHA-256 / SHA-512) when `>= 4` verifiable messages are present.
///
/// On ANY failure (tampered payload/header, non-canonical `S >= L`, invalid curve point, or
/// untrusted origin key), immediately falls back to strict per-frame `verify_strict` to pinpoint
/// the exact first failing index in `start..end`.
pub fn verify_server_message_slice_batched(
    batch: &[(StreamServerMessage, usize)],
    keys: &[Option<std::result::Result<CachedOriginKey, String>>],
    start: usize,
    end: usize,
    sign_buf: &mut Vec<u8>,
) -> Option<(usize, String)> {
    let mut verifiable = 0usize;
    let mut first_key: Option<CachedOriginKey> = None;
    let mut all_same_key = true;
    let mut any_key_err = false;
    for idx in start..end {
        if matches!(
            batch[idx].0,
            StreamServerMessage::Frame(_) | StreamServerMessage::SlotSummary(_)
        ) {
            verifiable += 1;
            match &keys[idx] {
                Some(Ok(k)) => {
                    if let Some(fk) = first_key {
                        if fk.bytes != k.bytes {
                            all_same_key = false;
                        }
                    } else {
                        first_key = Some(*k);
                    }
                }
                Some(Err(_)) => {
                    any_key_err = true;
                    break;
                }
                None => {}
            }
        }
    }

    if !any_key_err
        && verifiable >= 4
        && try_verify_slice_multiscalar(
            batch,
            keys,
            start,
            end,
            verifiable,
            all_same_key,
            first_key,
            sign_buf,
        )
    {
        return None;
    }

    // Fallback (or tiny slice < 4): strict per-frame verification pinpointing exact first error.
    for idx in start..end {
        match &batch[idx].0 {
            StreamServerMessage::Frame(frame) => {
                let cached = match &keys[idx] {
                    Some(Ok(k)) => k,
                    Some(Err(e)) => {
                        return Some((idx, format!("origin_sig verification failed: {e}")));
                    }
                    None => continue,
                };
                if let Err(e) = verify_signed_frame_with_vk(&cached.vk, frame, sign_buf) {
                    return Some((idx, format!("origin_sig verification failed: {e}")));
                }
            }
            StreamServerMessage::SlotSummary(summary) => {
                let cached = match &keys[idx] {
                    Some(Ok(k)) => k,
                    Some(Err(e)) => {
                        return Some((idx, format!("SlotSummary origin_sig failed: {e}")));
                    }
                    None => continue,
                };
                if let Err(e) = verify_slot_summary_with_vk(&cached.vk, summary, sign_buf) {
                    return Some((idx, format!("SlotSummary origin_sig failed: {e}")));
                }
            }
            StreamServerMessage::Pong(_)
            | StreamServerMessage::Error(_)
            | StreamServerMessage::ProgramFrame(_)
            | StreamServerMessage::ProgramLog(_) => {}
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn try_verify_slice_multiscalar(
    batch: &[(StreamServerMessage, usize)],
    keys: &[Option<std::result::Result<CachedOriginKey, String>>],
    start: usize,
    end: usize,
    verifiable: usize,
    all_same_key: bool,
    first_key: Option<CachedOriginKey>,
    sign_buf: &mut Vec<u8>,
) -> bool {
    let mut rand_bytes = vec![0u8; verifiable * 16];
    rand::rngs::OsRng.fill_bytes(&mut rand_bytes);

    let cap = if all_same_key {
        verifiable + 2
    } else {
        verifiable * 2 + 1
    };
    let mut scalars: Vec<Scalar> = Vec::with_capacity(cap);
    let mut points: Vec<Option<EdwardsPoint>> = Vec::with_capacity(cap);
    let mut b_coeff = Scalar::ZERO;
    let mut a_coeff = Scalar::ZERO;
    let mut r_idx = 0usize;

    for idx in start..end {
        let (sig_slice, cached) = match (&batch[idx].0, &keys[idx]) {
            (StreamServerMessage::Frame(frame), Some(Ok(k))) => {
                stream_frame_signing_bytes_into(
                    &frame.feed_id,
                    frame.slot,
                    frame.seq_no,
                    frame.origin_ts_ms,
                    frame.payload_kind,
                    &frame.payload,
                    sign_buf,
                );
                (frame.origin_sig.as_slice(), k)
            }
            (StreamServerMessage::SlotSummary(summary), Some(Ok(k))) => {
                let Ok(root) = <[u8; 32]>::try_from(summary.items_root.as_slice()) else {
                    return false;
                };
                stream_slot_summary_signing_bytes_into(
                    &summary.feed_id,
                    summary.slot,
                    summary.last_seq_no,
                    summary.total_items,
                    &root,
                    sign_buf,
                );
                (summary.origin_sig.as_slice(), k)
            }
            (
                StreamServerMessage::Pong(_)
                | StreamServerMessage::Error(_)
                | StreamServerMessage::ProgramFrame(_)
                | StreamServerMessage::ProgramLog(_),
                _,
            ) => continue,
            _ => return false,
        };

        if sig_slice.len() != 64 {
            return false;
        }
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig_slice[..32]);
        s_bytes.copy_from_slice(&sig_slice[32..64]);

        // Strict RFC 8032 canonical S < L check (rejects malleable signatures).
        let Some(s_scalar) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
            return false;
        };
        let r_point = CompressedEdwardsY(r_bytes).decompress();
        if r_point.is_none() {
            return false;
        }

        let hram_bytes = pipe_pq::sha512_3(&r_bytes, &cached.bytes, sign_buf);
        let hram = Scalar::from_bytes_mod_order_wide(&hram_bytes);

        let rb = &rand_bytes[r_idx * 16..(r_idx + 1) * 16];
        r_idx += 1;
        let z_u128 = u128::from_le_bytes(rb.try_into().unwrap()) | 1;
        let z = Scalar::from(z_u128);

        b_coeff += z * s_scalar;
        scalars.push(z);
        points.push(r_point);

        if all_same_key {
            a_coeff += z * hram;
        } else {
            scalars.push(z * hram);
            points.push(Some(cached.point));
        }
    }

    scalars.push(-b_coeff);
    points.push(Some(ED25519_BASEPOINT_POINT));
    if all_same_key {
        let Some(fk) = first_key else {
            return false;
        };
        scalars.push(a_coeff);
        points.push(Some(fk.point));
    }

    EdwardsPoint::optional_multiscalar_mul(scalars, points).is_some_and(|pt| pt.is_identity())
}

/// Verify a `SignedFrame` against an already-validated non-weak `VerifyingKey` using hardware
/// SHA-256 and a caller-owned reusable scratch buffer.
pub fn verify_signed_frame_with_vk(
    vk: &VerifyingKey,
    frame: &SignedFrame,
    sign_buf: &mut Vec<u8>,
) -> Result<()> {
    let sig_bytes: [u8; 64] =
        frame.origin_sig.as_slice().try_into().map_err(|_| {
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

/// Verify a `SlotSummary` against an already-validated non-weak `VerifyingKey` using a
/// caller-owned reusable scratch buffer.
pub fn verify_slot_summary_with_vk(
    vk: &VerifyingKey,
    summary: &SlotSummary,
    sign_buf: &mut Vec<u8>,
) -> Result<()> {
    let sig_bytes: [u8; 64] =
        summary.origin_sig.as_slice().try_into().map_err(|_| {
            StreamError::Integrity("SlotSummary origin_sig must be 64 bytes".into())
        })?;
    let root: [u8; 32] =
        summary.items_root.as_slice().try_into().map_err(|_| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::PAYLOAD_KIND_SHRED;

    fn make_signed_frame(key: &SigningKey, seq_no: u64, payload: Vec<u8>) -> SignedFrame {
        let origin_pk = hex::encode(key.verifying_key().to_bytes());
        let slot = 420_000_000 + seq_no / 32;
        let ts_ms = 1_760_000_000_000 + seq_no as i64;
        let msg = stream_frame_signing_bytes(
            "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries",
            slot,
            seq_no,
            ts_ms,
            PAYLOAD_KIND_SHRED,
            &payload,
        );
        let sig = key.sign(&msg).to_bytes().to_vec();
        SignedFrame {
            feed_id: "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries".into(),
            slot,
            seq_no,
            origin_ts_ms: ts_ms,
            payload_kind: PAYLOAD_KIND_SHRED,
            payload,
            origin_pubkey: origin_pk,
            origin_sig: sig,
            flags: 0,
        }
    }

    #[test]
    fn single_key_and_multi_key_batch_verify_accept_valid_and_pinpoint_exact_tamper() {
        let key_a = SigningKey::from_bytes(&[0x41; 32]);
        let key_b = SigningKey::from_bytes(&[0x42; 32]);
        let pk_a = hex::encode(key_a.verifying_key().to_bytes());
        let pk_b = hex::encode(key_b.verifying_key().to_bytes());
        let trusted: HashSet<String> = [pk_a, pk_b].into_iter().collect();
        let mut cache = OriginKeyCache::from_trusted(&trusted);

        // 1. Valid 64-frame single-key batch passes multi-scalar verification.
        let mut batch: Vec<(StreamServerMessage, usize)> = (1..=64u64)
            .map(|i| {
                let f = make_signed_frame(&key_a, i, vec![(i & 0xff) as u8; 128]);
                (StreamServerMessage::Frame(f), 200)
            })
            .collect();
        let keys: Vec<_> = batch
            .iter()
            .map(|(m, _)| match m {
                StreamServerMessage::Frame(f) => Some(
                    cache
                        .resolve_key(&f.origin_pubkey)
                        .map_err(|e| e.to_string()),
                ),
                _ => None,
            })
            .collect();
        let mut sign_buf = Vec::new();
        assert!(
            verify_server_message_slice_batched(&batch, &keys, 0, batch.len(), &mut sign_buf)
                .is_none()
        );

        // 2. Flipping a single bit in frame #37 is caught and pinpoints exact index 37!
        if let StreamServerMessage::Frame(ref mut f) = batch[37].0 {
            f.payload[17] ^= 0x01;
        }
        let err = verify_server_message_slice_batched(&batch, &keys, 0, batch.len(), &mut sign_buf);
        assert_eq!(err.as_ref().map(|(i, _)| *i), Some(37));

        // Restore frame #37 and corrupt S >= L (non-canonical malleable scalar) at index #12.
        if let StreamServerMessage::Frame(ref mut f) = batch[37].0 {
            f.payload[17] ^= 0x01;
        }
        if let StreamServerMessage::Frame(ref mut f) = batch[12].0 {
            f.origin_sig[32..64].fill(0xff);
        }
        let err2 =
            verify_server_message_slice_batched(&batch, &keys, 0, batch.len(), &mut sign_buf);
        assert_eq!(err2.as_ref().map(|(i, _)| *i), Some(12));

        // 3. Mixed multi-key valid batch passes too.
        let mixed: Vec<(StreamServerMessage, usize)> = (1..=16u64)
            .map(|i| {
                let k = if i % 2 == 0 { &key_a } else { &key_b };
                (
                    StreamServerMessage::Frame(make_signed_frame(k, i, vec![i as u8; 64])),
                    100,
                )
            })
            .collect();
        let mixed_keys: Vec<_> = mixed
            .iter()
            .map(|(m, _)| match m {
                StreamServerMessage::Frame(f) => Some(
                    cache
                        .resolve_key(&f.origin_pubkey)
                        .map_err(|e| e.to_string()),
                ),
                _ => None,
            })
            .collect();
        assert!(verify_server_message_slice_batched(
            &mixed,
            &mixed_keys,
            0,
            mixed.len(),
            &mut sign_buf
        )
        .is_none());
    }
}
