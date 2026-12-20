//! Direct-to-Edge Solana gRPC StreamRouter (`/pipe.edge.v1.StreamRouter/Subscribe`).
//!
//! Serves authenticated, end-to-end verifiable Solana gRPC streaming over mutual PQ TLS 1.3
//! (`X25519MLKEM768` + `h2`) with optional `zstd` frame compression:
//! - Strictly verifies an ephemeral Ed25519 mTLS client certificate (`CertificateVerify`) bound
//!   to a short-lived Witness-signed `StreamSessionGrant` (Ed25519 + ML-DSA-65) in header
//!   `x-pipe-stream-grant`. Customer `psol_` API keys and PII NEVER touch Pipe Edge nodes.
//! - Rejects cross-node grant replay (`grant.allowed_nodes` must contain this node's pubkey).
//! - Supports BOTH shared canonical 1-to-N feeds (`shredstream`, `trader_signals`, `geyser_shared`)
//!   AND edge-side local Yellowstone Geyser filtering (`geyser_filtered`: 1 upstream firehose per
//!   Pipe node -> per-subscriber atomic `GeyserFilter` with live `FilterUpdate`, preserving
//!   `SignedFrame.payload` and `origin_sig` untouched!).
//! - Answers client `Ping` messages locally in `<0.1ms` with live `(head_slot, origin_lag_ms)`
//!   so SDKs can race top-3 nodes on total tip latency (`origin_lag_ms + edge_rtt`).
//! - Enforces client-countersigned `DeliveryReceipt` accounting and batches verified receipts to
//!   Lattice `POST /v1/edge/stream/receipts` signed with `x-pipe-node-*` (Ed25519 + ML-DSA-65).

use crate::envelope::{
    grpc_stream_feed_key, sign_node_origin_request, sign_node_origin_request_pq,
    HDR_NODE_PQ_PUBKEY, HDR_NODE_PQ_SIG, HDR_NODE_PUBKEY, HDR_NODE_SIG, HDR_NODE_TS,
};
use crate::error::{EdgeError, Result};
use crate::grpc_fanout::{
    drain_grpc_frames_each_with_decompressor, encode_grpc_frame, encode_grpc_frame_maybe_zstd,
    grpc_status_trailers, parse_stream_grpc_encoding, GrpcFanoutHub, GrpcFeedEvent,
    GrpcStreamEncoding, SubscriberLimits,
};
use crate::policy::{EdgeOriginRoute, EdgeRouteKind, SignedEdgePolicy};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use pipe_bittorrent::manifest::TrustedWitnessKeySet;
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_pq::mldsa::{PqDetachedSignature, ML_DSA_65_ALG};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, watch};

pub const STREAM_ROUTER_PATH: &str = "/pipe.edge.v1.StreamRouter/Subscribe";
pub const HDR_STREAM_GRANT: &str = "x-pipe-stream-grant";
pub const STREAM_GRANT_SIGNING_DOMAIN: &str = "pipe-edge-stream-grant-v1\n";
pub const STREAM_RECEIPT_SIGNING_DOMAIN: &str = "pipe-edge-stream-receipt-v1\n";
pub const STREAM_FRAME_SIGNING_DOMAIN: &str = "pipe-edge-stream-frame-v1\n";
pub const STREAM_SLOT_SUMMARY_SIGNING_DOMAIN: &str = "pipe-edge-stream-slot-v1\n";

pub const PAYLOAD_KIND_SHRED: u32 = 1;
pub const PAYLOAD_KIND_TRADER_SIGNAL: u32 = 2;
pub const PAYLOAD_KIND_GEYSER_UPDATE: u32 = 3;

pub const FRAME_FLAG_FILTERED_SUBSET: u32 = 0x01;
pub const FRAME_FLAG_LEADER_SIGNED_SHRED: u32 = 0x02;

pub const MAX_GRANT_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_GRANT_TTL_MS: i64 = 60 * 60 * 1000;
pub const MAX_CLIENT_CONTROL_FRAME_BYTES: usize = 1024 * 1024;
pub const UNRECEIPTED_GRACE_BYTES: u64 = 16 * 1024 * 1024;
const RECEIPT_FLUSH_INTERVAL: Duration = Duration::from_secs(10);
const MAX_PENDING_RECEIPTS: usize = 4096;
const RECEIPT_BATCH_SIZE: usize = 64;
const DOWNSTREAM_CHANNEL_CAPACITY: usize = 512;
const DOWNSTREAM_COALESCE_MAX_BYTES: usize = 64 * 1024;
const DOWNSTREAM_COALESCE_MAX_FRAMES: usize = 64;

/// Witness-signed short-lived mTLS session grant minted by Lattice `POST /v1/solana/stream/session`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSessionGrant {
    pub v: u32,
    pub session_id: String,
    pub client_pubkey: String,
    pub allowed_nodes: Vec<String>,
    pub allowed_feeds: Vec<String>,
    pub max_streams: u32,
    pub max_bytes: u64,
    pub dual_stream: bool,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_max_cu: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_max_map_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_config_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_owner_scope: Option<String>,
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

impl StreamSessionGrant {
    pub fn canonical_signing_message(&self) -> String {
        let base = format!(
            "{}{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            STREAM_GRANT_SIGNING_DOMAIN,
            self.v,
            self.session_id,
            self.client_pubkey,
            self.allowed_nodes.join(","),
            self.allowed_feeds.join(","),
            self.max_streams,
            self.max_bytes,
            self.dual_stream,
            self.issued_at_ms,
            self.expires_at_ms,
        );
        if self.program_id.is_none() && self.program_sha256.is_none() {
            return base;
        }
        let cfg_raw = self.program_config_b64.as_deref().unwrap_or("");
        let cfg_hash = hex::encode(Sha256::digest(cfg_raw.as_bytes()));
        format!(
            "{base}\nprog\n{}\n{}\n{}\n{}\n{}\n{cfg_hash}",
            self.program_id.as_deref().unwrap_or(""),
            self.program_sha256.as_deref().unwrap_or(""),
            self.program_max_cu.unwrap_or(0),
            self.program_max_map_bytes.unwrap_or(0),
            self.program_owner_scope.as_deref().unwrap_or(""),
        )
    }

    /// Parse `x-pipe-stream-grant` header value (base64url no-pad, base64url padded, standard
    /// base64, or raw JSON) bounded strictly to [`MAX_GRANT_HEADER_BYTES`].
    pub fn decode_header(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_GRANT_HEADER_BYTES {
            return Err(EdgeError::Rejected(
                "missing or oversized x-pipe-stream-grant header".into(),
            ));
        }
        let json_bytes = if trimmed.starts_with('{') {
            trimmed.as_bytes().to_vec()
        } else {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(trimmed)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
                .map_err(|_| {
                    EdgeError::Rejected("invalid base64 x-pipe-stream-grant header".into())
                })?
        };
        if json_bytes.len() > MAX_GRANT_HEADER_BYTES {
            return Err(EdgeError::Rejected(
                "decoded x-pipe-stream-grant exceeds size cap".into(),
            ));
        }
        serde_json::from_slice(&json_bytes)
            .map_err(|e| EdgeError::Rejected(format!("malformed StreamSessionGrant JSON: {e}")))
    }

    /// Strictly verify grant authenticity (Witness Ed25519 + ML-DSA-65), mTLS client binding,
    /// node authorization, and short-lived TTL completely offline with zero Lattice RTT.
    pub fn verify_offline(
        &self,
        tls_client_pubkey_hex: &str,
        this_node_pubkey_hex: &str,
        witness_keys: &TrustedWitnessKeySet,
        trusted_pq_sha256: &[String],
        require_pq: bool,
        now_ms: i64,
    ) -> Result<()> {
        if self.v != 1 {
            return Err(EdgeError::Rejected(format!(
                "unsupported StreamSessionGrant version {}",
                self.v
            )));
        }
        if self.session_id.is_empty()
            || self.session_id.len() > 128
            || !self
                .session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(EdgeError::Rejected(
                "invalid StreamSessionGrant session_id".into(),
            ));
        }
        if self.max_streams == 0 || self.max_streams > 64 {
            return Err(EdgeError::Rejected(
                "invalid StreamSessionGrant max_streams".into(),
            ));
        }
        if self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms.saturating_sub(self.issued_at_ms) > MAX_GRANT_TTL_MS
        {
            return Err(EdgeError::Rejected(
                "StreamSessionGrant TTL exceeds 60 minute cap".into(),
            ));
        }
        if now_ms < self.issued_at_ms.saturating_sub(60_000) || now_ms >= self.expires_at_ms {
            return Err(EdgeError::Rejected(
                "StreamSessionGrant expired or not yet valid".into(),
            ));
        }
        if !self
            .client_pubkey
            .eq_ignore_ascii_case(tls_client_pubkey_hex)
        {
            return Err(EdgeError::Rejected(
                "mTLS client certificate pubkey does not match StreamSessionGrant.client_pubkey"
                    .into(),
            ));
        }
        if !self
            .allowed_nodes
            .iter()
            .any(|n| n.eq_ignore_ascii_case(this_node_pubkey_hex))
        {
            return Err(EdgeError::Rejected(
                "StreamSessionGrant does not authorize this Pipe Edge node".into(),
            ));
        }

        if self.program_id.is_some() || self.program_sha256.is_some() {
            let pid = self
                .program_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or_else(|| {
                    EdgeError::Rejected("StreamSessionGrant missing program_id".into())
                })?;
            let _ = pid;
            let sha = self
                .program_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| {
                    EdgeError::Rejected("StreamSessionGrant invalid program_sha256".into())
                })?;
            let _ = sha;
            if let Some(ref cfg_b64) = self.program_config_b64 {
                if !cfg_b64.is_empty() {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(cfg_b64.trim())
                        .map_err(|_| {
                            EdgeError::Rejected(
                                "StreamSessionGrant invalid program_config_b64".into(),
                            )
                        })?;
                    if decoded.len() > pipe_sbpf::MAX_CONFIG_BYTES {
                        return Err(EdgeError::Rejected(
                            "StreamSessionGrant program config exceeds 8 KiB cap".into(),
                        ));
                    }
                }
            }
        }

        let pk_norm = self.public_key_hex.trim().to_ascii_lowercase();
        if !witness_keys
            .ed25519_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&pk_norm))
        {
            return Err(EdgeError::Rejected(
                "StreamSessionGrant witness key is not trusted".into(),
            ));
        }
        let msg = self.canonical_signing_message();
        verify_ed25519_strict_hex(&pk_norm, &self.signature_hex, msg.as_bytes())?;

        match &self.pq_signature {
            Some(pq) => {
                if !pq.algorithm.eq_ignore_ascii_case(ML_DSA_65_ALG) {
                    return Err(EdgeError::Rejected(format!(
                        "unsupported StreamSessionGrant PQ algorithm '{}'",
                        pq.algorithm
                    )));
                }
                if require_pq && trusted_pq_sha256.is_empty() {
                    return Err(EdgeError::Rejected(
                        "PQ witness pin list empty while PQ verification is required".into(),
                    ));
                }
                if !trusted_pq_sha256.is_empty() {
                    let pq_pk_bytes = hex::decode(pq.pubkey_hex.trim()).map_err(|_| {
                        EdgeError::Rejected("invalid ML-DSA-65 pubkey hex in grant".into())
                    })?;
                    let fp = hex::encode(Sha256::digest(&pq_pk_bytes));
                    if !trusted_pq_sha256
                        .iter()
                        .any(|pin| pin.eq_ignore_ascii_case(&fp))
                    {
                        return Err(EdgeError::Rejected(
                            "StreamSessionGrant ML-DSA-65 witness key is not pinned".into(),
                        ));
                    }
                }
                pipe_pq::mldsa::verify_mldsa65_hex(
                    pq.pubkey_hex.trim(),
                    pq.signature_hex.trim(),
                    msg.as_bytes(),
                )
                .map_err(|e| {
                    EdgeError::Rejected(format!(
                        "StreamSessionGrant ML-DSA-65 signature invalid: {e}"
                    ))
                })?;
            }
            None if require_pq => {
                return Err(EdgeError::Rejected(
                    "StreamSessionGrant missing required ML-DSA-65 witness signature".into(),
                ));
            }
            None => {}
        }

        Ok(())
    }
}

pub fn verify_ed25519_strict_hex(pk_hex: &str, sig_hex: &str, msg: &[u8]) -> Result<()> {
    let pk_bytes: [u8; 32] = hex::decode(pk_hex.trim())
        .map_err(|_| EdgeError::Rejected("invalid Ed25519 pubkey hex".into()))?
        .try_into()
        .map_err(|_| EdgeError::Rejected("Ed25519 pubkey must be 32 bytes".into()))?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex.trim())
        .map_err(|_| EdgeError::Rejected("invalid Ed25519 signature hex".into()))?
        .try_into()
        .map_err(|_| EdgeError::Rejected("Ed25519 signature must be 64 bytes".into()))?;
    verify_ed25519_strict_bytes(&pk_bytes, &sig_bytes, msg)
}

pub fn verify_ed25519_strict_bytes(pk: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(pk)
        .map_err(|_| EdgeError::Rejected("invalid Ed25519 curve point".into()))?;
    if vk.is_weak() {
        return Err(EdgeError::Rejected(
            "rejected weak small-order Ed25519 key".into(),
        ));
    }
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(msg, &signature)
        .map_err(|_| EdgeError::Rejected("invalid Ed25519 signature".into()))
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

pub fn stream_frame_signing_bytes(
    feed_id: &str,
    slot: u64,
    seq_no: u64,
    origin_ts_ms: i64,
    payload_kind: u32,
    payload: &[u8],
) -> Vec<u8> {
    let payload_hash = pipe_pq::sha256(payload);
    let mut out = Vec::with_capacity(
        STREAM_FRAME_SIGNING_DOMAIN.len() + feed_id.len() + 1 + 8 + 8 + 8 + 4 + 32,
    );
    out.extend_from_slice(STREAM_FRAME_SIGNING_DOMAIN.as_bytes());
    out.extend_from_slice(feed_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(&seq_no.to_be_bytes());
    out.extend_from_slice(&origin_ts_ms.to_be_bytes());
    out.extend_from_slice(&payload_kind.to_be_bytes());
    out.extend_from_slice(&payload_hash);
    out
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
    out.extend_from_slice(STREAM_SLOT_SUMMARY_SIGNING_DOMAIN.as_bytes());
    out.extend_from_slice(feed_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(&last_seq_no.to_be_bytes());
    out.extend_from_slice(&total_items.to_be_bytes());
    out.extend_from_slice(items_root);
    out
}

// ---------------------------------------------------------------------------
// Canonical Proto3 wire codec matching `proto/pipe_edge_stream.proto`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeyserFilter {
    pub accounts: Vec<String>,
    pub programs: Vec<String>,
    pub owners: Vec<String>,
    pub slots: bool,
    pub transactions: bool,
    pub account_updates: bool,
    pub blocks: bool,
    pub include_votes: bool,
    pub include_failed: bool,
    pub commitment: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub feed_kind: String,
    pub upstream_path: String,
    pub initial_subscribe_payload: Vec<u8>,
    pub filter: Option<GeyserFilter>,
    pub from_slot: u64,
    pub want_zstd: bool,
    pub stream_slot: u32,
    pub program_id: String,
    pub program_sha256: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingMsg {
    pub id: i64,
    pub client_ts_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryReceiptMsg {
    pub session_id: String,
    pub node_pubkey: String,
    pub feed_id: String,
    pub seq_high_water: u64,
    pub frames_received: u64,
    pub bytes_received: u64,
    pub ts_ms: i64,
    pub client_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamClientMessage {
    Subscribe(SubscribeRequest),
    FilterUpdate(GeyserFilter),
    Ping(PingMsg),
    Receipt(DeliveryReceiptMsg),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedFrameMsg {
    pub feed_id: String,
    pub slot: u64,
    pub seq_no: u64,
    pub origin_ts_ms: i64,
    pub payload_kind: u32,
    pub payload: Vec<u8>,
    pub origin_pubkey: String,
    pub origin_sig: Vec<u8>,
    pub flags: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PongMsg {
    pub id: i64,
    pub client_ts_ms: i64,
    pub node_ts_ms: i64,
    pub head_slot: u64,
    pub origin_lag_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotSummaryMsg {
    pub feed_id: String,
    pub slot: u64,
    pub last_seq_no: u64,
    pub total_items: u32,
    pub items_root: Vec<u8>,
    pub origin_pubkey: String,
    pub origin_sig: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamErrorMsg {
    pub code: u32,
    pub message: String,
    pub fatal: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamServerMessage {
    Frame(SignedFrameMsg),
    Pong(PongMsg),
    SlotSummary(SlotSummaryMsg),
    Error(StreamErrorMsg),
}

fn pb_push_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn pb_push_tag(buf: &mut Vec<u8>, field: u32, wire_type: u8) {
    pb_push_varint(buf, ((field as u64) << 3) | (wire_type as u64));
}

fn pb_push_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    pb_push_tag(buf, field, 2);
    pb_push_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn pb_push_submsg(buf: &mut Vec<u8>, field: u32, sub: &[u8]) {
    pb_push_tag(buf, field, 2);
    pb_push_varint(buf, sub.len() as u64);
    buf.extend_from_slice(sub);
}

fn pb_push_u64(buf: &mut Vec<u8>, field: u32, v: u64) {
    if v == 0 {
        return;
    }
    pb_push_tag(buf, field, 0);
    pb_push_varint(buf, v);
}

fn pb_push_i64(buf: &mut Vec<u8>, field: u32, v: i64) {
    if v == 0 {
        return;
    }
    pb_push_tag(buf, field, 0);
    pb_push_varint(buf, v as u64);
}

fn pb_push_u32(buf: &mut Vec<u8>, field: u32, v: u32) {
    if v == 0 {
        return;
    }
    pb_push_tag(buf, field, 0);
    pb_push_varint(buf, v as u64);
}

fn pb_push_bool(buf: &mut Vec<u8>, field: u32, v: bool) {
    if !v {
        return;
    }
    pb_push_tag(buf, field, 0);
    buf.push(1);
}

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(EdgeError::Rejected("protobuf varint overflow".into()));
        }
    }
    Err(EdgeError::Rejected("truncated protobuf varint".into()))
}

fn pb_read_len_delim<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = pb_read_varint(data, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| EdgeError::Rejected("truncated protobuf length-delimited field".into()))?;
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn pb_skip_field(data: &[u8], pos: &mut usize, wire_type: u8) -> Result<()> {
    match wire_type {
        0 => {
            let _ = pb_read_varint(data, pos)?;
            Ok(())
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| EdgeError::Rejected("truncated 64-bit protobuf field".into()))?;
            Ok(())
        }
        2 => {
            let _ = pb_read_len_delim(data, pos)?;
            Ok(())
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| EdgeError::Rejected("truncated 32-bit protobuf field".into()))?;
            Ok(())
        }
        other => Err(EdgeError::Rejected(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

pub fn encode_geyser_filter(f: &GeyserFilter) -> Vec<u8> {
    let mut out = Vec::new();
    for a in &f.accounts {
        pb_push_bytes(&mut out, 1, a.as_bytes());
    }
    for p in &f.programs {
        pb_push_bytes(&mut out, 2, p.as_bytes());
    }
    for o in &f.owners {
        pb_push_bytes(&mut out, 3, o.as_bytes());
    }
    pb_push_bool(&mut out, 4, f.slots);
    pb_push_bool(&mut out, 5, f.transactions);
    pb_push_bool(&mut out, 6, f.account_updates);
    pb_push_bool(&mut out, 7, f.blocks);
    pb_push_bool(&mut out, 8, f.include_votes);
    pb_push_bool(&mut out, 9, f.include_failed);
    pb_push_bytes(&mut out, 10, f.commitment.as_bytes());
    out
}

pub fn decode_geyser_filter(data: &[u8]) -> Result<GeyserFilter> {
    let mut out = GeyserFilter::default();
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wt = (tag & 7) as u8;
        match (field, wt) {
            (1, 2) => {
                if out.accounts.len() >= 1024 {
                    return Err(EdgeError::Rejected("too many filter accounts".into()));
                }
                let s = std::str::from_utf8(pb_read_len_delim(data, &mut pos)?)
                    .map_err(|_| EdgeError::Rejected("invalid UTF-8 filter account".into()))?;
                out.accounts.push(s.to_owned());
            }
            (2, 2) => {
                if out.programs.len() >= 256 {
                    return Err(EdgeError::Rejected("too many filter programs".into()));
                }
                let s = std::str::from_utf8(pb_read_len_delim(data, &mut pos)?)
                    .map_err(|_| EdgeError::Rejected("invalid UTF-8 filter program".into()))?;
                out.programs.push(s.to_owned());
            }
            (3, 2) => {
                if out.owners.len() >= 256 {
                    return Err(EdgeError::Rejected("too many filter owners".into()));
                }
                let s = std::str::from_utf8(pb_read_len_delim(data, &mut pos)?)
                    .map_err(|_| EdgeError::Rejected("invalid UTF-8 filter owner".into()))?;
                out.owners.push(s.to_owned());
            }
            (4, 0) => out.slots = pb_read_varint(data, &mut pos)? != 0,
            (5, 0) => out.transactions = pb_read_varint(data, &mut pos)? != 0,
            (6, 0) => out.account_updates = pb_read_varint(data, &mut pos)? != 0,
            (7, 0) => out.blocks = pb_read_varint(data, &mut pos)? != 0,
            (8, 0) => out.include_votes = pb_read_varint(data, &mut pos)? != 0,
            (9, 0) => out.include_failed = pb_read_varint(data, &mut pos)? != 0,
            (10, 2) => {
                let s = std::str::from_utf8(pb_read_len_delim(data, &mut pos)?)
                    .map_err(|_| EdgeError::Rejected("invalid UTF-8 filter commitment".into()))?;
                out.commitment = s.to_owned();
            }
            _ => pb_skip_field(data, &mut pos, wt)?,
        }
    }
    Ok(out)
}

pub fn encode_stream_client_message(msg: &StreamClientMessage) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        StreamClientMessage::Subscribe(s) => {
            let mut sub = Vec::new();
            pb_push_bytes(&mut sub, 1, s.feed_kind.as_bytes());
            pb_push_bytes(&mut sub, 2, s.upstream_path.as_bytes());
            pb_push_bytes(&mut sub, 3, &s.initial_subscribe_payload);
            if let Some(ref f) = s.filter {
                let fb = encode_geyser_filter(f);
                pb_push_submsg(&mut sub, 4, &fb);
            }
            pb_push_u64(&mut sub, 5, s.from_slot);
            pb_push_bool(&mut sub, 6, s.want_zstd);
            pb_push_u32(&mut sub, 7, s.stream_slot);
            pb_push_bytes(&mut sub, 8, s.program_id.as_bytes());
            pb_push_bytes(&mut sub, 9, s.program_sha256.as_bytes());
            pb_push_submsg(&mut out, 1, &sub);
        }
        StreamClientMessage::FilterUpdate(f) => {
            let mut upd = Vec::new();
            let fb = encode_geyser_filter(f);
            pb_push_submsg(&mut upd, 1, &fb);
            pb_push_submsg(&mut out, 2, &upd);
        }
        StreamClientMessage::Ping(p) => {
            let mut ping = Vec::new();
            pb_push_i64(&mut ping, 1, p.id);
            pb_push_i64(&mut ping, 2, p.client_ts_ms);
            pb_push_submsg(&mut out, 3, &ping);
        }
        StreamClientMessage::Receipt(r) => {
            let mut rec = Vec::new();
            pb_push_bytes(&mut rec, 1, r.session_id.as_bytes());
            pb_push_bytes(&mut rec, 2, r.node_pubkey.as_bytes());
            pb_push_bytes(&mut rec, 3, r.feed_id.as_bytes());
            pb_push_u64(&mut rec, 4, r.seq_high_water);
            pb_push_u64(&mut rec, 5, r.frames_received);
            pb_push_u64(&mut rec, 6, r.bytes_received);
            pb_push_i64(&mut rec, 7, r.ts_ms);
            pb_push_bytes(&mut rec, 8, &r.client_sig);
            pb_push_submsg(&mut out, 4, &rec);
        }
    }
    out
}

pub fn decode_stream_client_message(data: &[u8]) -> Result<StreamClientMessage> {
    let mut pos = 0usize;
    let mut parsed: Option<StreamClientMessage> = None;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wt = (tag & 7) as u8;
        match (field, wt) {
            (1, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut req = SubscribeRequest::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            req.feed_kind = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| EdgeError::Rejected("invalid UTF-8 feed_kind".into()))?
                                .to_owned();
                        }
                        (2, 2) => {
                            req.upstream_path =
                                std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                    .map_err(|_| {
                                        EdgeError::Rejected("invalid UTF-8 upstream_path".into())
                                    })?
                                    .to_owned();
                        }
                        (3, 2) => {
                            req.initial_subscribe_payload =
                                pb_read_len_delim(sub, &mut sp)?.to_vec();
                        }
                        (4, 2) => {
                            req.filter =
                                Some(decode_geyser_filter(pb_read_len_delim(sub, &mut sp)?)?);
                        }
                        (5, 0) => req.from_slot = pb_read_varint(sub, &mut sp)?,
                        (6, 0) => req.want_zstd = pb_read_varint(sub, &mut sp)? != 0,
                        (7, 0) => req.stream_slot = pb_read_varint(sub, &mut sp)? as u32,
                        (8, 2) => {
                            req.program_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    EdgeError::Rejected("invalid UTF-8 program_id".into())
                                })?
                                .to_owned();
                        }
                        (9, 2) => {
                            req.program_sha256 =
                                std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                    .map_err(|_| {
                                        EdgeError::Rejected("invalid UTF-8 program_sha256".into())
                                    })?
                                    .to_owned();
                        }
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamClientMessage::Subscribe(req));
            }
            (2, 2) => {
                let upd = pb_read_len_delim(data, &mut pos)?;
                let mut up = 0usize;
                let mut filter = GeyserFilter::default();
                while up < upd.len() {
                    let utag = pb_read_varint(upd, &mut up)?;
                    let uf = (utag >> 3) as u32;
                    let uwt = (utag & 7) as u8;
                    match (uf, uwt) {
                        (1, 2) => {
                            filter = decode_geyser_filter(pb_read_len_delim(upd, &mut up)?)?;
                        }
                        _ => pb_skip_field(upd, &mut up, uwt)?,
                    }
                }
                parsed = Some(StreamClientMessage::FilterUpdate(filter));
            }
            (3, 2) => {
                let pb = pb_read_len_delim(data, &mut pos)?;
                let mut pp = 0usize;
                let mut ping = PingMsg::default();
                while pp < pb.len() {
                    let ptag = pb_read_varint(pb, &mut pp)?;
                    let pf = (ptag >> 3) as u32;
                    let pwt = (ptag & 7) as u8;
                    match (pf, pwt) {
                        (1, 0) => ping.id = pb_read_varint(pb, &mut pp)? as i64,
                        (2, 0) => ping.client_ts_ms = pb_read_varint(pb, &mut pp)? as i64,
                        _ => pb_skip_field(pb, &mut pp, pwt)?,
                    }
                }
                parsed = Some(StreamClientMessage::Ping(ping));
            }
            (4, 2) => {
                let rb = pb_read_len_delim(data, &mut pos)?;
                let mut rp = 0usize;
                let mut rec = DeliveryReceiptMsg::default();
                while rp < rb.len() {
                    let rtag = pb_read_varint(rb, &mut rp)?;
                    let rf = (rtag >> 3) as u32;
                    let rwt = (rtag & 7) as u8;
                    match (rf, rwt) {
                        (1, 2) => {
                            rec.session_id = std::str::from_utf8(pb_read_len_delim(rb, &mut rp)?)
                                .map_err(|_| {
                                    EdgeError::Rejected("invalid UTF-8 receipt.session_id".into())
                                })?
                                .to_owned();
                        }
                        (2, 2) => {
                            rec.node_pubkey = std::str::from_utf8(pb_read_len_delim(rb, &mut rp)?)
                                .map_err(|_| {
                                    EdgeError::Rejected("invalid UTF-8 receipt.node_pubkey".into())
                                })?
                                .to_owned();
                        }
                        (3, 2) => {
                            rec.feed_id = std::str::from_utf8(pb_read_len_delim(rb, &mut rp)?)
                                .map_err(|_| {
                                    EdgeError::Rejected("invalid UTF-8 receipt.feed_id".into())
                                })?
                                .to_owned();
                        }
                        (4, 0) => rec.seq_high_water = pb_read_varint(rb, &mut rp)?,
                        (5, 0) => rec.frames_received = pb_read_varint(rb, &mut rp)?,
                        (6, 0) => rec.bytes_received = pb_read_varint(rb, &mut rp)?,
                        (7, 0) => rec.ts_ms = pb_read_varint(rb, &mut rp)? as i64,
                        (8, 2) => rec.client_sig = pb_read_len_delim(rb, &mut rp)?.to_vec(),
                        _ => pb_skip_field(rb, &mut rp, rwt)?,
                    }
                }
                parsed = Some(StreamClientMessage::Receipt(rec));
            }
            _ => pb_skip_field(data, &mut pos, wt)?,
        }
    }
    parsed.ok_or_else(|| EdgeError::Rejected("empty StreamClientMessage".into()))
}

pub fn encode_stream_server_message(msg: &StreamServerMessage) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        StreamServerMessage::Frame(f) => {
            let mut sub = Vec::with_capacity(f.payload.len() + 192);
            pb_push_bytes(&mut sub, 1, f.feed_id.as_bytes());
            pb_push_u64(&mut sub, 2, f.slot);
            pb_push_u64(&mut sub, 3, f.seq_no);
            pb_push_i64(&mut sub, 4, f.origin_ts_ms);
            pb_push_u32(&mut sub, 5, f.payload_kind);
            pb_push_bytes(&mut sub, 6, &f.payload);
            pb_push_bytes(&mut sub, 7, f.origin_pubkey.as_bytes());
            pb_push_bytes(&mut sub, 8, &f.origin_sig);
            pb_push_u32(&mut sub, 9, f.flags);
            pb_push_submsg(&mut out, 1, &sub);
        }
        StreamServerMessage::Pong(p) => {
            let mut sub = Vec::with_capacity(48);
            pb_push_i64(&mut sub, 1, p.id);
            pb_push_i64(&mut sub, 2, p.client_ts_ms);
            pb_push_i64(&mut sub, 3, p.node_ts_ms);
            pb_push_u64(&mut sub, 4, p.head_slot);
            pb_push_i64(&mut sub, 5, p.origin_lag_ms);
            pb_push_submsg(&mut out, 2, &sub);
        }
        StreamServerMessage::SlotSummary(s) => {
            let mut sub = Vec::with_capacity(200);
            pb_push_bytes(&mut sub, 1, s.feed_id.as_bytes());
            pb_push_u64(&mut sub, 2, s.slot);
            pb_push_u64(&mut sub, 3, s.last_seq_no);
            pb_push_u32(&mut sub, 4, s.total_items);
            pb_push_bytes(&mut sub, 5, &s.items_root);
            pb_push_bytes(&mut sub, 6, s.origin_pubkey.as_bytes());
            pb_push_bytes(&mut sub, 7, &s.origin_sig);
            pb_push_submsg(&mut out, 3, &sub);
        }
        StreamServerMessage::Error(e) => {
            let mut sub = Vec::with_capacity(e.message.len() + 16);
            pb_push_u32(&mut sub, 1, e.code);
            pb_push_bytes(&mut sub, 2, e.message.as_bytes());
            pb_push_bool(&mut sub, 3, e.fatal);
            pb_push_submsg(&mut out, 4, &sub);
        }
    }
    out
}

pub fn decode_stream_server_message(data: &[u8]) -> Result<StreamServerMessage> {
    let mut pos = 0usize;
    let mut parsed: Option<StreamServerMessage> = None;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wt = (tag & 7) as u8;
        match (field, wt) {
            (1, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut f = SignedFrameMsg::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            f.feed_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| EdgeError::Upstream("invalid UTF-8 feed_id".into()))?
                                .to_owned();
                        }
                        (2, 0) => f.slot = pb_read_varint(sub, &mut sp)?,
                        (3, 0) => f.seq_no = pb_read_varint(sub, &mut sp)?,
                        (4, 0) => f.origin_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (5, 0) => f.payload_kind = pb_read_varint(sub, &mut sp)? as u32,
                        (6, 2) => f.payload = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (7, 2) => {
                            f.origin_pubkey = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    EdgeError::Upstream("invalid UTF-8 origin_pubkey".into())
                                })?
                                .to_owned();
                        }
                        (8, 2) => f.origin_sig = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (9, 0) => f.flags = pb_read_varint(sub, &mut sp)? as u32,
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::Frame(f));
            }
            (2, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut p = PongMsg::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 0) => p.id = pb_read_varint(sub, &mut sp)? as i64,
                        (2, 0) => p.client_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (3, 0) => p.node_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (4, 0) => p.head_slot = pb_read_varint(sub, &mut sp)?,
                        (5, 0) => p.origin_lag_ms = pb_read_varint(sub, &mut sp)? as i64,
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::Pong(p));
            }
            (3, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut s = SlotSummaryMsg::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            s.feed_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    EdgeError::Upstream("invalid UTF-8 summary feed_id".into())
                                })?
                                .to_owned();
                        }
                        (2, 0) => s.slot = pb_read_varint(sub, &mut sp)?,
                        (3, 0) => s.last_seq_no = pb_read_varint(sub, &mut sp)?,
                        (4, 0) => s.total_items = pb_read_varint(sub, &mut sp)? as u32,
                        (5, 2) => s.items_root = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (6, 2) => {
                            s.origin_pubkey = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    EdgeError::Upstream(
                                        "invalid UTF-8 summary origin_pubkey".into(),
                                    )
                                })?
                                .to_owned();
                        }
                        (7, 2) => s.origin_sig = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::SlotSummary(s));
            }
            (4, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut e = StreamErrorMsg::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 0) => e.code = pb_read_varint(sub, &mut sp)? as u32,
                        (2, 2) => {
                            e.message = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    EdgeError::Upstream("invalid UTF-8 error message".into())
                                })?
                                .to_owned();
                        }
                        (3, 0) => e.fatal = pb_read_varint(sub, &mut sp)? != 0,
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::Error(e));
            }
            _ => pb_skip_field(data, &mut pos, wt)?,
        }
    }
    parsed.ok_or_else(|| EdgeError::Upstream("empty StreamServerMessage".into()))
}

// ---------------------------------------------------------------------------
// Edge-Side Local Yellowstone Geyser Filter Demuxer (Parse-Once, O(tx_keys))
// ---------------------------------------------------------------------------

/// Pre-parsed metadata extracted ONCE per upstream Geyser frame and shared across all local
/// subscribers (`OnceLock` inside [`PreparedSignedFrame`]), eliminating per-subscriber Protobuf /
/// JSON re-parsing and reducing transaction account/program matching from `O(tx_bytes * accounts)`
/// to `O(tx_keys)`.
#[derive(Clone, Debug)]
pub enum ParsedGeyserMeta {
    ProtoAccount {
        pubkey: Option<[u8; 32]>,
        owner: Option<[u8; 32]>,
    },
    ProtoSlot {
        status: u8,
    },
    ProtoTransaction {
        is_vote: bool,
        has_err: bool,
        keys_32: Vec<[u8; 32]>,
    },
    ProtoBlock,
    JsonSlot {
        commitment: u8,
    },
    JsonBlock {
        commitment: u8,
    },
    JsonAccount {
        commitment: u8,
        account: Option<String>,
        pubkey: Option<String>,
        owner: Option<String>,
    },
    JsonTransaction {
        commitment: u8,
        is_vote: bool,
        has_err: bool,
        accounts: Vec<String>,
        programs: Vec<String>,
    },
    JsonOther {
        commitment: u8,
    },
    Invalid,
}

impl ParsedGeyserMeta {
    pub fn parse(payload: &[u8]) -> Self {
        if payload.is_empty() {
            return Self::Invalid;
        }
        if payload.first() == Some(&b'{') {
            return Self::parse_json(payload);
        }
        Self::parse_yellowstone_proto(payload)
    }

    fn parse_json(payload: &[u8]) -> Self {
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload) else {
            return Self::Invalid;
        };
        let Some(obj) = val.as_object() else {
            return Self::Invalid;
        };
        let commitment = obj
            .get("commitment")
            .and_then(|v| v.as_str())
            .map(|c| match c.to_ascii_lowercase().as_str() {
                "finalized" | "max" | "root" => 2,
                "confirmed" => 1,
                _ => 0,
            })
            .unwrap_or(2);
        let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or_else(|| {
            if obj.contains_key("account") || obj.contains_key("owner") {
                "account"
            } else if obj.contains_key("tx")
                || obj.contains_key("signature")
                || obj.contains_key("program")
                || obj.contains_key("programs")
            {
                "transaction"
            } else if obj.contains_key("blockhash") {
                "block"
            } else {
                "slot"
            }
        });
        match kind {
            "slot" => Self::JsonSlot { commitment },
            "block" => Self::JsonBlock { commitment },
            "account" => Self::JsonAccount {
                commitment,
                account: obj
                    .get("account")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                pubkey: obj
                    .get("pubkey")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                owner: obj.get("owner").and_then(|v| v.as_str()).map(str::to_owned),
            },
            "transaction" => {
                let is_vote = obj
                    .get("is_vote")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let has_err = obj.get("err").is_some_and(|v| !v.is_null());
                let mut accounts = Vec::new();
                if let Some(arr) = obj.get("accounts").and_then(|v| v.as_array()) {
                    accounts.extend(arr.iter().filter_map(|v| v.as_str()).map(str::to_owned));
                }
                if let Some(a) = obj.get("account").and_then(|v| v.as_str()) {
                    accounts.push(a.to_owned());
                }
                let mut programs = Vec::new();
                if let Some(p) = obj.get("program").and_then(|v| v.as_str()) {
                    programs.push(p.to_owned());
                }
                if let Some(arr) = obj.get("programs").and_then(|v| v.as_array()) {
                    programs.extend(arr.iter().filter_map(|v| v.as_str()).map(str::to_owned));
                }
                Self::JsonTransaction {
                    commitment,
                    is_vote,
                    has_err,
                    accounts,
                    programs,
                }
            }
            _ => Self::JsonOther { commitment },
        }
    }

    fn parse_yellowstone_proto(data: &[u8]) -> Self {
        let mut pos = 0usize;
        while pos < data.len() {
            let Ok(tag) = pb_read_varint(data, &mut pos) else {
                return Self::Invalid;
            };
            let field = (tag >> 3) as u32;
            let wt = (tag & 7) as u8;
            match (field, wt) {
                // SubscribeUpdate.account = 2
                (2, 2) => {
                    let Ok(sub) = pb_read_len_delim(data, &mut pos) else {
                        return Self::Invalid;
                    };
                    return Self::parse_proto_account(sub);
                }
                // SubscribeUpdate.slot = 3
                (3, 2) => {
                    let Ok(sub) = pb_read_len_delim(data, &mut pos) else {
                        return Self::Invalid;
                    };
                    return Self::parse_proto_slot(sub);
                }
                // SubscribeUpdate.transaction = 4
                (4, 2) => {
                    let Ok(sub) = pb_read_len_delim(data, &mut pos) else {
                        return Self::Invalid;
                    };
                    return Self::parse_proto_tx(sub);
                }
                // SubscribeUpdate.block = 5
                (5, 2) => {
                    if pb_read_len_delim(data, &mut pos).is_err() {
                        return Self::Invalid;
                    }
                    return Self::ProtoBlock;
                }
                _ => {
                    if pb_skip_field(data, &mut pos, wt).is_err() {
                        return Self::Invalid;
                    }
                }
            }
        }
        Self::Invalid
    }

    fn parse_proto_account(update_account: &[u8]) -> Self {
        let mut pos = 0usize;
        let mut pubkey: Option<[u8; 32]> = None;
        let mut owner: Option<[u8; 32]> = None;
        while pos < update_account.len() {
            let Ok(tag) = pb_read_varint(update_account, &mut pos) else {
                return Self::Invalid;
            };
            let field = (tag >> 3) as u32;
            let wt = (tag & 7) as u8;
            if field == 1 && wt == 2 {
                let Ok(info) = pb_read_len_delim(update_account, &mut pos) else {
                    return Self::Invalid;
                };
                let mut ip = 0usize;
                while ip < info.len() {
                    let Ok(itag) = pb_read_varint(info, &mut ip) else {
                        break;
                    };
                    let ifield = (itag >> 3) as u32;
                    let iwt = (itag & 7) as u8;
                    match (ifield, iwt) {
                        (1, 2) => {
                            if let Ok(b) = pb_read_len_delim(info, &mut ip) {
                                pubkey = <[u8; 32]>::try_from(b).ok();
                            }
                        }
                        (3, 2) => {
                            if let Ok(b) = pb_read_len_delim(info, &mut ip) {
                                owner = <[u8; 32]>::try_from(b).ok();
                            }
                        }
                        _ => {
                            if pb_skip_field(info, &mut ip, iwt).is_err() {
                                break;
                            }
                        }
                    }
                }
                return Self::ProtoAccount { pubkey, owner };
            } else if pb_skip_field(update_account, &mut pos, wt).is_err() {
                return Self::Invalid;
            }
        }
        Self::ProtoAccount { pubkey, owner }
    }

    fn parse_proto_slot(update_slot: &[u8]) -> Self {
        let mut pos = 0usize;
        let mut status = 0u8;
        while pos < update_slot.len() {
            let Ok(tag) = pb_read_varint(update_slot, &mut pos) else {
                break;
            };
            let field = (tag >> 3) as u32;
            let wt = (tag & 7) as u8;
            if field == 3 && wt == 0 {
                if let Ok(v) = pb_read_varint(update_slot, &mut pos) {
                    status = v.min(2) as u8;
                }
            } else if pb_skip_field(update_slot, &mut pos, wt).is_err() {
                break;
            }
        }
        Self::ProtoSlot { status }
    }

    fn parse_proto_tx(update_tx: &[u8]) -> Self {
        let mut pos = 0usize;
        let mut info_slice: Option<&[u8]> = None;
        while pos < update_tx.len() {
            let Ok(tag) = pb_read_varint(update_tx, &mut pos) else {
                break;
            };
            let field = (tag >> 3) as u32;
            let wt = (tag & 7) as u8;
            if field == 1 && wt == 2 {
                info_slice = pb_read_len_delim(update_tx, &mut pos).ok();
                break;
            } else if pb_skip_field(update_tx, &mut pos, wt).is_err() {
                break;
            }
        }
        let Some(info) = info_slice else {
            return Self::Invalid;
        };

        let mut ip = 0usize;
        let mut is_vote = false;
        let mut has_err = false;
        let mut keys_32: Vec<[u8; 32]> = Vec::with_capacity(24);
        let mut saw_message = false;
        let mut tx_bytes: &[u8] = &[];

        while ip < info.len() {
            let Ok(itag) = pb_read_varint(info, &mut ip) else {
                break;
            };
            let ifield = (itag >> 3) as u32;
            let iwt = (itag & 7) as u8;
            match (ifield, iwt) {
                (2, 0) => {
                    is_vote = pb_read_varint(info, &mut ip).unwrap_or(0) != 0;
                }
                (3, 2) => {
                    tx_bytes = pb_read_len_delim(info, &mut ip).unwrap_or(&[]);
                    // solana.storage.ConfirmedBlock.Transaction:
                    //   field 2 = Message { field 2 = repeated bytes account_keys (32B) }
                    let mut tp = 0usize;
                    while tp < tx_bytes.len() {
                        let Ok(ttag) = pb_read_varint(tx_bytes, &mut tp) else {
                            break;
                        };
                        let tf = (ttag >> 3) as u32;
                        let twt = (ttag & 7) as u8;
                        if tf == 2 && twt == 2 {
                            saw_message = true;
                            if let Ok(msg_bytes) = pb_read_len_delim(tx_bytes, &mut tp) {
                                let mut mp = 0usize;
                                while mp < msg_bytes.len() {
                                    let Ok(mtag) = pb_read_varint(msg_bytes, &mut mp) else {
                                        break;
                                    };
                                    let mf = (mtag >> 3) as u32;
                                    let mwt = (mtag & 7) as u8;
                                    if mf == 2 && mwt == 2 {
                                        if let Ok(kb) = pb_read_len_delim(msg_bytes, &mut mp) {
                                            if let Ok(arr) = <[u8; 32]>::try_from(kb) {
                                                keys_32.push(arr);
                                            }
                                        }
                                    } else if pb_skip_field(msg_bytes, &mut mp, mwt).is_err() {
                                        break;
                                    }
                                }
                            }
                        } else if pb_skip_field(tx_bytes, &mut tp, twt).is_err() {
                            break;
                        }
                    }
                }
                (4, 2) => {
                    let meta_bytes = pb_read_len_delim(info, &mut ip).unwrap_or(&[]);
                    // TransactionStatusMeta:
                    //   field 1  = err (TransactionError)
                    //   field 12 = repeated bytes loaded_writable_addresses (32B)
                    //   field 13 = repeated bytes loaded_readonly_addresses (32B)
                    let mut mp = 0usize;
                    while mp < meta_bytes.len() {
                        let Ok(mtag) = pb_read_varint(meta_bytes, &mut mp) else {
                            break;
                        };
                        let mf = (mtag >> 3) as u32;
                        let mwt = (mtag & 7) as u8;
                        match (mf, mwt) {
                            (1, 2) => {
                                if let Ok(err_b) = pb_read_len_delim(meta_bytes, &mut mp) {
                                    if !err_b.is_empty() {
                                        has_err = true;
                                    }
                                }
                            }
                            (12 | 13, 2) => {
                                if let Ok(kb) = pb_read_len_delim(meta_bytes, &mut mp) {
                                    if let Ok(arr) = <[u8; 32]>::try_from(kb) {
                                        keys_32.push(arr);
                                    }
                                }
                            }
                            _ => {
                                if pb_skip_field(meta_bytes, &mut mp, mwt).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                _ => {
                    if pb_skip_field(info, &mut ip, iwt).is_err() {
                        break;
                    }
                }
            }
        }

        // Safe fallback if a synthetic/custom tx payload placed 32B keys directly inside field 3
        // without wrapping in `Message` (still O(tx_bytes) once instead of O(tx_bytes * accounts)).
        if !saw_message && !tx_bytes.is_empty() {
            let mut tp = 0usize;
            while tp < tx_bytes.len() && keys_32.len() < 128 {
                let Ok(ttag) = pb_read_varint(tx_bytes, &mut tp) else {
                    break;
                };
                let twt = (ttag & 7) as u8;
                if twt == 2 {
                    if let Ok(kb) = pb_read_len_delim(tx_bytes, &mut tp) {
                        if let Ok(arr) = <[u8; 32]>::try_from(kb) {
                            keys_32.push(arr);
                        }
                    } else {
                        break;
                    }
                } else if pb_skip_field(tx_bytes, &mut tp, twt).is_err() {
                    break;
                }
            }
        }

        Self::ProtoTransaction {
            is_vote,
            has_err,
            keys_32,
        }
    }
}

/// Pre-compiled per-subscriber Yellowstone Geyser filter matching BOTH native Yellowstone
/// Protobuf `SubscribeUpdate` binary payloads AND JSON-bridged Geyser payloads without touching
/// a single byte of `SignedFrame.payload` or `origin_sig`.
#[derive(Clone, Debug)]
pub struct CompiledGeyserFilter {
    accounts_32: HashSet<[u8; 32]>,
    accounts_b58: HashSet<String>,
    programs_32: HashSet<[u8; 32]>,
    programs_b58: HashSet<String>,
    owners_32: HashSet<[u8; 32]>,
    owners_b58: HashSet<String>,
    slots: bool,
    transactions: bool,
    account_updates: bool,
    blocks: bool,
    include_votes: bool,
    include_failed: bool,
    /// `0 = processed`, `1 = confirmed`, `2 = finalized`.
    min_commitment: u8,
}

impl CompiledGeyserFilter {
    pub fn compile(filter: &GeyserFilter) -> Self {
        let mut accounts_32 = HashSet::new();
        let mut accounts_b58 = HashSet::new();
        for a in &filter.accounts {
            let trimmed = a.trim();
            if !trimmed.is_empty() {
                accounts_b58.insert(trimmed.to_owned());
                if let Ok(raw) = bs58::decode(trimmed).into_vec() {
                    if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                        accounts_32.insert(arr);
                    }
                }
            }
        }
        let mut programs_32 = HashSet::new();
        let mut programs_b58 = HashSet::new();
        for p in &filter.programs {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                programs_b58.insert(trimmed.to_owned());
                if let Ok(raw) = bs58::decode(trimmed).into_vec() {
                    if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                        programs_32.insert(arr);
                    }
                }
            }
        }
        let mut owners_32 = HashSet::new();
        let mut owners_b58 = HashSet::new();
        for o in &filter.owners {
            let trimmed = o.trim();
            if !trimmed.is_empty() {
                owners_b58.insert(trimmed.to_owned());
                if let Ok(raw) = bs58::decode(trimmed).into_vec() {
                    if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                        owners_32.insert(arr);
                    }
                }
            }
        }

        // If caller set accounts/programs/owners without explicitly enabling any kind flag,
        // enable account_updates + transactions intuitively so filter-only subscriptions work.
        let any_kind =
            filter.slots || filter.transactions || filter.account_updates || filter.blocks;
        let has_key_filter =
            !accounts_b58.is_empty() || !programs_b58.is_empty() || !owners_b58.is_empty();
        let (slots, transactions, account_updates, blocks) = if any_kind {
            (
                filter.slots,
                filter.transactions,
                filter.account_updates,
                filter.blocks,
            )
        } else if has_key_filter {
            (
                false,
                !accounts_b58.is_empty() || !programs_b58.is_empty(),
                !accounts_b58.is_empty() || !owners_b58.is_empty(),
                false,
            )
        } else {
            (true, true, true, true)
        };

        let min_commitment = match filter.commitment.trim().to_ascii_lowercase().as_str() {
            "finalized" | "max" | "root" => 2,
            "confirmed" => 1,
            _ => 0,
        };

        Self {
            accounts_32,
            accounts_b58,
            programs_32,
            programs_b58,
            owners_32,
            owners_b58,
            slots,
            transactions,
            account_updates,
            blocks,
            include_votes: filter.include_votes,
            include_failed: filter.include_failed,
            min_commitment,
        }
    }

    pub fn matches_payload(&self, payload: &[u8]) -> bool {
        self.matches_parsed(&ParsedGeyserMeta::parse(payload))
    }

    pub fn matches_parsed(&self, meta: &ParsedGeyserMeta) -> bool {
        match meta {
            ParsedGeyserMeta::ProtoAccount { pubkey, owner } => {
                if !self.account_updates {
                    return false;
                }
                let acct_ok = self.accounts_32.is_empty()
                    || pubkey.is_some_and(|pk| self.accounts_32.contains(&pk));
                let owner_ok = self.owners_32.is_empty()
                    || owner.is_some_and(|ow| self.owners_32.contains(&ow));
                acct_ok && owner_ok
            }
            ParsedGeyserMeta::ProtoSlot { status } => self.slots && *status >= self.min_commitment,
            ParsedGeyserMeta::ProtoTransaction {
                is_vote,
                has_err,
                keys_32,
            } => {
                if !self.transactions {
                    return false;
                }
                if *is_vote && !self.include_votes {
                    return false;
                }
                if *has_err && !self.include_failed {
                    return false;
                }
                let acct_ok = self.accounts_32.is_empty()
                    || keys_32.iter().any(|k| self.accounts_32.contains(k));
                let prog_ok = self.programs_32.is_empty()
                    || keys_32.iter().any(|k| self.programs_32.contains(k));
                acct_ok && prog_ok
            }
            ParsedGeyserMeta::ProtoBlock => self.blocks,
            ParsedGeyserMeta::JsonSlot { commitment } => {
                *commitment >= self.min_commitment && self.slots
            }
            ParsedGeyserMeta::JsonBlock { commitment } => {
                *commitment >= self.min_commitment && self.blocks
            }
            ParsedGeyserMeta::JsonAccount {
                commitment,
                account,
                pubkey,
                owner,
            } => {
                if *commitment < self.min_commitment || !self.account_updates {
                    return false;
                }
                let acct_ok = self.accounts_b58.is_empty()
                    || account
                        .as_deref()
                        .is_some_and(|a| self.accounts_b58.contains(a))
                    || pubkey
                        .as_deref()
                        .is_some_and(|a| self.accounts_b58.contains(a));
                let owner_ok = self.owners_b58.is_empty()
                    || owner
                        .as_deref()
                        .is_some_and(|o| self.owners_b58.contains(o));
                acct_ok && owner_ok
            }
            ParsedGeyserMeta::JsonTransaction {
                commitment,
                is_vote,
                has_err,
                accounts,
                programs,
            } => {
                if *commitment < self.min_commitment || !self.transactions {
                    return false;
                }
                if *is_vote && !self.include_votes {
                    return false;
                }
                if *has_err && !self.include_failed {
                    return false;
                }
                let acct_ok = self.accounts_b58.is_empty()
                    || accounts.iter().any(|a| self.accounts_b58.contains(a));
                let prog_ok = self.programs_b58.is_empty()
                    || programs.iter().any(|p| self.programs_b58.contains(p));
                acct_ok && prog_ok
            }
            ParsedGeyserMeta::JsonOther { commitment } => *commitment >= self.min_commitment,
            ParsedGeyserMeta::Invalid => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Single-Hop Parse-Once, Zero-Recompress Shared Frame Cache (1-to-512 Fan-Out)
// ---------------------------------------------------------------------------

pub(crate) struct PreparedSignedFrame {
    /// Canonical uncompressed 5-byte gRPC frame (`[0, len:4, pb...]`) directly from upstream.
    raw_grpc_frame: Bytes,
    /// Byte offsets within `raw_grpc_frame` of UTF-8-validated `feed_id` (zero String alloc!).
    feed_id_start: usize,
    feed_id_end: usize,
    slot: u64,
    seq_no: u64,
    origin_ts_ms: i64,
    payload_kind: u32,
    existing_flags: u32,
    /// Byte offsets within `raw_grpc_frame` of outer field 1 (`SignedFrame`) and its payload.
    field1_start: usize,
    sub_start: usize,
    sub_end: usize,
    payload_start: usize,
    payload_end: usize,
    /// Pre-populated with upstream's already-compressed zstd gRPC frame when available (ZERO
    /// zstd re-compression on shared feeds!).
    wire_zstd: OnceLock<std::result::Result<Bytes, String>>,
    wire_filtered_identity: OnceLock<Bytes>,
    wire_filtered_zstd: OnceLock<std::result::Result<Bytes, String>>,
    geyser_meta: OnceLock<ParsedGeyserMeta>,
}

impl PreparedSignedFrame {
    fn feed_id(&self) -> &str {
        // Validated as UTF-8 in `scan_prepared_stream_message`.
        std::str::from_utf8(&self.raw_grpc_frame[self.feed_id_start..self.feed_id_end])
            .unwrap_or("")
    }

    fn payload(&self) -> &[u8] {
        &self.raw_grpc_frame[self.payload_start..self.payload_end]
    }

    fn geyser_meta(&self) -> &ParsedGeyserMeta {
        self.geyser_meta
            .get_or_init(|| ParsedGeyserMeta::parse(self.payload()))
    }

    fn wire_filtered_identity(&self) -> &Bytes {
        if self.existing_flags & FRAME_FLAG_FILTERED_SUBSET != 0 {
            return &self.raw_grpc_frame;
        }
        self.wire_filtered_identity.get_or_init(|| {
            patch_filtered_subset_flag(
                &self.raw_grpc_frame,
                self.field1_start,
                self.sub_start,
                self.sub_end,
                self.existing_flags,
            )
        })
    }

    fn wire_frame(&self, filtered: bool, want_zstd: bool) -> std::result::Result<Bytes, String> {
        if !filtered {
            if !want_zstd {
                return Ok(self.raw_grpc_frame.clone());
            }
            return self
                .wire_zstd
                .get_or_init(|| {
                    encode_grpc_frame_maybe_zstd(&self.raw_grpc_frame[5..], true)
                        .map_err(|e| e.to_string())
                })
                .clone();
        }
        if !want_zstd {
            return Ok(self.wire_filtered_identity().clone());
        }
        if self.existing_flags & FRAME_FLAG_FILTERED_SUBSET != 0 {
            return self
                .wire_zstd
                .get_or_init(|| {
                    encode_grpc_frame_maybe_zstd(&self.raw_grpc_frame[5..], true)
                        .map_err(|e| e.to_string())
                })
                .clone();
        }
        self.wire_filtered_zstd
            .get_or_init(|| {
                let fi = self.wire_filtered_identity();
                encode_grpc_frame_maybe_zstd(&fi[5..], true).map_err(|e| e.to_string())
            })
            .clone()
    }
}

// Always stored inside `Arc<GrpcSharedFrame>` and >99.9% of events are `Frame`,
// so keeping `PreparedSignedFrame` inline avoids a second heap indirection per frame.
#[allow(clippy::large_enum_variant)]
pub(crate) enum PreparedStreamMessage {
    Frame(PreparedSignedFrame),
    SlotSummary {
        raw_grpc_frame: Bytes,
        slot: u64,
        wire_zstd: OnceLock<std::result::Result<Bytes, String>>,
    },
    Passthrough {
        raw_grpc_frame: Bytes,
        wire_zstd: OnceLock<std::result::Result<Bytes, String>>,
    },
}

impl PreparedStreamMessage {
    fn passthrough_wire_frame(
        raw_grpc_frame: &Bytes,
        wire_zstd: &OnceLock<std::result::Result<Bytes, String>>,
        want_zstd: bool,
    ) -> std::result::Result<Bytes, String> {
        if !want_zstd {
            return Ok(raw_grpc_frame.clone());
        }
        wire_zstd
            .get_or_init(|| {
                encode_grpc_frame_maybe_zstd(&raw_grpc_frame[5..], true).map_err(|e| e.to_string())
            })
            .clone()
    }
}

fn preseeded_zstd_lock(
    upstream_zstd: Option<Bytes>,
) -> OnceLock<std::result::Result<Bytes, String>> {
    let lock = OnceLock::new();
    if let Some(z) = upstream_zstd {
        let _ = lock.set(Ok(z));
    }
    lock
}

/// Patch ONLY `SignedFrame.flags |= FRAME_FLAG_FILTERED_SUBSET` onto an existing canonical 5-byte
/// gRPC frame without decoding or modifying `payload` or `origin_sig` (Proto3 scalar last-one-wins).
fn patch_filtered_subset_flag(
    raw_grpc_frame: &Bytes,
    field1_start: usize,
    sub_start: usize,
    sub_end: usize,
    existing_flags: u32,
) -> Bytes {
    let new_flags = existing_flags | FRAME_FLAG_FILTERED_SUBSET;
    let mut flag_trailer = Vec::with_capacity(6);
    pb_push_u32(&mut flag_trailer, 9, new_flags);

    let sub_len = sub_end - sub_start;
    let new_sub_len = sub_len + flag_trailer.len();
    let mut pb_len_prefix = Vec::with_capacity(11);
    pb_push_tag(&mut pb_len_prefix, 1, 2);
    pb_push_varint(&mut pb_len_prefix, new_sub_len as u64);

    let prefix_pb = &raw_grpc_frame[5..field1_start];
    let sub_bytes = &raw_grpc_frame[sub_start..sub_end];
    let suffix_pb = &raw_grpc_frame[sub_end..];
    let total_pb_len = prefix_pb.len()
        + pb_len_prefix.len()
        + sub_bytes.len()
        + flag_trailer.len()
        + suffix_pb.len();

    let mut out = BytesMut::with_capacity(5 + total_pb_len);
    out.extend_from_slice(&[0u8]);
    out.extend_from_slice(&(total_pb_len as u32).to_be_bytes());
    out.extend_from_slice(prefix_pb);
    out.extend_from_slice(&pb_len_prefix);
    out.extend_from_slice(sub_bytes);
    out.extend_from_slice(&flag_trailer);
    out.extend_from_slice(suffix_pb);
    out.freeze()
}

/// Zero-copy, zero-allocation single-pass scanner over a canonical uncompressed 5-byte gRPC frame
/// containing a `StreamServerMessage`. Extracts routing metadata (`feed_id` range, `slot`,
/// `origin_ts_ms`, `existing_flags`, `payload` byte slice range) and pre-seeds `wire_zstd` with
/// `upstream_zstd` when available (eliminating zstd re-compression on shared feeds!).
pub(crate) fn scan_prepared_stream_message(
    raw_grpc_frame: Bytes,
    upstream_zstd: Option<Bytes>,
) -> Option<PreparedStreamMessage> {
    if raw_grpc_frame.len() < 5 {
        return None;
    }
    let pb = &raw_grpc_frame[5..];
    let mut pos = 0usize;

    enum Kind {
        Frame {
            feed_id_start: usize,
            feed_id_end: usize,
            slot: u64,
            seq_no: u64,
            origin_ts_ms: i64,
            payload_kind: u32,
            existing_flags: u32,
            field1_start: usize,
            sub_start: usize,
            sub_end: usize,
            payload_start: usize,
            payload_end: usize,
        },
        SlotSummary {
            slot: u64,
        },
        Passthrough,
    }

    let mut kind: Option<Kind> = None;
    while pos < pb.len() {
        let field_start = pos;
        let tag = pb_read_varint(pb, &mut pos).ok()?;
        let field = (tag >> 3) as u32;
        let wt = (tag & 7) as u8;
        match (field, wt) {
            (1, 2) => {
                let len = pb_read_varint(pb, &mut pos).ok()? as usize;
                let sub_start_pb = pos;
                let sub_end_pb = pos.checked_add(len).filter(|&e| e <= pb.len())?;
                pos = sub_end_pb;
                let sub = &pb[sub_start_pb..sub_end_pb];
                let mut sp = 0usize;
                let mut feed_id_start = 5 + sub_start_pb;
                let mut feed_id_end = 5 + sub_start_pb;
                let mut slot = 0u64;
                let mut seq_no = 0u64;
                let mut origin_ts_ms = 0i64;
                let mut payload_kind = 0u32;
                let mut existing_flags = 0u32;
                let mut payload_start = 5 + sub_start_pb;
                let mut payload_end = 5 + sub_start_pb;
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp).ok()?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            let flen = pb_read_varint(sub, &mut sp).ok()? as usize;
                            let fstart = sp;
                            let fend = sp.checked_add(flen).filter(|&e| e <= sub.len())?;
                            let _ = std::str::from_utf8(&sub[fstart..fend]).ok()?;
                            sp = fend;
                            feed_id_start = 5 + sub_start_pb + fstart;
                            feed_id_end = 5 + sub_start_pb + fend;
                        }
                        (2, 0) => slot = pb_read_varint(sub, &mut sp).ok()?,
                        (3, 0) => seq_no = pb_read_varint(sub, &mut sp).ok()?,
                        (4, 0) => origin_ts_ms = pb_read_varint(sub, &mut sp).ok()? as i64,
                        (5, 0) => payload_kind = pb_read_varint(sub, &mut sp).ok()? as u32,
                        (6, 2) => {
                            let plen = pb_read_varint(sub, &mut sp).ok()? as usize;
                            let pstart = sp;
                            let pend = sp.checked_add(plen).filter(|&e| e <= sub.len())?;
                            sp = pend;
                            payload_start = 5 + sub_start_pb + pstart;
                            payload_end = 5 + sub_start_pb + pend;
                        }
                        (7, 2) => {
                            let _ =
                                std::str::from_utf8(pb_read_len_delim(sub, &mut sp).ok()?).ok()?;
                        }
                        (8, 2) => {
                            let _ = pb_read_len_delim(sub, &mut sp).ok()?;
                        }
                        (9, 0) => existing_flags = pb_read_varint(sub, &mut sp).ok()? as u32,
                        _ => pb_skip_field(sub, &mut sp, swt).ok()?,
                    }
                }
                kind = Some(Kind::Frame {
                    feed_id_start,
                    feed_id_end,
                    slot,
                    seq_no,
                    origin_ts_ms,
                    payload_kind,
                    existing_flags,
                    field1_start: 5 + field_start,
                    sub_start: 5 + sub_start_pb,
                    sub_end: 5 + sub_end_pb,
                    payload_start,
                    payload_end,
                });
            }
            (2, 2) => {
                let sub = pb_read_len_delim(pb, &mut pos).ok()?;
                let mut sp = 0usize;
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp).ok()?;
                    let swt = (stag & 7) as u8;
                    pb_skip_field(sub, &mut sp, swt).ok()?;
                }
                kind = Some(Kind::Passthrough);
            }
            (3, 2) => {
                let sub = pb_read_len_delim(pb, &mut pos).ok()?;
                let mut sp = 0usize;
                let mut slot = 0u64;
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp).ok()?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1 | 6, 2) => {
                            let _ =
                                std::str::from_utf8(pb_read_len_delim(sub, &mut sp).ok()?).ok()?;
                        }
                        (2, 0) => slot = pb_read_varint(sub, &mut sp).ok()?,
                        _ => pb_skip_field(sub, &mut sp, swt).ok()?,
                    }
                }
                kind = Some(Kind::SlotSummary { slot });
            }
            (4, 2) => {
                let sub = pb_read_len_delim(pb, &mut pos).ok()?;
                let mut sp = 0usize;
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp).ok()?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (2, 2) => {
                            let _ =
                                std::str::from_utf8(pb_read_len_delim(sub, &mut sp).ok()?).ok()?;
                        }
                        _ => pb_skip_field(sub, &mut sp, swt).ok()?,
                    }
                }
                kind = Some(Kind::Passthrough);
            }
            _ => pb_skip_field(pb, &mut pos, wt).ok()?,
        }
    }

    let wire_zstd = preseeded_zstd_lock(upstream_zstd);
    match kind? {
        Kind::Frame {
            feed_id_start,
            feed_id_end,
            slot,
            seq_no,
            origin_ts_ms,
            payload_kind,
            existing_flags,
            field1_start,
            sub_start,
            sub_end,
            payload_start,
            payload_end,
        } => Some(PreparedStreamMessage::Frame(PreparedSignedFrame {
            raw_grpc_frame,
            feed_id_start,
            feed_id_end,
            slot,
            seq_no,
            origin_ts_ms,
            payload_kind,
            existing_flags,
            field1_start,
            sub_start,
            sub_end,
            payload_start,
            payload_end,
            wire_zstd,
            wire_filtered_identity: OnceLock::new(),
            wire_filtered_zstd: OnceLock::new(),
            geyser_meta: OnceLock::new(),
        })),
        Kind::SlotSummary { slot } => Some(PreparedStreamMessage::SlotSummary {
            raw_grpc_frame,
            slot,
            wire_zstd,
        }),
        Kind::Passthrough => Some(PreparedStreamMessage::Passthrough {
            raw_grpc_frame,
            wire_zstd,
        }),
    }
}

// ---------------------------------------------------------------------------
// Per-session stream quota + Verified DeliveryReceipt Batch Reporter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct VerifiedReceiptDto {
    pub session_id: String,
    pub node_pubkey: String,
    pub feed_id: String,
    pub seq_high_water: u64,
    pub frames_received: u64,
    pub bytes_received: u64,
    pub ts_ms: i64,
    pub client_sig_hex: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub program_cu_used: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub frames_dropped: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub frames_emitted: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Default)]
struct SessionUsage {
    active_streams: u32,
    bytes_sent: Arc<AtomicU64>,
    expires_at_ms: i64,
    program_cu_used: Arc<AtomicU64>,
    frames_dropped: Arc<AtomicU64>,
    frames_emitted: Arc<AtomicU64>,
}

pub type EdgeSbpfHandle = (Arc<pipe_sbpf::SbpfRuntime>, Arc<pipe_sbpf::LazyElfLoader>);

pub struct StreamRouterState {
    sessions: Mutex<HashMap<String, SessionUsage>>,
    pending_receipts: Mutex<HashMap<(String, String), VerifiedReceiptDto>>,
    receipts_verified: AtomicU64,
    receipts_flushed: AtomicU64,
    active_streams: AtomicU64,
    api_url: String,
    node_key: Arc<SigningKey>,
    http: reqwest::Client,
    flush_notify: tokio::sync::Notify,
    sbpf: Mutex<Option<EdgeSbpfHandle>>,
}

impl StreamRouterState {
    pub fn new(
        api_url: String,
        node_key: Arc<SigningKey>,
        allow_loopback: bool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        pipe_pq::tls::install_default();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15));
        if allow_loopback {
            builder = builder.dns_resolver(Arc::new(
                pipe_bittorrent::webseed::LoopbackOrPublicDnsResolver,
            ));
        } else {
            builder = builder.dns_resolver(Arc::new(pipe_bittorrent::webseed::PublicDnsResolver));
        }
        let http = builder.build().unwrap_or_else(|_| reqwest::Client::new());
        let state = Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            pending_receipts: Mutex::new(HashMap::new()),
            receipts_verified: AtomicU64::new(0),
            receipts_flushed: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            api_url: api_url.trim_end_matches('/').to_owned(),
            node_key,
            http,
            flush_notify: tokio::sync::Notify::new(),
            sbpf: Mutex::new(None),
        });
        if !state.api_url.is_empty() {
            let bg = Arc::clone(&state);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(RECEIPT_FLUSH_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            bg.flush_pending_receipts().await;
                            break;
                        }
                        _ = tick.tick() => {
                            bg.flush_pending_receipts().await;
                        }
                        _ = bg.flush_notify.notified() => {
                            bg.flush_pending_receipts().await;
                        }
                    }
                }
            });
        }
        state
    }

    pub fn set_sbpf(
        &self,
        runtime: Arc<pipe_sbpf::SbpfRuntime>,
        loader: Arc<pipe_sbpf::LazyElfLoader>,
    ) {
        let mut guard = self.sbpf.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((runtime, loader));
    }

    pub fn sbpf(&self) -> Option<EdgeSbpfHandle> {
        self.sbpf.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn node_key(&self) -> Arc<SigningKey> {
        self.node_key.clone()
    }

    pub fn record_session_program_counters(
        &self,
        session_id: &str,
        cu_used: u64,
        dropped: u64,
        emitted: u64,
    ) {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = map.get(session_id) {
            if cu_used > 0 {
                u.program_cu_used.fetch_add(cu_used, Ordering::Relaxed);
            }
            if dropped > 0 {
                u.frames_dropped.fetch_add(dropped, Ordering::Relaxed);
            }
            if emitted > 0 {
                u.frames_emitted.fetch_add(emitted, Ordering::Relaxed);
            }
        }
    }

    fn session_program_counters(&self, session_id: &str) -> (u64, u64, u64) {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(session_id) {
            Some(u) => (
                u.program_cu_used.load(Ordering::Relaxed),
                u.frames_dropped.load(Ordering::Relaxed),
                u.frames_emitted.load(Ordering::Relaxed),
            ),
            None => (0, 0, 0),
        }
    }

    pub fn active_stream_count(&self) -> u64 {
        self.active_streams.load(Ordering::Relaxed)
    }

    pub fn receipts_verified_count(&self) -> u64 {
        self.receipts_verified.load(Ordering::Relaxed)
    }

    pub fn receipts_flushed_count(&self) -> u64 {
        self.receipts_flushed.load(Ordering::Relaxed)
    }

    fn try_enter_session(
        self: &Arc<Self>,
        session_id: &str,
        max_streams: u32,
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<SessionStreamGuard> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 4096 {
            map.retain(|_, v| v.active_streams > 0 || v.expires_at_ms + 60_000 > now_ms);
        }
        let entry = map
            .entry(session_id.to_owned())
            .or_insert_with(|| SessionUsage {
                active_streams: 0,
                bytes_sent: Arc::new(AtomicU64::new(0)),
                expires_at_ms,
                program_cu_used: Arc::new(AtomicU64::new(0)),
                frames_dropped: Arc::new(AtomicU64::new(0)),
                frames_emitted: Arc::new(AtomicU64::new(0)),
            });
        entry.expires_at_ms = entry.expires_at_ms.max(expires_at_ms);
        if entry.active_streams >= max_streams {
            return Err(EdgeError::Rejected(format!(
                "session reached max_streams ({max_streams})"
            )));
        }
        entry.active_streams += 1;
        let bytes_sent = Arc::clone(&entry.bytes_sent);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        Ok(SessionStreamGuard {
            state: Arc::clone(self),
            session_id: session_id.to_owned(),
            bytes_sent,
        })
    }

    pub fn record_verified_receipt(&self, dto: VerifiedReceiptDto) {
        self.receipts_verified.fetch_add(1, Ordering::Relaxed);
        let should_flush = {
            let mut map = self
                .pending_receipts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let key = (dto.session_id.clone(), dto.feed_id.clone());
            match map.get(&key) {
                Some(prev)
                    if prev.bytes_received > dto.bytes_received
                        || (prev.bytes_received == dto.bytes_received
                            && prev.seq_high_water >= dto.seq_high_water) => {}
                _ => {
                    if map.len() < MAX_PENDING_RECEIPTS || map.contains_key(&key) {
                        map.insert(key, dto);
                    }
                }
            }
            map.len() >= RECEIPT_BATCH_SIZE
        };
        if should_flush {
            self.flush_notify.notify_one();
        }
    }

    /// Flush buffered client-countersigned receipts to Lattice `POST /v1/edge/stream/receipts`
    /// authenticated with `x-pipe-node-*` (Ed25519 + ML-DSA-65).
    pub async fn flush_pending_receipts(&self) {
        if self.api_url.is_empty() {
            return;
        }
        let batch: Vec<VerifiedReceiptDto> = {
            let mut map = self
                .pending_receipts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.is_empty() {
                return;
            }
            let keys: Vec<(String, String)> =
                map.keys().take(RECEIPT_BATCH_SIZE).cloned().collect();
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(v) = map.remove(&k) {
                    out.push(v);
                }
            }
            out
        };
        if batch.is_empty() {
            return;
        }
        let ts_unix = chrono::Utc::now().timestamp();
        let (node_pk, node_ts, node_sig) =
            sign_node_origin_request(&self.node_key, ts_unix, "edge-stream-receipts", "batch");
        let key_bg = Arc::clone(&self.node_key);
        let node_pq = tokio::task::spawn_blocking(move || {
            sign_node_origin_request_pq(&key_bg, ts_unix, "edge-stream-receipts", "batch")
        })
        .await
        .ok()
        .flatten();
        let url = format!("{}/v1/edge/stream/receipts", self.api_url);
        let mut req = self
            .http
            .post(&url)
            .header(HDR_NODE_PUBKEY, node_pk)
            .header(HDR_NODE_TS, node_ts)
            .header(HDR_NODE_SIG, node_sig)
            .json(&serde_json::json!({ "receipts": batch }));
        if let Some((pq_pk, pq_sig)) = node_pq {
            req = req
                .header(HDR_NODE_PQ_PUBKEY, pq_pk)
                .header(HDR_NODE_PQ_SIG, pq_sig);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                self.receipts_flushed
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            _ => {
                // Re-queue failed batch entries (keeping newer high-water marks if present)
                let mut map = self
                    .pending_receipts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for dto in batch {
                    let key = (dto.session_id.clone(), dto.feed_id.clone());
                    let keep_existing = map
                        .get(&key)
                        .is_some_and(|e| e.bytes_received >= dto.bytes_received);
                    if !keep_existing && map.len() < MAX_PENDING_RECEIPTS {
                        map.insert(key, dto);
                    }
                }
            }
        }
    }
}

struct SessionStreamGuard {
    state: Arc<StreamRouterState>,
    session_id: String,
    bytes_sent: Arc<AtomicU64>,
}

impl SessionStreamGuard {
    /// Lock-free atomic session byte quota accounting (strictly prevents concurrent streams in
    /// the same session from exceeding `max_bytes`).
    fn try_add_bytes(&self, add_bytes: u64, max_bytes: u64) -> bool {
        if max_bytes == 0 {
            self.bytes_sent.fetch_add(add_bytes, Ordering::Relaxed);
            return true;
        }
        let mut cur = self.bytes_sent.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(add_bytes);
            if next > max_bytes {
                return false;
            }
            match self.bytes_sent.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for SessionStreamGuard {
    fn drop(&mut self) {
        self.state.active_streams.fetch_sub(1, Ordering::Relaxed);
        let mut map = self
            .state
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&self.session_id) {
            entry.active_streams = entry.active_streams.saturating_sub(1);
        }
    }
}

// ---------------------------------------------------------------------------
// StreamRouter HTTP/2 Bidirectional RPC Handler
// ---------------------------------------------------------------------------

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn grpc_trailers_only_error(code: u8, message: &str) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", code.to_string());
    if !message.is_empty() {
        let clean: String = message
            .chars()
            .filter(|c| c.is_ascii() && !c.is_ascii_control())
            .take(200)
            .collect();
        if let Ok(hv) = HeaderValue::from_str(&clean) {
            builder = builder.header("grpc-message", hv);
        }
    }
    builder
        .body(
            http_body_util::Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn default_upstream_path_for_feed(feed_kind: &str) -> Option<&'static str> {
    match feed_kind {
        "shredstream" => Some("/shredstream.ShredstreamProxy/SubscribeEntries"),
        "trader_signals" => Some("/pipe.trader.v1.PipeTraderSignals/Subscribe"),
        "geyser_shared" | "geyser_filtered" => Some("/geyser.Geyser/Subscribe"),
        _ => None,
    }
}

fn resolve_stream_route<'a>(
    policy: &'a SignedEdgePolicy,
    feed_kind: &str,
    requested_path: &str,
) -> Option<(&'a EdgeOriginRoute, String)> {
    let path = if requested_path.trim().is_empty() {
        default_upstream_path_for_feed(feed_kind)?.to_owned()
    } else {
        requested_path.trim().to_owned()
    };
    let route = policy.route_for_grpc_path(&path)?;
    if route.kind != EdgeRouteKind::GrpcStream {
        return None;
    }
    Some((route, path))
}

/// Handle `POST /pipe.edge.v1.StreamRouter/Subscribe` over mutual PQ TLS 1.3 (`h2`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_stream_router_subscribe(
    policy: Arc<SignedEdgePolicy>,
    grpc_hub: Arc<GrpcFanoutHub>,
    stream_router: Arc<StreamRouterState>,
    witness_keys: Arc<TrustedWitnessKeySet>,
    trusted_pq_sha256: Vec<String>,
    require_pq: bool,
    node_pubkey_hex: String,
    upload_limiter: Arc<RateLimiter>,
    peer_ip: IpAddr,
    conn_is_tls: bool,
    client_mtls_pubkey: Option<[u8; 32]>,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    // 1. Strict TLS 1.3 + Ed25519 mTLS requirement — zero unauthenticated cleartext bypasses.
    if !conn_is_tls {
        return grpc_trailers_only_error(16, "StreamRouter requires mutual PQ TLS 1.3");
    }
    let Some(tls_pk_bytes) = client_mtls_pubkey else {
        return grpc_trailers_only_error(
            16,
            "StreamRouter requires an ephemeral Ed25519 mTLS client certificate",
        );
    };
    let tls_pk_hex = hex::encode(tls_pk_bytes);

    // 2. Decode & verify Witness-signed StreamSessionGrant offline (Ed25519 + ML-DSA-65).
    let Some(raw_grant) = req
        .headers()
        .get(HDR_STREAM_GRANT)
        .and_then(|v| v.to_str().ok())
    else {
        return grpc_trailers_only_error(16, "missing x-pipe-stream-grant header");
    };
    let grant = match StreamSessionGrant::decode_header(raw_grant) {
        Ok(g) => g,
        Err(e) => return grpc_trailers_only_error(16, &e.to_string()),
    };
    let now_ms = chrono::Utc::now().timestamp_millis();
    let grant_bg = grant.clone();
    let tls_pk_bg = tls_pk_hex.clone();
    let node_pk_bg = node_pubkey_hex.clone();
    let wk_bg = Arc::clone(&witness_keys);
    let verify_res = tokio::task::spawn_blocking(move || {
        grant_bg.verify_offline(
            &tls_pk_bg,
            &node_pk_bg,
            &wk_bg,
            &trusted_pq_sha256,
            require_pq,
            now_ms,
        )
    })
    .await;
    match verify_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return grpc_trailers_only_error(16, &e.to_string()),
        Err(_) => return grpc_trailers_only_error(13, "grant verification task failed"),
    }

    if !policy
        .document
        .trust
        .node_may_serve_streams(&node_pubkey_hex)
    {
        return grpc_trailers_only_error(
            7,
            "this node is not authorized to serve gRPC streams in the active policy",
        );
    }

    let req_encoding = match parse_stream_grpc_encoding(req.headers()) {
        Ok(enc) => enc,
        Err(e) => return grpc_trailers_only_error(12, &e.to_string()),
    };
    let header_accepts_zstd = req
        .headers()
        .get("grpc-accept-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim().eq_ignore_ascii_case("zstd")));

    // 3. Enforce per-session max_streams quota with RAII guard.
    let session_guard = match stream_router.try_enter_session(
        &grant.session_id,
        grant.max_streams,
        grant.expires_at_ms,
        now_ms,
    ) {
        Ok(g) => g,
        Err(e) => return grpc_trailers_only_error(8, &e.to_string()),
    };

    // 4. Read the first client frame (`SubscribeRequest`) without waiting for bidi EOF.
    let (_, mut incoming) = req.into_parts();
    let mut client_buf = BytesMut::new();
    let mut client_zstd_dec: Option<zstd::bulk::Decompressor<'static>> = None;
    let first_msg = match read_next_client_message(
        &mut incoming,
        &mut client_buf,
        req_encoding,
        &mut client_zstd_dec,
        Duration::from_secs(10),
    )
    .await
    {
        Ok(Some(msg)) => msg,
        Ok(None) => {
            return grpc_trailers_only_error(3, "client closed stream before SubscribeRequest")
        }
        Err(e) => return grpc_trailers_only_error(3, &e.to_string()),
    };
    let sub_req = match first_msg {
        StreamClientMessage::Subscribe(s) => s,
        _ => {
            return grpc_trailers_only_error(
                3,
                "first StreamClientMessage must be SubscribeRequest",
            )
        }
    };

    let feed_kind = sub_req.feed_kind.trim().to_ascii_lowercase();
    if !grant
        .allowed_feeds
        .iter()
        .any(|f| f.eq_ignore_ascii_case(&feed_kind))
    {
        return grpc_trailers_only_error(
            7,
            &format!("feed_kind '{feed_kind}' is not permitted by StreamSessionGrant"),
        );
    }

    // Optional customer sBPF stream filter/transform program bound by the Witness-signed grant.
    let active_program = if let Some(pid) = grant.program_id.as_deref() {
        let sha = grant
            .program_sha256
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !sub_req.program_id.is_empty() && sub_req.program_id != pid {
            return grpc_trailers_only_error(
                7,
                "SubscribeRequest.program_id does not match StreamSessionGrant",
            );
        }
        if !sub_req.program_sha256.is_empty() && !sub_req.program_sha256.eq_ignore_ascii_case(&sha)
        {
            return grpc_trailers_only_error(
                7,
                "SubscribeRequest.program_sha256 does not match StreamSessionGrant",
            );
        }
        let Some((sbpf_rt, sbpf_loader)) = stream_router.sbpf() else {
            return grpc_trailers_only_error(
                12,
                "sBPF stream runtime is not enabled on this Pipe Edge node",
            );
        };
        if let Err(e) = sbpf_loader.ensure_loaded(&sha).await {
            return grpc_trailers_only_error(
                14,
                &format!("failed loading sBPF program {sha}: {e}"),
            );
        }
        let config_bytes = match grant.program_config_b64.as_deref() {
            Some(b64) if !b64.is_empty() => base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let max_cu = grant
            .program_max_cu
            .unwrap_or(pipe_sbpf::DEFAULT_STREAM_FRAME_CU)
            .clamp(1, pipe_sbpf::MAX_STREAM_FRAME_CU);
        let max_map_bytes = grant
            .program_max_map_bytes
            .unwrap_or(0)
            .min(pipe_sbpf::MAX_PROGRAM_MAP_BYTES);
        let scope_key = format!(
            "{}:{}",
            grant.program_owner_scope.as_deref().unwrap_or("anon"),
            pid
        );
        Some(ActiveStreamProgram {
            runtime: sbpf_rt,
            program_id: pid.to_owned(),
            program_sha256: sha,
            scope_key,
            config: config_bytes,
            limits: pipe_sbpf::SbpfLimits::for_stream(max_cu, max_map_bytes, true),
        })
    } else {
        if !sub_req.program_id.is_empty() || !sub_req.program_sha256.is_empty() {
            return grpc_trailers_only_error(
                7,
                "SubscribeRequest requested a program not authorized by StreamSessionGrant",
            );
        }
        None
    };
    let Some((route, upstream_path)) =
        resolve_stream_route(&policy, &feed_kind, &sub_req.upstream_path)
    else {
        return grpc_trailers_only_error(
            5,
            "requested Solana stream route is not configured in signed Pipe edge policy",
        );
    };
    let route = route.clone();

    // 5. Subscribe directly to 1-to-512 single-hop `GrpcFanoutHub` (zero intermediate parser task,
    //    zero-recompression zstd passthrough on shared feeds, lazy OnceLock parse-once demux).
    // For `geyser_filtered`, ALL filtered subscribers on this Pipe node share ONE canonical
    // firehose upstream subscription (`b"\0\0\0\0\0"`) and filter locally per subscriber!
    let is_filtered_geyser = feed_kind == "geyser_filtered";
    let upstream_sub_frame = if is_filtered_geyser || sub_req.initial_subscribe_payload.is_empty() {
        encode_grpc_frame(&[])
    } else {
        encode_grpc_frame(&sub_req.initial_subscribe_payload)
    };
    let feed_key = grpc_stream_feed_key(&route.route_id, &upstream_path, &upstream_sub_frame);
    let sub_limits = SubscriberLimits {
        max_subscribers: 64,
        max_feeds: 16,
        is_gateway: false,
    };
    let mut upstream_sub = match grpc_hub.subscribe_with_limits(
        feed_key,
        route.clone(),
        upstream_path.clone(),
        upstream_sub_frame,
        peer_ip,
        sub_limits,
    ) {
        Ok(s) => s,
        Err(e) => return grpc_trailers_only_error(8, &e.to_string()),
    };
    let _ip_guard = upstream_sub.take_ip_guard();

    let want_zstd = sub_req.want_zstd || header_accepts_zstd;
    let initial_filter = if is_filtered_geyser {
        Some(CompiledGeyserFilter::compile(
            &sub_req.filter.unwrap_or_default(),
        ))
    } else {
        None
    };

    // 6. Launch full-duplex bidi pump: single-hop zero-recompression fanout + O(tx_keys) local
    //    Geyser demux + zero-delay burst coalescing + <0.1ms Ping/Pong + live FilterUpdate +
    //    fraud-proof DeliveryReceipt enforcement.
    let (down_tx, down_rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, std::io::Error>>(
        DOWNSTREAM_CHANNEL_CAPACITY,
    );
    let node_pubkey_task = node_pubkey_hex.clone();
    tokio::spawn(async move {
        let session_guard = session_guard;
        let _ip_guard = _ip_guard;
        let mut compiled_filter = initial_filter;
        let mut head_slot: u64 = 0;
        let mut last_origin_ts_ms: i64 = 0;
        let mut sent_bytes: u64 = 0;
        let mut receipted_bytes: u64 = 0;
        let mut active_feed_id = format!("{}:{upstream_path}", route.route_id);
        let mut expiry_tick = tokio::time::interval(Duration::from_secs(5));
        expiry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut client_eof = false;

        // Helper to flush any queued decoded client frames already sitting in `client_buf`.
        let mut pending_client_msgs = Vec::new();
        let _ = drain_client_messages(
            &mut client_buf,
            req_encoding,
            &mut client_zstd_dec,
            &mut pending_client_msgs,
        );

        let (final_grpc_status, final_grpc_msg): (u8, String) = loop {
            // Process any already-buffered client control frames first (sub-0.1ms Pong!).
            while let Some(cmsg) =
                (!pending_client_msgs.is_empty()).then(|| pending_client_msgs.remove(0))
            {
                match cmsg {
                    StreamClientMessage::Ping(ping) => {
                        let node_ts_ms = chrono::Utc::now().timestamp_millis();
                        let origin_lag_ms = if last_origin_ts_ms > 0 {
                            node_ts_ms.saturating_sub(last_origin_ts_ms).max(0)
                        } else {
                            0
                        };
                        let pong = StreamServerMessage::Pong(PongMsg {
                            id: ping.id,
                            client_ts_ms: ping.client_ts_ms,
                            node_ts_ms,
                            head_slot,
                            origin_lag_ms,
                        });
                        if let Ok(frame) = encode_grpc_frame_maybe_zstd(
                            &encode_stream_server_message(&pong),
                            want_zstd,
                        ) {
                            if down_tx.send(Ok(Frame::data(frame))).await.is_err() {
                                return;
                            }
                        }
                    }
                    StreamClientMessage::FilterUpdate(new_filter) => {
                        if is_filtered_geyser {
                            compiled_filter = Some(CompiledGeyserFilter::compile(&new_filter));
                        }
                    }
                    StreamClientMessage::Receipt(r) => {
                        if verify_and_record_receipt(
                            &r,
                            &grant.session_id,
                            &node_pubkey_task,
                            &tls_pk_bytes,
                            &stream_router,
                        ) {
                            receipted_bytes = receipted_bytes.max(r.bytes_received);
                        }
                    }
                    StreamClientMessage::Subscribe(_) => {}
                }
            }

            tokio::select! {
                biased;
                // Prioritize client Ping / FilterUpdate / Receipt for ultra-low control latency.
                client_chunk = incoming.frame(), if !client_eof => {
                    match client_chunk {
                        Some(Ok(frame)) => {
                            if let Some(data) = frame.data_ref() {
                                if client_buf.len().saturating_add(data.len()) > MAX_CLIENT_CONTROL_FRAME_BYTES {
                                    break (8, "client control buffer exceeded cap".into());
                                }
                                client_buf.extend_from_slice(data);
                                if let Err(e) = drain_client_messages(
                                    &mut client_buf,
                                    req_encoding,
                                    &mut client_zstd_dec,
                                    &mut pending_client_msgs,
                                ) {
                                    break (3, e.to_string());
                                }
                            }
                        }
                        Some(Err(_)) | None => {
                            client_eof = true;
                        }
                    }
                }
                _ = expiry_tick.tick() => {
                    if chrono::Utc::now().timestamp_millis() >= grant.expires_at_ms {
                        let _ = send_stream_error(&down_tx, 16, "StreamSessionGrant expired; renew session", true, want_zstd).await;
                        break (16, "StreamSessionGrant expired".into());
                    }
                }
                ev = upstream_sub.rx.recv() => {
                    // Process this event and opportunistically coalesce any immediately queued
                    // burst frames into one <=64 KiB HTTP/2 DATA frame (0 delay when sparse!).
                    let mut first_chunk: Option<Bytes> = None;
                    let mut coalesced: Option<BytesMut> = None;
                    let mut batch_bytes: usize = 0;
                    let mut batch_frames: usize = 0;
                    let mut deferred_close: Option<(u8, String)> = None;
                    let mut deferred_fatal: Option<(u32, String, u8, String)> = None;
                    let mut current_ev = ev;

                    loop {
                        match current_ev {
                            Ok(GrpcFeedEvent::Frame(shared)) => {
                                if shared.raw.len() >= 5 {
                                    let Some(prepared) = shared.stream_prepared.get_or_init(|| {
                                        scan_prepared_stream_message(
                                            shared.raw.clone(),
                                            shared.upstream_zstd.clone(),
                                        )
                                    }) else {
                                        deferred_close = Some((
                                            13,
                                            "upstream emitted malformed StreamServerMessage".into(),
                                        ));
                                        break;
                                    };
                                    let wire_res = match prepared {
                                        PreparedStreamMessage::Frame(sf) => {
                                            let fid = sf.feed_id();
                                            if !fid.is_empty() && active_feed_id != fid {
                                                active_feed_id = fid.to_owned();
                                            }
                                            if sf.slot > head_slot {
                                                head_slot = sf.slot;
                                            }
                                            if sf.origin_ts_ms > 0 {
                                                last_origin_ts_ms = sf.origin_ts_ms;
                                            }
                                            let filtered_match = if let Some(ref flt) = compiled_filter {
                                                flt.matches_parsed(sf.geyser_meta())
                                            } else {
                                                true
                                            };
                                            if !filtered_match {
                                                None
                                            } else if let Some(ref prog) = active_program {
                                                let outcome = run_active_stream_program(
                                                    prog,
                                                    &stream_router.node_key(),
                                                    &node_pubkey_task,
                                                    fid,
                                                    sf,
                                                    want_zstd,
                                                );
                                                stream_router.record_session_program_counters(
                                                    &grant.session_id,
                                                    outcome.cu_used,
                                                    outcome.dropped,
                                                    outcome.emitted,
                                                );
                                                if let Some(log_frame) = outcome.log_frame {
                                                    let _ = down_tx.try_send(Ok(Frame::data(log_frame)));
                                                }
                                                match outcome.frame_action {
                                                    ProgramFrameAction::Pass => {
                                                        Some(sf.wire_frame(compiled_filter.is_some(), want_zstd))
                                                    }
                                                    ProgramFrameAction::Drop => None,
                                                    ProgramFrameAction::Emit(wire) => Some(Ok(wire)),
                                                }
                                            } else {
                                                Some(sf.wire_frame(compiled_filter.is_some(), want_zstd))
                                            }
                                        }
                                        PreparedStreamMessage::SlotSummary {
                                            raw_grpc_frame,
                                            slot,
                                            wire_zstd,
                                        } => {
                                            if *slot > head_slot {
                                                head_slot = *slot;
                                            }
                                            Some(PreparedStreamMessage::passthrough_wire_frame(
                                                raw_grpc_frame,
                                                wire_zstd,
                                                want_zstd,
                                            ))
                                        }
                                        PreparedStreamMessage::Passthrough {
                                            raw_grpc_frame,
                                            wire_zstd,
                                        } => Some(PreparedStreamMessage::passthrough_wire_frame(
                                            raw_grpc_frame,
                                            wire_zstd,
                                            want_zstd,
                                        )),
                                    };

                                    if let Some(res) = wire_res {
                                        let wire_frame = match res {
                                            Ok(w) => w,
                                            Err(_) => {
                                                deferred_close = Some((
                                                    13,
                                                    "failed encoding downstream gRPC frame".into(),
                                                ));
                                                break;
                                            }
                                        };
                                        let frame_bytes = wire_frame.len() as u64;
                                        if !session_guard.try_add_bytes(frame_bytes, grant.max_bytes) {
                                            deferred_fatal = Some((
                                                8,
                                                "StreamSessionGrant max_bytes quota exhausted".into(),
                                                8,
                                                "session byte quota exhausted".into(),
                                            ));
                                            break;
                                        }
                                        let next_sent = sent_bytes.saturating_add(frame_bytes);
                                        if next_sent.saturating_sub(receipted_bytes)
                                            > UNRECEIPTED_GRACE_BYTES
                                        {
                                            deferred_fatal = Some((
                                                7,
                                                "missing client-countersigned DeliveryReceipt".into(),
                                                7,
                                                "missing DeliveryReceipt".into(),
                                            ));
                                            break;
                                        }
                                        sent_bytes = next_sent;
                                        batch_bytes = batch_bytes.saturating_add(wire_frame.len());
                                        batch_frames += 1;

                                        if let Some(ref mut buf) = coalesced {
                                            buf.extend_from_slice(&wire_frame);
                                        } else if let Some(first) = first_chunk.take() {
                                            let mut buf = BytesMut::with_capacity(
                                                (first.len() + wire_frame.len()).max(4096),
                                            );
                                            buf.extend_from_slice(&first);
                                            buf.extend_from_slice(&wire_frame);
                                            coalesced = Some(buf);
                                        } else {
                                            first_chunk = Some(wire_frame);
                                        }
                                    }
                                }
                            }
                            Ok(GrpcFeedEvent::Closed {
                                grpc_status,
                                message,
                            }) => {
                                deferred_close = Some((grpc_status, message));
                                break;
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                deferred_fatal = Some((
                                    8,
                                    format!(
                                        "slow consumer lagged by {skipped} frames on {active_feed_id}"
                                    ),
                                    8,
                                    format!("slow consumer lagged by {skipped} frames"),
                                ));
                                break;
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                deferred_close = Some((14, "upstream feed closed".into()));
                                break;
                            }
                        }

                        if batch_bytes >= DOWNSTREAM_COALESCE_MAX_BYTES
                            || batch_frames >= DOWNSTREAM_COALESCE_MAX_FRAMES
                            || sent_bytes.saturating_sub(receipted_bytes)
                                > UNRECEIPTED_GRACE_BYTES / 2
                        {
                            break;
                        }
                        match upstream_sub.rx.try_recv() {
                            Ok(next) => current_ev = Ok(next),
                            Err(broadcast::error::TryRecvError::Empty) => break,
                            Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                                current_ev = Err(broadcast::error::RecvError::Lagged(skipped));
                            }
                            Err(broadcast::error::TryRecvError::Closed) => {
                                current_ev = Err(broadcast::error::RecvError::Closed);
                            }
                        }
                    }

                    if let Some(out_bytes) = coalesced
                        .map(BytesMut::freeze)
                        .or(first_chunk)
                    {
                        if !upload_limiter.try_acquire_now(batch_bytes) {
                            upload_limiter.acquire(batch_bytes).await;
                        }
                        let frame_out = Ok(Frame::data(out_bytes));
                        let sent = match down_tx.try_send(frame_out) {
                            Ok(()) => true,
                            Err(mpsc::error::TrySendError::Full(f)) => down_tx.send(f).await.is_ok(),
                            Err(mpsc::error::TrySendError::Closed(_)) => false,
                        };
                        if !sent {
                            return;
                        }
                    }

                    if let Some((err_code, err_msg, grpc_code, trailer_msg)) = deferred_fatal {
                        let _ = send_stream_error(&down_tx, err_code, &err_msg, true, want_zstd).await;
                        break (grpc_code, trailer_msg);
                    }
                    if let Some((grpc_code, trailer_msg)) = deferred_close {
                        break (grpc_code, trailer_msg);
                    }
                }
            }
        };

        let trailers = grpc_status_trailers(final_grpc_status, &final_grpc_msg);
        let _ = down_tx.send(Ok(Frame::trailers(trailers))).await;
    });

    let stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("x-pipe-stream-router", "v1")
        .header("x-pipe-node-pubkey", &node_pubkey_hex);
    if want_zstd {
        resp = resp.header("grpc-encoding", "zstd");
    }
    resp.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
}

async fn send_stream_error(
    tx: &mpsc::Sender<std::result::Result<Frame<Bytes>, std::io::Error>>,
    code: u32,
    message: &str,
    fatal: bool,
    want_zstd: bool,
) -> std::result::Result<(), ()> {
    let msg = StreamServerMessage::Error(StreamErrorMsg {
        code,
        message: message.to_owned(),
        fatal,
    });
    let frame = encode_grpc_frame_maybe_zstd(&encode_stream_server_message(&msg), want_zstd)
        .map_err(|_| ())?;
    tx.send(Ok(Frame::data(frame))).await.map_err(|_| ())
}

fn verify_and_record_receipt(
    r: &DeliveryReceiptMsg,
    expected_session_id: &str,
    expected_node_pubkey: &str,
    tls_client_pubkey: &[u8; 32],
    state: &StreamRouterState,
) -> bool {
    if !r.session_id.eq_ignore_ascii_case(expected_session_id)
        || !r.node_pubkey.eq_ignore_ascii_case(expected_node_pubkey)
        || r.feed_id.is_empty()
        || r.feed_id.len() > 160
        || r.client_sig.len() != 64
    {
        return false;
    }
    let Ok(sig_arr) = <[u8; 64]>::try_from(r.client_sig.as_slice()) else {
        return false;
    };
    let msg = stream_receipt_signing_message(
        &r.session_id,
        &r.node_pubkey.to_ascii_lowercase(),
        &r.feed_id,
        r.seq_high_water,
        r.frames_received,
        r.bytes_received,
        r.ts_ms,
    );
    if verify_ed25519_strict_bytes(tls_client_pubkey, &sig_arr, msg.as_bytes()).is_err() {
        return false;
    }
    let (program_cu_used, frames_dropped, frames_emitted) =
        state.session_program_counters(&r.session_id.to_ascii_lowercase());
    state.record_verified_receipt(VerifiedReceiptDto {
        session_id: r.session_id.to_ascii_lowercase(),
        node_pubkey: r.node_pubkey.to_ascii_lowercase(),
        feed_id: r.feed_id.clone(),
        seq_high_water: r.seq_high_water,
        frames_received: r.frames_received,
        bytes_received: r.bytes_received,
        ts_ms: r.ts_ms,
        client_sig_hex: hex::encode(&r.client_sig),
        program_cu_used,
        frames_dropped,
        frames_emitted,
    });
    true
}

fn drain_client_messages(
    buf: &mut BytesMut,
    encoding: GrpcStreamEncoding,
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
    out: &mut Vec<StreamClientMessage>,
) -> Result<()> {
    let mut frames = Vec::new();
    drain_grpc_frames_each_with_decompressor(buf, encoding, decompressor, |f| frames.push(f))?;
    for f in frames {
        if f.len() < 5 {
            continue;
        }
        out.push(decode_stream_client_message(&f[5..])?);
    }
    Ok(())
}

async fn read_next_client_message(
    incoming: &mut Incoming,
    buf: &mut BytesMut,
    encoding: GrpcStreamEncoding,
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
    timeout: Duration,
) -> Result<Option<StreamClientMessage>> {
    let deadline = Instant::now() + timeout;
    let mut decoded = Vec::new();
    loop {
        drain_client_messages(buf, encoding, decompressor, &mut decoded)?;
        if !decoded.is_empty() {
            return Ok(Some(decoded.remove(0)));
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(EdgeError::Rejected(
                "timed out waiting for SubscribeRequest frame".into(),
            ));
        };
        match tokio::time::timeout(rem, incoming.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if buf.len().saturating_add(data.len()) > MAX_CLIENT_CONTROL_FRAME_BYTES {
                        return Err(EdgeError::Rejected(
                            "SubscribeRequest frame exceeds 1 MiB cap".into(),
                        ));
                    }
                    buf.extend_from_slice(data);
                }
            }
            Ok(Some(Err(e))) => {
                return Err(EdgeError::Rejected(format!(
                    "failed reading SubscribeRequest: {e}"
                )))
            }
            Ok(None) => return Ok(None),
            Err(_) => {
                return Err(EdgeError::Rejected(
                    "timed out waiting for SubscribeRequest frame".into(),
                ))
            }
        }
    }
}

struct ActiveStreamProgram {
    runtime: Arc<pipe_sbpf::SbpfRuntime>,
    program_id: String,
    program_sha256: String,
    scope_key: String,
    config: Vec<u8>,
    limits: pipe_sbpf::SbpfLimits,
}

enum ProgramFrameAction {
    Pass,
    Drop,
    Emit(Bytes),
}

struct StreamProgramOutcome {
    frame_action: ProgramFrameAction,
    log_frame: Option<Bytes>,
    cu_used: u64,
    dropped: u64,
    emitted: u64,
}

fn run_active_stream_program(
    prog: &ActiveStreamProgram,
    node_key: &SigningKey,
    node_pubkey_hex: &str,
    feed_id: &str,
    sf: &PreparedSignedFrame,
    want_zstd: bool,
) -> StreamProgramOutcome {
    let meta = pipe_sbpf::StreamInputMeta {
        slot: sf.slot,
        seq_no: sf.seq_no,
        origin_ts_ms: sf.origin_ts_ms,
        payload_kind: sf.payload_kind,
        frame_flags: sf.existing_flags,
        feed_id,
    };
    let res = prog.runtime.execute_stream_frame_sync(
        &prog.program_sha256,
        &prog.scope_key,
        &prog.config,
        &meta,
        sf.payload(),
        &prog.limits,
    );
    match res {
        Ok(exec) => {
            let (verdict_code, action, dropped, emitted, err_msg) = match exec.verdict {
                pipe_sbpf::StreamVerdict::Pass => {
                    (0u32, ProgramFrameAction::Pass, 0, 0, String::new())
                }
                pipe_sbpf::StreamVerdict::Drop => {
                    (1u32, ProgramFrameAction::Drop, 1, 0, String::new())
                }
                pipe_sbpf::StreamVerdict::Emit(bytes) => {
                    let node_ts_ms = chrono::Utc::now().timestamp_millis();
                    let payload = bytes.to_vec();
                    let sig_msg = pipe_solana_grpc::crypto::stream_program_frame_signing_bytes(
                        &prog.program_id,
                        &prog.program_sha256,
                        feed_id,
                        sf.slot,
                        sf.seq_no,
                        exec.cu_used,
                        node_ts_ms,
                        &payload,
                    );
                    use ed25519_dalek::Signer as _;
                    let node_sig = node_key.sign(&sig_msg).to_bytes().to_vec();
                    let pf = pipe_solana_grpc::proto::ProgramFrame {
                        program_id: prog.program_id.clone(),
                        program_sha256: prog.program_sha256.clone(),
                        feed_id: feed_id.to_owned(),
                        source_slot: sf.slot,
                        source_seq_no: sf.seq_no,
                        cu_used: exec.cu_used,
                        node_ts_ms,
                        payload,
                        node_pubkey: node_pubkey_hex.to_owned(),
                        node_sig,
                    };
                    let encoded = pipe_solana_grpc::proto::encode_stream_server_message(
                        &pipe_solana_grpc::proto::StreamServerMessage::ProgramFrame(pf),
                    );
                    match encode_grpc_frame_maybe_zstd(&encoded, want_zstd) {
                        Ok(wire) => (2u32, ProgramFrameAction::Emit(wire), 0, 1, String::new()),
                        Err(e) => (
                            3u32,
                            ProgramFrameAction::Drop,
                            1,
                            0,
                            format!("encode ProgramFrame failed: {e}"),
                        ),
                    }
                }
                pipe_sbpf::StreamVerdict::Error(code) => (
                    3u32,
                    ProgramFrameAction::Drop,
                    1,
                    0,
                    format!("program exited with error code {code}"),
                ),
            };
            let log_frame = if !exec.logs.is_empty() || !err_msg.is_empty() {
                let ev = pipe_solana_grpc::proto::ProgramLogEvent {
                    program_id: prog.program_id.clone(),
                    source_slot: sf.slot,
                    cu_used: exec.cu_used,
                    verdict: verdict_code,
                    logs: exec.logs,
                    error: err_msg,
                };
                let encoded = pipe_solana_grpc::proto::encode_stream_server_message(
                    &pipe_solana_grpc::proto::StreamServerMessage::ProgramLog(ev),
                );
                encode_grpc_frame_maybe_zstd(&encoded, want_zstd).ok()
            } else {
                None
            };
            StreamProgramOutcome {
                frame_action: action,
                log_frame,
                cu_used: exec.cu_used,
                dropped,
                emitted,
            }
        }
        Err(e) => {
            let ev = pipe_solana_grpc::proto::ProgramLogEvent {
                program_id: prog.program_id.clone(),
                source_slot: sf.slot,
                cu_used: 0,
                verdict: 3,
                logs: Vec::new(),
                error: e.to_string(),
            };
            let encoded = pipe_solana_grpc::proto::encode_stream_server_message(
                &pipe_solana_grpc::proto::StreamServerMessage::ProgramLog(ev),
            );
            let log_frame = encode_grpc_frame_maybe_zstd(&encoded, want_zstd).ok();
            StreamProgramOutcome {
                frame_action: ProgramFrameAction::Drop,
                log_frame,
                cu_used: 0,
                dropped: 1,
                emitted: 0,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, EDGE_POLICY_MLDSA_DOMAIN};

    fn sign_test_grant(
        witness_key: &SigningKey,
        client_pk: &str,
        allowed_nodes: Vec<String>,
        issued_at_ms: i64,
        expires_at_ms: i64,
    ) -> StreamSessionGrant {
        let mut g = StreamSessionGrant {
            v: 1,
            session_id: "sess_01test".into(),
            client_pubkey: client_pk.to_owned(),
            allowed_nodes,
            allowed_feeds: vec![
                "shredstream".into(),
                "trader_signals".into(),
                "geyser_shared".into(),
                "geyser_filtered".into(),
            ],
            max_streams: 4,
            max_bytes: 100 * 1024 * 1024,
            dual_stream: true,
            issued_at_ms,
            expires_at_ms,
            program_id: None,
            program_sha256: None,
            program_max_cu: None,
            program_max_map_bytes: None,
            program_config_b64: None,
            program_owner_scope: None,
            witness_id: "w-1".into(),
            public_key_hex: hex::encode(witness_key.verifying_key().to_bytes()),
            signature_hex: String::new(),
            pq_signature: None,
        };
        let msg = g.canonical_signing_message();
        g.signature_hex = hex::encode(witness_key.sign(msg.as_bytes()).to_bytes());
        let pq_seed = derive_mldsa_seed(EDGE_POLICY_MLDSA_DOMAIN, &witness_key.to_bytes());
        g.pq_signature = Some(PqDetachedSignature::sign_mldsa65(&pq_seed, msg.as_bytes()).unwrap());
        g
    }

    #[test]
    fn stream_session_grant_offline_verification_blocks_replay_and_wrong_mtls() {
        let witness = SigningKey::from_bytes(&[0x11; 32]);
        let witness_pk = hex::encode(witness.verifying_key().to_bytes());
        let witness_pq_pin = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            EDGE_POLICY_MLDSA_DOMAIN,
            &witness.to_bytes(),
        ))
        .unwrap();
        let wks = TrustedWitnessKeySet::new(vec![witness_pk], vec![witness_pq_pin.clone()]);

        let client_pk = "aa".repeat(32);
        let node_a = "11".repeat(32);
        let node_b = "22".repeat(32);
        let now_ms = 1_760_000_000_000i64;
        let grant = sign_test_grant(
            &witness,
            &client_pk,
            vec![node_a.clone()],
            now_ms,
            now_ms + 30 * 60 * 1000,
        );

        // 1. Valid mTLS + authorized node + PQ pin succeeds offline.
        grant
            .verify_offline(
                &client_pk,
                &node_a,
                &wks,
                std::slice::from_ref(&witness_pq_pin),
                true,
                now_ms + 1_000,
            )
            .unwrap();

        // 2. Wrong mTLS client pubkey MUST be rejected (rogue node cannot steal/replay grant).
        assert!(grant
            .verify_offline(
                &"bb".repeat(32),
                &node_a,
                &wks,
                std::slice::from_ref(&witness_pq_pin),
                true,
                now_ms + 1_000,
            )
            .is_err());

        // 3. Replaying grant on unauthorized node_b MUST be rejected.
        assert!(grant
            .verify_offline(
                &client_pk,
                &node_b,
                &wks,
                std::slice::from_ref(&witness_pq_pin),
                true,
                now_ms + 1_000,
            )
            .is_err());

        // 4. Expired grant MUST be rejected.
        assert!(grant
            .verify_offline(
                &client_pk,
                &node_a,
                &wks,
                std::slice::from_ref(&witness_pq_pin),
                true,
                now_ms + 31 * 60 * 1000,
            )
            .is_err());

        // 5. Grant with > 60m TTL MUST be rejected.
        let long_grant = sign_test_grant(
            &witness,
            &client_pk,
            vec![node_a.clone()],
            now_ms,
            now_ms + 61 * 60 * 1000,
        );
        assert!(long_grant
            .verify_offline(&client_pk, &node_a, &wks, &[witness_pq_pin], true, now_ms)
            .is_err());
    }

    #[test]
    fn compiled_geyser_filter_matches_yellowstone_proto_and_json_without_touching_origin_sig() {
        let acct_bytes = [0x77u8; 32];
        let owner_bytes = [0x88u8; 32];
        let other_bytes = [0x99u8; 32];
        let acct_b58 = bs58::encode(&acct_bytes).into_string();
        let owner_b58 = bs58::encode(&owner_bytes).into_string();
        let other_b58 = bs58::encode(&other_bytes).into_string();

        let filter = CompiledGeyserFilter::compile(&GeyserFilter {
            accounts: vec![acct_b58.clone()],
            programs: vec![],
            owners: vec![owner_b58.clone()],
            slots: false,
            transactions: true,
            account_updates: true,
            blocks: false,
            include_votes: false,
            include_failed: false,
            commitment: "confirmed".into(),
        });

        // Build native Yellowstone Protobuf SubscribeUpdate.account matching acct + owner.
        let mut acct_info = Vec::new();
        pb_push_bytes(&mut acct_info, 1, &acct_bytes);
        pb_push_bytes(&mut acct_info, 3, &owner_bytes);
        let mut upd_acct = Vec::new();
        pb_push_submsg(&mut upd_acct, 1, &acct_info);
        let mut proto_match = Vec::new();
        pb_push_submsg(&mut proto_match, 2, &upd_acct);
        assert!(filter.matches_payload(&proto_match));

        // Wrong owner in native Yellowstone Protobuf MUST NOT match.
        let mut bad_info = Vec::new();
        pb_push_bytes(&mut bad_info, 1, &acct_bytes);
        pb_push_bytes(&mut bad_info, 3, &other_bytes);
        let mut bad_upd = Vec::new();
        pb_push_submsg(&mut bad_upd, 1, &bad_info);
        let mut proto_nomatch = Vec::new();
        pb_push_submsg(&mut proto_nomatch, 2, &bad_upd);
        assert!(!filter.matches_payload(&proto_nomatch));

        // JSON payloads respect vote/failed/commitment/account/owner filters.
        let json_ok = format!(
            r#"{{"kind":"account","account":"{acct_b58}","owner":"{owner_b58}","commitment":"finalized"}}"#
        );
        assert!(filter.matches_payload(json_ok.as_bytes()));
        let json_low_commit = format!(
            r#"{{"kind":"account","account":"{acct_b58}","owner":"{owner_b58}","commitment":"processed"}}"#
        );
        assert!(!filter.matches_payload(json_low_commit.as_bytes()));
        let json_vote = format!(
            r#"{{"kind":"transaction","accounts":["{acct_b58}"],"is_vote":true,"commitment":"confirmed"}}"#
        );
        assert!(!filter.matches_payload(json_vote.as_bytes()));
        let json_other = format!(
            r#"{{"kind":"account","account":"{other_b58}","owner":"{owner_b58}","commitment":"confirmed"}}"#
        );
        assert!(!filter.matches_payload(json_other.as_bytes()));
    }

    #[test]
    fn proto3_client_and_server_messages_roundtrip_exact() {
        let sub = StreamClientMessage::Subscribe(SubscribeRequest {
            feed_kind: "geyser_filtered".into(),
            upstream_path: "/geyser.Geyser/Subscribe".into(),
            initial_subscribe_payload: vec![1, 2, 3],
            filter: Some(GeyserFilter {
                accounts: vec!["11111111111111111111111111111111".into()],
                programs: vec!["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".into()],
                owners: vec![],
                slots: true,
                transactions: true,
                account_updates: false,
                blocks: false,
                include_votes: false,
                include_failed: true,
                commitment: "confirmed".into(),
            }),
            from_slot: 400_123_456,
            want_zstd: true,
            stream_slot: 1,
            program_id: String::new(),
            program_sha256: String::new(),
        });
        assert_eq!(
            decode_stream_client_message(&encode_stream_client_message(&sub)).unwrap(),
            sub
        );

        let pong = StreamServerMessage::Pong(PongMsg {
            id: 42,
            client_ts_ms: 1760000000001,
            node_ts_ms: 1760000000009,
            head_slot: 400_123_456,
            origin_lag_ms: 18,
        });
        assert_eq!(
            decode_stream_server_message(&encode_stream_server_message(&pong)).unwrap(),
            pong
        );

        let frame = StreamServerMessage::Frame(SignedFrameMsg {
            feed_id: "solana-geyser:/geyser.Geyser/Subscribe".into(),
            slot: 400_123_456,
            seq_no: 99,
            origin_ts_ms: 1760000000000,
            payload_kind: PAYLOAD_KIND_GEYSER_UPDATE,
            payload: b"{\"slot\":400123456}".to_vec(),
            origin_pubkey: "ab".repeat(32),
            origin_sig: vec![0xcd; 64],
            flags: FRAME_FLAG_FILTERED_SUBSET,
        });
        assert_eq!(
            decode_stream_server_message(&encode_stream_server_message(&frame)).unwrap(),
            frame
        );
    }

    #[test]
    fn prepared_signed_frame_patches_filtered_flag_without_mutating_payload_or_sig() {
        for &init_flags in &[
            0u32,
            FRAME_FLAG_LEADER_SIGNED_SHRED,
            FRAME_FLAG_FILTERED_SUBSET,
        ] {
            // Test both a small payload (crosses 127->129 varint boundary) and a 1228B shred payload.
            for &payload_len in &[12usize, 1228usize] {
                let mut orig = SignedFrameMsg {
                    feed_id: "solana-geyser:/geyser.Geyser/Subscribe".into(),
                    slot: 410_123_456,
                    seq_no: 77,
                    origin_ts_ms: 1_760_000_000_000,
                    payload_kind: PAYLOAD_KIND_GEYSER_UPDATE,
                    payload: vec![0x5au8; payload_len],
                    origin_pubkey: "cd".repeat(32),
                    origin_sig: vec![0xef; 64],
                    flags: init_flags,
                };
                let encoded_pb =
                    encode_stream_server_message(&StreamServerMessage::Frame(orig.clone()));
                let raw_grpc = encode_grpc_frame(&encoded_pb);
                let orig_zstd = encode_grpc_frame_maybe_zstd(&encoded_pb, true).unwrap();
                let prepared =
                    match scan_prepared_stream_message(raw_grpc.clone(), Some(orig_zstd.clone()))
                        .unwrap()
                    {
                        PreparedStreamMessage::Frame(f) => f,
                        _ => panic!("expected PreparedStreamMessage::Frame"),
                    };
                assert_eq!(prepared.feed_id(), orig.feed_id.as_str());
                assert_eq!(prepared.payload(), orig.payload.as_slice());

                // Unfiltered identity must be byte-for-byte identical to upstream canonical frame.
                assert_eq!(prepared.wire_frame(false, false).unwrap(), raw_grpc);
                // Unfiltered zstd must reuse upstream's exact compressed frame with zero re-compression!
                assert_eq!(prepared.wire_frame(false, true).unwrap(), orig_zstd);

                // Filtered identity must set FRAME_FLAG_FILTERED_SUBSET while keeping payload + sig identical.
                let filtered_id = prepared.wire_frame(true, false).unwrap();
                let decoded_id = decode_stream_server_message(&filtered_id[5..]).unwrap();
                orig.flags |= FRAME_FLAG_FILTERED_SUBSET;
                assert_eq!(decoded_id, StreamServerMessage::Frame(orig.clone()));

                // Filtered zstd must decompress back to the exact same SignedFrame.
                let filtered_zstd = prepared.wire_frame(true, true).unwrap();
                let mut buf = BytesMut::from(filtered_zstd.as_ref());
                let mut dec = None;
                let mut out_frames = Vec::new();
                drain_grpc_frames_each_with_decompressor(
                    &mut buf,
                    GrpcStreamEncoding::Zstd,
                    &mut dec,
                    |f| out_frames.push(f),
                )
                .unwrap();
                assert_eq!(out_frames.len(), 1);
                assert_eq!(
                    decode_stream_server_message(&out_frames[0][5..]).unwrap(),
                    StreamServerMessage::Frame(orig)
                );
            }
        }
    }

    #[test]
    fn parsed_geyser_meta_matches_yellowstone_tx_account_keys_and_alt_loaded_addresses() {
        let acct_a = [0x11u8; 32];
        let alt_writable = [0x22u8; 32];
        let alt_readonly = [0x33u8; 32];
        let other = [0x44u8; 32];

        // Build Yellowstone SubscribeUpdate.transaction with Message.account_keys + ALT loaded addresses.
        let mut msg = Vec::new();
        pb_push_bytes(&mut msg, 2, &acct_a);
        let mut tx = Vec::new();
        pb_push_submsg(&mut tx, 2, &msg);
        let mut meta = Vec::new();
        pb_push_bytes(&mut meta, 12, &alt_writable);
        pb_push_bytes(&mut meta, 13, &alt_readonly);
        let mut info = Vec::new();
        pb_push_submsg(&mut info, 3, &tx);
        pb_push_submsg(&mut info, 4, &meta);
        let mut upd_tx = Vec::new();
        pb_push_submsg(&mut upd_tx, 1, &info);
        let mut upd = Vec::new();
        pb_push_submsg(&mut upd, 4, &upd_tx);

        let parsed = ParsedGeyserMeta::parse(&upd);
        for key in [acct_a, alt_writable, alt_readonly] {
            let flt = CompiledGeyserFilter::compile(&GeyserFilter {
                accounts: vec![bs58::encode(key).into_string()],
                transactions: true,
                ..Default::default()
            });
            assert!(flt.matches_parsed(&parsed));
        }
        let miss = CompiledGeyserFilter::compile(&GeyserFilter {
            accounts: vec![bs58::encode(other).into_string()],
            transactions: true,
            ..Default::default()
        });
        assert!(!miss.matches_parsed(&parsed));
    }

    #[test]
    fn stream_grant_backward_compat_and_program_binding_tamper_rejection() {
        use ed25519_dalek::Signer as _;
        let witness = SigningKey::from_bytes(&[0x11; 32]);
        let witness_pk = hex::encode(witness.verifying_key().to_bytes());
        let client_pk = hex::encode(
            SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
        );
        let node_pk = hex::encode(
            SigningKey::from_bytes(&[0x33; 32])
                .verifying_key()
                .to_bytes(),
        );
        let now_ms = chrono::Utc::now().timestamp_millis();

        let mut g = StreamSessionGrant {
            v: 1,
            session_id: "sess_abc123".into(),
            client_pubkey: client_pk.clone(),
            allowed_nodes: vec![node_pk.clone()],
            allowed_feeds: vec!["shredstream".into()],
            max_streams: 2,
            max_bytes: 1024 * 1024,
            dual_stream: false,
            issued_at_ms: now_ms - 1000,
            expires_at_ms: now_ms + 60_000,
            program_id: None,
            program_sha256: None,
            program_max_cu: None,
            program_max_map_bytes: None,
            program_config_b64: None,
            program_owner_scope: None,
            witness_id: "w1".into(),
            public_key_hex: witness_pk.clone(),
            signature_hex: String::new(),
            pq_signature: None,
        };
        let legacy_expected = format!(
            "{}1\nsess_abc123\n{client_pk}\n{node_pk}\nshredstream\n2\n1048576\nfalse\n{}\n{}",
            STREAM_GRANT_SIGNING_DOMAIN, g.issued_at_ms, g.expires_at_ms
        );
        assert_eq!(g.canonical_signing_message(), legacy_expected);

        g.program_id = Some("prog-1".into());
        g.program_sha256 = Some("ab".repeat(32));
        g.program_max_cu = Some(500_000);
        g.program_max_map_bytes = Some(1024);
        g.program_config_b64 = Some(base64::engine::general_purpose::STANDARD.encode(b"cfg"));
        g.program_owner_scope = Some("cd".repeat(32));
        let msg = g.canonical_signing_message();
        assert_ne!(msg, legacy_expected);
        g.signature_hex = hex::encode(witness.sign(msg.as_bytes()).to_bytes());
        let ks = TrustedWitnessKeySet::explicit(&[witness_pk]);
        g.verify_offline(&client_pk, &node_pk, &ks, &[], false, now_ms)
            .expect("program-bound grant must verify");

        let mut tampered_cu = g.clone();
        tampered_cu.program_max_cu = Some(1_000_000);
        assert!(tampered_cu
            .verify_offline(&client_pk, &node_pk, &ks, &[], false, now_ms)
            .is_err());

        let mut tampered_cfg = g;
        tampered_cfg.program_config_b64 =
            Some(base64::engine::general_purpose::STANDARD.encode(b"evil"));
        assert!(tampered_cfg
            .verify_offline(&client_pk, &node_pk, &ks, &[], false, now_ms)
            .is_err());
    }

    #[test]
    fn stream_sbpf_pass_drop_and_emit_node_sig_roundtrip() {
        let elf = include_bytes!("../../pipe-sbpf/tests/fixtures/stream_filter.so");
        let rt =
            Arc::new(pipe_sbpf::SbpfRuntime::new(pipe_sbpf::NodeSbpfBudget::default()).unwrap());
        let sha = rt.load_module(elf).unwrap();
        let node_key = SigningKey::from_bytes(&[0x77; 32]);
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());

        let prog = ActiveStreamProgram {
            runtime: rt,
            program_id: "stream-filter-test".into(),
            program_sha256: sha,
            scope_key: "owner:stream-filter-test".into(),
            config: Vec::new(),
            limits: pipe_sbpf::SbpfLimits::for_stream(500_000, 0, true),
        };

        let make_frame = |feed_id: &str, payload: &[u8]| {
            let encoded = pipe_solana_grpc::proto::encode_stream_server_message(
                &pipe_solana_grpc::proto::StreamServerMessage::Frame(
                    pipe_solana_grpc::proto::SignedFrame {
                        feed_id: feed_id.into(),
                        slot: 123,
                        seq_no: 7,
                        origin_ts_ms: 9999,
                        payload_kind: PAYLOAD_KIND_SHRED,
                        payload: payload.to_vec(),
                        origin_pubkey: "aa".repeat(32),
                        origin_sig: vec![0x42; 64],
                        flags: 0,
                    },
                ),
            );
            let raw = encode_grpc_frame(&encoded);
            match scan_prepared_stream_message(raw, None).unwrap() {
                PreparedStreamMessage::Frame(f) => f,
                _ => panic!("expected frame"),
            }
        };

        // Golden Lean `stream_filter.so` expects 4-byte feed_id "feed":
        // 'd' -> DROP, 'e' -> EMIT "lean-emit", anything else -> PASS (origin_sig untouched).
        let sf_pass = make_frame("feed", b"pass-payload");
        let out_pass =
            run_active_stream_program(&prog, &node_key, &node_pk, "feed", &sf_pass, false);
        assert!(matches!(out_pass.frame_action, ProgramFrameAction::Pass));
        assert!(out_pass.cu_used > 0);
        assert_eq!(out_pass.dropped, 0);
        assert_eq!(out_pass.emitted, 0);

        let sf_drop = make_frame("feed", b"drop-payload");
        let out_drop =
            run_active_stream_program(&prog, &node_key, &node_pk, "feed", &sf_drop, false);
        assert!(matches!(out_drop.frame_action, ProgramFrameAction::Drop));
        assert_eq!(out_drop.dropped, 1);

        let sf_emit = make_frame("feed", b"emit-payload");
        let out_emit =
            run_active_stream_program(&prog, &node_key, &node_pk, "feed", &sf_emit, false);
        assert_eq!(out_emit.emitted, 1);
        match out_emit.frame_action {
            ProgramFrameAction::Emit(wire) => {
                assert!(wire.len() > 5);
                let decoded =
                    pipe_solana_grpc::proto::decode_stream_server_message(&wire[5..]).unwrap();
                match decoded {
                    pipe_solana_grpc::proto::StreamServerMessage::ProgramFrame(mut pf) => {
                        assert_eq!(pf.payload, b"lean-emit");
                        assert_eq!(pf.program_id, prog.program_id);
                        pipe_solana_grpc::crypto::verify_program_frame_node_sig(&pf, &node_pk)
                            .expect("emitted ProgramFrame node signature must verify");
                        pf.payload.push(0xff);
                        assert!(pipe_solana_grpc::crypto::verify_program_frame_node_sig(
                            &pf, &node_pk
                        )
                        .is_err());
                    }
                    other => panic!("expected ProgramFrame, got {other:?}"),
                }
            }
            _ => panic!("expected Emit verdict"),
        }
    }
}
