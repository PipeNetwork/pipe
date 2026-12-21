//! Pipe inference node wire contract, version 2: the lattice control API,
//! the inference gateway it runs, and the pipe/pipefold nodes that serve tokens.
//!
//! Two copies must stay byte-identical: lattice's
//! `crates/lattice-control-plane-api/src/inference_node.rs` and pipe's
//! `crates/pipe-inference-node/src/wire.rs`. The file depends on serde,
//! serde_json and sha2 only.
//!
//! Every identity pairs an Ed25519 key (64 lowercase hex chars) with a FIPS 204
//! ML-DSA-65 public key (3,904 lowercase hex chars = 1,952 bytes). Every control
//! message, authority, gateway request, and receipt carries BOTH signatures
//! (128 lowercase hex Ed25519 + 6,618 lowercase hex ML-DSA-65 = 3,309 bytes, or
//! base64url no-pad `x-pipe-pq-signature` = 4,412 chars on gateway HTTP requests).
//!
//! None of the signed structs holds a float, so both sides serialize them
//! identically.
//!
//! - [`ENROLL_PATH`], once: an [`EnrollRequest`] carrying an optional one-time
//!   operator invite (omitting it performs permissionless self-enrollment into
//!   [`NodeStatus::Probation`], requiring `payout_wallet`), hybrid-signed by
//!   the node's Ed25519 + ML-DSA-65 identity, answered by [`Enrolled`].
//! - [`HEARTBEAT_PATH`], every [`HEARTBEAT_SECONDS`]: a [`NodeHeartbeat`]
//!   hybrid-signed with the node headers ([`node_call_signing_bytes`]),
//!   answered by a hybrid-signed [`SignedAuthority`] listing enabled gateways
//!   (including QUIC tunnel addresses and regions for zero-config discovery).
//! - Gateway requests: the gateway sends the customer's request body to the
//!   node's endpoint with [`GATEWAY_HEADER`], [`REQUEST_ID_HEADER`],
//!   [`EXPIRES_HEADER`], [`SIGNATURE_HEADER`] (Ed25519 hex), and
//!   [`PQ_SIGNATURE_HEADER`] (ML-DSA-65 base64url no-pad) over
//!   [`gateway_request_signing_bytes`]. The node refuses an unlisted gateway,
//!   an expired or far-future request, a reused request id, any invalid
//!   signature, a body mismatch, and any customer credential.
//! - [`RECEIPTS_PATH`], at most every [`RECEIPT_SECONDS`]: a [`ReceiptBatch`]
//!   of hybrid-signed [`SignedReceipt`]s for finished gateway requests.
//! - Tunnel, for a node behind NAT: the node dials a gateway's QUIC address
//!   with [`TUNNEL_ALPN`] (`pipe-inference-tunnel/2`) over TLS 1.3 with hybrid
//!   PQ key exchange (`X25519MLKEM768`) and RFC 7250 raw Ed25519 public keys.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROTOCOL: &str = "pipe-inference/2";
pub const ENROLL_PATH: &str = "/v1/inference/nodes/enroll";
pub const HEARTBEAT_PATH: &str = "/v1/inference/nodes/heartbeat";
pub const RECEIPTS_PATH: &str = "/v1/inference/nodes/receipts";
pub const NODE_ME_PATH: &str = "/v1/inference/nodes/me";
pub const NODE_EARNINGS_PATH: &str = "/v1/inference/nodes/me/earnings";
pub const NODE_AUDITS_PATH: &str = "/v1/inference/nodes/me/audits";
pub const NODE_LINK_PATH: &str = "/v1/inference/nodes/link";
pub const TEE_CHALLENGE_PATH: &str = "/v1/inference/nodes/tee-challenge";
pub const TEE_ATTEST_PATH: &str = "/v1/inference/nodes/tee-attestation";
pub const MARKET_PATH: &str = "/v1/inference/market";
pub const TEE_BIND_DOMAIN: &[u8] = b"pipe-inference/tee-bind/v2\0";
pub const MAX_TEE_EVIDENCE_BYTES: usize = 64 * 1024;
pub const TEE_CHALLENGE_TTL_SECONDS: u64 = 120;

/// Node-signed control-plane calls: Ed25519 pubkey, unix timestamp, Ed25519
/// signature hex, and ML-DSA-65 signature (base64url no-pad) over
/// [`node_call_signing_bytes`].
pub const NODE_HEADER: &str = "x-pipe-node";
pub const TIMESTAMP_HEADER: &str = "x-pipe-timestamp";
/// Shared by node calls and gateway requests (Ed25519, 128 lowercase hex).
pub const SIGNATURE_HEADER: &str = "x-pipe-signature";
/// Shared by node calls and gateway requests (ML-DSA-65, base64url no-pad).
pub const PQ_SIGNATURE_HEADER: &str = "x-pipe-pq-signature";
/// Gateway requests to a node.
pub const GATEWAY_HEADER: &str = "x-pipe-gateway";
pub const REQUEST_ID_HEADER: &str = "x-pipe-request-id";
pub const EXPIRES_HEADER: &str = "x-pipe-expires";

/// Canonical ML-DSA-65 key-derivation domains (shared between Pipe and Lattice).
pub const PIPE_NODE_MLDSA_DOMAIN: &str = "pipe-node-mldsa65-v1\n";
pub const INFERENCE_CONTROL_MLDSA_DOMAIN: &str = "pipe-inference-control-mldsa65-v1\n";
pub const INFERENCE_GATEWAY_MLDSA_DOMAIN: &str = "pipe-inference-gateway-mldsa65-v1\n";

pub const ML_DSA_65_PUBKEY_BYTES: usize = 1_952;
pub const ML_DSA_65_SIG_BYTES: usize = 3_309;

pub const HEARTBEAT_SECONDS: u64 = 5;
pub const RECEIPT_SECONDS: u64 = 10;
/// An authority is never valid for longer than this after it is issued.
pub const AUTHORITY_SECONDS: u64 = 60;
pub const MAX_CLOCK_SKEW_SECONDS: u64 = 30;
/// A gateway request expires at most this long after it is signed. A node
/// keeps every request id it accepted until the request's expiry has passed.
pub const MAX_REQUEST_SECONDS: u64 = 120;
pub const MAX_MODELS: usize = 32;
pub const MAX_GATEWAYS: usize = 32;
pub const MAX_RECEIPTS: usize = 500;
pub const MAX_LABEL: usize = 64;
pub const MAX_ENDPOINT: usize = 256;
pub const MAX_VERSION: usize = 64;
pub const MAX_TUNNEL_ADDR: usize = 256;
pub const MAX_REGION: usize = 32;
/// One receipt's token counts are never larger than this.
pub const MAX_TOKENS: u64 = 16_777_216;
/// The highest price a node may ask, per million tokens: $1,000.
pub const MAX_PRICE_MICROS_PER_MTOK: u64 = 1_000_000_000;

pub const ENROLL_DOMAIN: &[u8] = b"pipe-inference/enroll/v2\0";
pub const NODE_CALL_DOMAIN: &[u8] = b"pipe-inference/node-call/v2\0";
pub const AUTHORITY_DOMAIN: &[u8] = b"pipe-inference/authority/v2\0";
pub const GATEWAY_REQUEST_DOMAIN: &[u8] = b"pipe-inference/gateway-request/v2\0";
pub const RECEIPT_DOMAIN: &[u8] = b"pipe-inference/receipt/v2\0";
pub const LINK_NODE_DOMAIN: &[u8] = b"pipe-inference/link-node/v2\0";

/// Lowercase hex of exactly `bytes` bytes.
pub fn lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

/// Decodes lowercase hex only, so one value has one spelling.
pub fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || !lower_hex(value, value.len() / 2) {
        return None;
    }
    let digit = |b: u8| {
        if b.is_ascii_digit() {
            b - b'0'
        } else {
            b - b'a' + 10
        }
    };
    Some(
        value
            .as_bytes()
            .chunks(2)
            .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
            .collect(),
    )
}

/// Base64url no-padding encoder (keeps `wire.rs` free of extra crates).
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = input.get(i + 1).copied().unwrap_or(0) as u32;
        let b2 = input.get(i + 2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 63) as usize] as char);
        out.push(TABLE[((triple >> 12) & 63) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 63) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 63) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Base64url no-padding decoder. Rejects padding, whitespace, and non-canonical trailing bits.
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let val = |b: u8| -> Option<u32> {
        Some(match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    };
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let a = val(bytes[i])?;
        let b = val(bytes[i + 1])?;
        if rem == 2 {
            if b & 0x0f != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
            break;
        }
        let c = val(bytes[i + 2])?;
        if rem == 3 {
            if c & 0x03 != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            break;
        }
        let d = val(bytes[i + 3])?;
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        out.push(((triple >> 8) & 0xff) as u8);
        out.push((triple & 0xff) as u8);
        i += 4;
    }
    Some(out)
}

/// Encodes an ML-DSA-65 signature (hex) as compact base64url no-pad for HTTP headers.
pub fn pq_sig_header_encode_hex(sig_hex: &str) -> Option<String> {
    if !pq_signature_ok(sig_hex) {
        return None;
    }
    let raw = hex_decode(sig_hex)?;
    Some(base64url_encode(&raw))
}

/// Decodes a `x-pipe-pq-signature` HTTP header into lowercase hex (6,618 chars).
pub fn pq_sig_header_decode_hex(header_value: &str) -> Option<String> {
    let raw = base64url_decode(header_value)?;
    if raw.len() != ML_DSA_65_SIG_BYTES {
        return None;
    }
    Some(hex_encode(&raw))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// An Ed25519 public key as 64 lowercase hex characters.
pub fn pubkey_ok(value: &str) -> bool {
    lower_hex(value, 32)
}

/// An Ed25519 signature as 128 lowercase hex characters.
pub fn signature_ok(value: &str) -> bool {
    lower_hex(value, 64)
}

/// A FIPS 204 ML-DSA-65 public key as 3,904 lowercase hex characters.
pub fn pq_pubkey_ok(value: &str) -> bool {
    lower_hex(value, ML_DSA_65_PUBKEY_BYTES)
}

/// A FIPS 204 ML-DSA-65 signature as 6,618 lowercase hex characters.
pub fn pq_signature_ok(value: &str) -> bool {
    lower_hex(value, ML_DSA_65_SIG_BYTES)
}

/// Valid execution backend tag advertised by a node.
pub fn backend_ok(value: &str) -> bool {
    matches!(value, "cpu" | "metal" | "mlx" | "cuda" | "sidecar")
}

/// A request id: a lowercase hyphenated UUID.
pub fn request_id_ok(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        })
}

/// A catalog model id: 1 to 96 characters of lowercase letters, digits and
/// `.`, `-`, `_`, `/` or `:`, starting with a letter or digit.
pub fn model_ok(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 96
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-/:".contains(b))
}

/// A short printable label without control characters.
pub fn label_ok(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_LABEL && !value.chars().any(char::is_control)
}

/// An HTTP(S) origin, optionally with a path, or `"tunnel"`.
pub fn endpoint_ok(value: &str) -> bool {
    if value == TUNNEL_ENDPOINT {
        return true;
    }
    let rest = match value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    {
        Some(rest) => rest,
        None => return false,
    };
    value.len() <= MAX_ENDPOINT
        && !rest.is_empty()
        && !rest.starts_with('/')
        && !value.ends_with('/')
        && !rest.contains(['@', '?', '#', ' ', '\\'])
        && !rest.chars().any(char::is_control)
}

/// Optional gateway QUIC tunnel address (`host:port`, no scheme or whitespace).
pub fn tunnel_addr_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TUNNEL_ADDR
        && !value.contains(['/', '?', '#', '@', ' ', '\\'])
        && !value.chars().any(char::is_control)
        && value.contains(':')
}

/// Optional gateway region tag.
pub fn region_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REGION
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// The endpoint of a node that gateways reach only through its tunnel.
pub const TUNNEL_ENDPOINT: &str = "tunnel";

/// The QUIC application protocol (ALPN) of the v2 node tunnel.
pub const TUNNEL_ALPN: &[u8] = b"pipe-inference-tunnel/2";

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// An Ed25519 key as the SubjectPublicKeyInfo a tunnel peer presents.
pub fn tunnel_spki(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(pubkey);
    der
}

/// The Ed25519 key a tunnel peer presented, when its SubjectPublicKeyInfo
/// is exactly one.
pub fn tunnel_spki_pubkey(der: &[u8]) -> Option<[u8; 32]> {
    if der.len() != ED25519_SPKI_PREFIX.len() + 32 || der[..12] != ED25519_SPKI_PREFIX {
        return None;
    }
    der[12..].try_into().ok()
}

/// A base58 Solana address (32 to 44 characters).
pub fn wallet_ok(value: &str) -> bool {
    (32..=44).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() && !b"0OIl".contains(&b))
}

fn finite_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    /// Enrolled via operator invite, waiting for activation.
    Pending,
    /// Serves gateway requests.
    Active,
    /// Finishes what it has; gateways send it nothing new.
    Draining,
    /// Held out by failed audits until its suspension ends.
    Suspended,
    /// Self-enrolled or returning from suspension: receives audits only until
    /// it passes enough to promote to Active.
    Probation,
    /// Removed by an operator.
    Disabled,
}

impl NodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Suspended => "suspended",
            Self::Probation => "probation",
            Self::Disabled => "disabled",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Self::Pending,
            "active" => Self::Active,
            "draining" => Self::Draining,
            "suspended" => Self::Suspended,
            "probation" => Self::Probation,
            "disabled" => Self::Disabled,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub protocol: String,
    /// Optional one-time operator invite. When omitted, self-enrollment enters
    /// `Probation` directly and requires `payout_wallet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    pub node_pubkey: String,
    pub node_pq_pubkey: String,
    pub endpoint: String,
    pub label: String,
    pub payout_wallet: Option<String>,
    pub signed_at: u64,
    pub signature: String,
    pub pq_signature: String,
}

/// What an enrollment hybrid signature covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollClaims {
    pub protocol: String,
    pub invite_sha256: Option<String>,
    pub node_pubkey: String,
    pub node_pq_pubkey: String,
    pub endpoint: String,
    pub label: String,
    pub payout_wallet: Option<String>,
    pub signed_at: u64,
}

impl EnrollRequest {
    pub fn claims(&self) -> EnrollClaims {
        EnrollClaims {
            protocol: self.protocol.clone(),
            invite_sha256: self.invite.as_deref().map(|i| sha256_hex(i.as_bytes())),
            node_pubkey: self.node_pubkey.clone(),
            node_pq_pubkey: self.node_pq_pubkey.clone(),
            endpoint: self.endpoint.clone(),
            label: self.label.clone(),
            payout_wallet: self.payout_wallet.clone(),
            signed_at: self.signed_at,
        }
    }

    /// Shape and freshness. The caller verifies both Ed25519 and ML-DSA-65 signatures.
    pub fn check(&self, now: u64) -> Result<(), String> {
        if self.protocol != PROTOCOL {
            return Err(format!("protocol must be {PROTOCOL}"));
        }
        match self.invite.as_deref() {
            Some(inv) if !finite_text(inv, 256) => {
                return Err("invite must be 1 to 256 printable characters".into());
            }
            None if self.payout_wallet.is_none() => {
                return Err("self-enrollment without an invite requires payout_wallet".into());
            }
            _ => {}
        }
        if !pubkey_ok(&self.node_pubkey) {
            return Err("node_pubkey must be 64 lowercase hex characters".into());
        }
        if !pq_pubkey_ok(&self.node_pq_pubkey) {
            return Err("node_pq_pubkey must be 3904 lowercase hex characters (ML-DSA-65)".into());
        }
        if !endpoint_ok(&self.endpoint) {
            return Err(
                "endpoint must be 'tunnel' or an http(s) URL without credentials, query or fragment"
                    .into(),
            );
        }
        if !label_ok(&self.label) {
            return Err(format!(
                "label must be 1 to {MAX_LABEL} printable characters"
            ));
        }
        if self.payout_wallet.as_deref().is_some_and(|w| !wallet_ok(w)) {
            return Err("payout_wallet must be a base58 Solana address".into());
        }
        if self.signed_at.abs_diff(now) > MAX_CLOCK_SKEW_SECONDS {
            return Err("signed_at is outside the allowed clock skew".into());
        }
        if !signature_ok(&self.signature) {
            return Err("signature must be 128 lowercase hex characters".into());
        }
        if !pq_signature_ok(&self.pq_signature) {
            return Err("pq_signature must be 6618 lowercase hex characters (ML-DSA-65)".into());
        }
        Ok(())
    }
}

pub fn enroll_signing_bytes(claims: &EnrollClaims) -> Vec<u8> {
    let mut bytes = ENROLL_DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(claims).expect("claims serialize"));
    bytes
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrolled {
    pub protocol: String,
    pub node_pubkey: String,
    pub node_pq_pubkey_sha256: String,
    pub status: NodeStatus,
    /// Control-plane Ed25519 key that co-signs authorities.
    pub control_pubkey: String,
    /// Control-plane ML-DSA-65 key that co-signs authorities.
    pub control_pq_pubkey: String,
}

/// One model a node serves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapacity {
    /// The catalog model id the node answers to.
    pub model: String,
    /// Execution backend tag: `cpu`, `metal`, `mlx`, `cuda`, or `sidecar`.
    pub backend: String,
    /// SHA-256 of the checkpoint manifest the node loaded, if it knows one.
    pub revision_sha256: Option<String>,
    /// Requests it can decode at once.
    pub slots: u32,
    /// Requests decoding now.
    pub active: u32,
    /// Requests admitted and waiting for a slot.
    pub queued: u32,
    pub context_tokens: u32,
    pub max_output_tokens: u32,
    /// Recent decode throughput of one request, in thousandths of a token
    /// per second.
    pub decode_milli_tps: Option<u64>,
    /// What the node charges for this model. Absent, it charges the
    /// catalog's default price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price: Option<OfferPrice>,
}

/// A node's price for one model, in micro-USD per million tokens. Cached
/// prompt tokens cost at most what other prompt tokens cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferPrice {
    pub input_micros_per_mtok: u64,
    pub cached_input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
}

impl OfferPrice {
    pub fn check(&self) -> Result<(), String> {
        if self.input_micros_per_mtok > MAX_PRICE_MICROS_PER_MTOK
            || self.output_micros_per_mtok > MAX_PRICE_MICROS_PER_MTOK
        {
            return Err(format!(
                "prices are at most {MAX_PRICE_MICROS_PER_MTOK} micro-USD per million tokens"
            ));
        }
        if self.cached_input_micros_per_mtok > self.input_micros_per_mtok {
            return Err("cached input may not cost more than input".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHeartbeat {
    pub protocol: String,
    /// Consecutive per node process, starting at 1.
    pub seq: u64,
    pub endpoint: String,
    pub version: String,
    /// The operator asked the node to stop taking new requests.
    pub draining: bool,
    pub payout_wallet: Option<String>,
    pub models: Vec<ModelCapacity>,
}

impl NodeHeartbeat {
    pub fn check(&self) -> Result<(), String> {
        if self.protocol != PROTOCOL {
            return Err(format!("protocol must be {PROTOCOL}"));
        }
        if self.seq == 0 {
            return Err("seq starts at 1".into());
        }
        if !endpoint_ok(&self.endpoint) {
            return Err(
                "endpoint must be 'tunnel' or an http(s) URL without credentials, query or fragment"
                    .into(),
            );
        }
        if !finite_text(&self.version, MAX_VERSION) {
            return Err(format!(
                "version must be 1 to {MAX_VERSION} printable characters"
            ));
        }
        if self.payout_wallet.as_deref().is_some_and(|w| !wallet_ok(w)) {
            return Err("payout_wallet must be a base58 Solana address".into());
        }
        if self.models.len() > MAX_MODELS {
            return Err(format!("at most {MAX_MODELS} models"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for model in &self.models {
            if !model_ok(&model.model) || !seen.insert(model.model.as_str()) {
                return Err(format!("model {:?} is invalid or repeated", model.model));
            }
            if !backend_ok(&model.backend) {
                return Err(format!(
                    "model {:?}: backend must be one of cpu, metal, mlx, cuda, sidecar",
                    model.model
                ));
            }
            if model
                .revision_sha256
                .as_deref()
                .is_some_and(|h| !lower_hex(h, 32))
            {
                return Err("revision_sha256 must be 64 lowercase hex characters".into());
            }
            if model.slots == 0
                || model.slots > 4096
                || model.active > 65_536
                || model.queued > 65_536
            {
                return Err("slots must be 1 to 4096; active and queued at most 65536".into());
            }
            if model.context_tokens == 0 || model.max_output_tokens == 0 {
                return Err("context_tokens and max_output_tokens must be positive".into());
            }
            if let Some(price) = &model.price {
                price
                    .check()
                    .map_err(|e| format!("model {:?}: {e}", model.model))?;
            }
        }
        Ok(())
    }
}

/// An enabled gateway advertised in [`Authority`] so nodes behind NAT can
/// auto-dial QUIC tunnels and verify hybrid Ed25519 + ML-DSA-65 request signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayInfo {
    pub pubkey: String,
    pub pq_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub protocol: String,
    pub node_pubkey: String,
    pub status: NodeStatus,
    /// Enabled gateways whose requests the node may serve, sorted by `pubkey`.
    pub gateways: Vec<GatewayInfo>,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Authority {
    /// Whether this authority (once both Ed25519 and ML-DSA-65 signatures verify
    /// against the pinned control-plane keys) is for `node` and in force at `now`.
    pub fn check(&self, node: &str, now: u64) -> Result<(), String> {
        if self.protocol != PROTOCOL {
            return Err(format!("protocol must be {PROTOCOL}"));
        }
        if self.node_pubkey != node {
            return Err("authority is for another node".into());
        }
        if self.expires_at <= self.issued_at || self.expires_at - self.issued_at > AUTHORITY_SECONDS
        {
            return Err("authority lifetime is invalid".into());
        }
        if now + MAX_CLOCK_SKEW_SECONDS < self.issued_at || now >= self.expires_at {
            return Err("authority is not in force".into());
        }
        if self.gateways.len() > MAX_GATEWAYS {
            return Err(format!("at most {MAX_GATEWAYS} gateways"));
        }
        for gw in &self.gateways {
            if !pubkey_ok(&gw.pubkey) || !pq_pubkey_ok(&gw.pq_pubkey) {
                return Err("gateway keys must be valid Ed25519 + ML-DSA-65 hex".into());
            }
            if gw
                .tunnel_addr
                .as_deref()
                .is_some_and(|a| !tunnel_addr_ok(a))
            {
                return Err("gateway tunnel_addr is invalid".into());
            }
            if gw.region.as_deref().is_some_and(|r| !region_ok(r)) {
                return Err("gateway region is invalid".into());
            }
        }
        if !self.gateways.windows(2).all(|w| w[0].pubkey < w[1].pubkey) {
            return Err("gateways must be sorted distinct keys".into());
        }
        Ok(())
    }
}

pub fn authority_signing_bytes(authority: &Authority) -> Vec<u8> {
    let mut bytes = AUTHORITY_DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(authority).expect("authority serializes"));
    bytes
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuthority {
    pub authority: Authority,
    /// Control-plane Ed25519 key that co-signed it.
    pub signer: String,
    /// Control-plane ML-DSA-65 key that co-signed it.
    pub signer_pq_pubkey: String,
    pub signature: String,
    pub pq_signature: String,
}

/// What a node-signed control-plane call's hybrid signature covers: method,
/// path, unix timestamp, and body SHA-256.
pub fn node_call_signing_bytes(method: &str, path: &str, timestamp: u64, body: &[u8]) -> Vec<u8> {
    let mut bytes = NODE_CALL_DOMAIN.to_vec();
    bytes.extend(format!("{method}\n{path}\n{timestamp}\n{}", sha256_hex(body)).as_bytes());
    bytes
}

/// What a node-to-Pipe-account link signature covers.
pub fn link_node_signing_bytes(
    node_pubkey: &str,
    node_pq_pubkey: &str,
    account_id: &str,
    timestamp: u64,
) -> Vec<u8> {
    let mut bytes = LINK_NODE_DOMAIN.to_vec();
    bytes.extend(format!("{node_pubkey}\n{node_pq_pubkey}\n{account_id}\n{timestamp}").as_bytes());
    bytes
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkNodeRequest {
    pub protocol: String,
    pub node_pubkey: String,
    pub node_pq_pubkey: String,
    pub account_id: String,
    pub timestamp: u64,
    pub signature: String,
    pub pq_signature: String,
}

impl LinkNodeRequest {
    pub fn check(&self, now: u64) -> Result<(), String> {
        if self.protocol != PROTOCOL {
            return Err(format!("protocol must be {PROTOCOL}"));
        }
        if !pubkey_ok(&self.node_pubkey) || !pq_pubkey_ok(&self.node_pq_pubkey) {
            return Err("node keys must be valid Ed25519 + ML-DSA-65 hex".into());
        }
        if self.account_id.is_empty() || self.account_id.len() > 128 {
            return Err("account_id is invalid".into());
        }
        if self.timestamp.abs_diff(now) > MAX_CLOCK_SKEW_SECONDS {
            return Err("timestamp is outside the allowed clock skew".into());
        }
        if !signature_ok(&self.signature) || !pq_signature_ok(&self.pq_signature) {
            return Err("signatures must be valid Ed25519 + ML-DSA-65 hex".into());
        }
        Ok(())
    }
}

/// What a gateway request's hybrid signature covers.
pub fn gateway_request_signing_bytes(
    method: &str,
    path: &str,
    request_id: &str,
    gateway: &str,
    node: &str,
    expires: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut bytes = GATEWAY_REQUEST_DOMAIN.to_vec();
    bytes.extend(
        format!(
            "{method}\n{path}\n{request_id}\n{gateway}\n{node}\n{expires}\n{}",
            sha256_hex(body)
        )
        .as_bytes(),
    );
    bytes
}

/// Checks a gateway request's headers before its body is read.
pub fn gateway_request_fresh(request_id: &str, expires: u64, now: u64) -> Result<(), String> {
    if !request_id_ok(request_id) {
        return Err("request id must be a lowercase UUID".into());
    }
    if expires <= now {
        return Err("request has expired".into());
    }
    if expires > now + MAX_REQUEST_SECONDS + MAX_CLOCK_SKEW_SECONDS {
        return Err("request expiry is too far ahead".into());
    }
    Ok(())
}

/// What a node reports for one finished gateway request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub request_id: String,
    pub gateway: String,
    pub node: String,
    pub model: String,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub finish_reason: String,
    pub status: u16,
    pub started_at: u64,
    pub finished_at: u64,
}

impl Receipt {
    pub fn check(&self) -> Result<(), String> {
        if !request_id_ok(&self.request_id) {
            return Err("request_id must be a lowercase UUID".into());
        }
        if !pubkey_ok(&self.gateway) || !pubkey_ok(&self.node) {
            return Err("gateway and node must be 64 lowercase hex characters".into());
        }
        if !model_ok(&self.model) {
            return Err("model is invalid".into());
        }
        if self.prompt_tokens > MAX_TOKENS
            || self.completion_tokens > MAX_TOKENS
            || self.cached_tokens > self.prompt_tokens
        {
            return Err("token counts are out of range".into());
        }
        if !finite_text(&self.finish_reason, 32) {
            return Err("finish_reason must be 1 to 32 printable characters".into());
        }
        if !(100..=599).contains(&self.status) {
            return Err("status must be an HTTP status".into());
        }
        if self.finished_at < self.started_at {
            return Err("finished_at precedes started_at".into());
        }
        Ok(())
    }
}

pub fn receipt_signing_bytes(receipt: &Receipt) -> Vec<u8> {
    let mut bytes = RECEIPT_DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(receipt).expect("receipt serializes"));
    bytes
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    pub signature: String,
    pub pq_signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBatch {
    pub protocol: String,
    pub receipts: Vec<SignedReceipt>,
}

impl ReceiptBatch {
    pub fn check(&self, node: &str) -> Result<(), String> {
        if self.protocol != PROTOCOL {
            return Err(format!("protocol must be {PROTOCOL}"));
        }
        if self.receipts.is_empty() || self.receipts.len() > MAX_RECEIPTS {
            return Err(format!("a batch holds 1 to {MAX_RECEIPTS} receipts"));
        }
        for signed in &self.receipts {
            signed.receipt.check()?;
            if signed.receipt.node != node {
                return Err("a receipt names another node".into());
            }
            if !signature_ok(&signed.signature) || !pq_signature_ok(&signed.pq_signature) {
                return Err("receipt signatures must be valid Ed25519 + ML-DSA-65 hex".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRejection {
    pub request_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptsAccepted {
    pub accepted: u32,
    pub rejected: Vec<ReceiptRejection>,
}

pub fn tee_platform_ok(platform: &str) -> bool {
    matches!(platform, "sev_snp" | "tdx" | "nvidia_cc" | "tdx_nvidia_cc")
}

pub fn tee_measurement_ok(hex: &str) -> bool {
    (64..=96).contains(&hex.len()) && hex.len() % 2 == 0 && lower_hex(hex, hex.len() / 2)
}

pub fn tee_nonce_ok(hex: &str) -> bool {
    (32..=128).contains(&hex.len()) && hex.len() % 2 == 0 && lower_hex(hex, hex.len() / 2)
}

/// Deterministic SHA-256 report-data digest binding a hardware TEE quote to
/// this node's hybrid identity (`Ed25519 + ML-DSA-65`) and a single-use nonce.
pub fn tee_binding_sha256(
    node_pubkey: &str,
    node_pq_pubkey_sha256: &str,
    challenge_nonce: &str,
) -> String {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(TEE_BIND_DOMAIN);
    out.extend_from_slice(node_pubkey.as_bytes());
    out.push(0);
    out.extend_from_slice(node_pq_pubkey_sha256.as_bytes());
    out.push(0);
    out.extend_from_slice(challenge_nonce.as_bytes());
    sha256_hex(&out)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeChallengeResponse {
    pub protocol: String,
    pub nonce: String,
    pub report_data_sha256: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeAttestRequest {
    pub protocol: String,
    pub platform: String,
    pub measurement_hex: String,
    pub challenge_nonce: String,
    pub evidence_b64: String,
}

impl TeeAttestRequest {
    pub fn check(&self) -> Result<(), String> {
        if self.protocol != PROTOCOL {
            return Err(format!("protocol must be {PROTOCOL}"));
        }
        if !tee_platform_ok(&self.platform) {
            return Err("unsupported TEE platform".into());
        }
        if !tee_measurement_ok(&self.measurement_hex) {
            return Err("measurement_hex must be 32 to 48 bytes lowercase hex".into());
        }
        if !tee_nonce_ok(&self.challenge_nonce) {
            return Err("challenge_nonce must be 16 to 64 bytes lowercase hex".into());
        }
        let max_b64 = (MAX_TEE_EVIDENCE_BYTES * 4) / 3 + 16;
        if self.evidence_b64.is_empty() || self.evidence_b64.len() > max_b64 {
            return Err("evidence_b64 must be non-empty and within 64 KiB decoded".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeAttestResponse {
    pub protocol: String,
    pub node_pubkey: String,
    pub platform: String,
    pub measurement_hex: String,
    pub tcb_version: String,
    pub attested_at: u64,
    pub expires_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_base64url_round_trip() {
        let bytes = [0u8, 1, 0xab, 0xff, 0x42];
        assert_eq!(hex_encode(&bytes), "0001abff42");
        assert_eq!(hex_decode("0001abff42").unwrap(), bytes);
        assert!(hex_decode("0001ABFF").is_none());

        for len in [0usize, 1, 2, 3, 4, 32, ML_DSA_65_SIG_BYTES] {
            let sample: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = base64url_encode(&sample);
            assert!(!enc.contains('='));
            assert_eq!(base64url_decode(&enc).unwrap(), sample);
        }
        let sig_hex = "ab".repeat(ML_DSA_65_SIG_BYTES);
        let hdr = pq_sig_header_encode_hex(&sig_hex).unwrap();
        assert_eq!(pq_sig_header_decode_hex(&hdr).unwrap(), sig_hex);
        assert!(pq_sig_header_decode_hex("short").is_none());
    }

    #[test]
    fn request_ids_models_backends_and_endpoints() {
        assert!(request_id_ok("0f8e6c1a-1234-4abc-8def-0123456789ab"));
        assert!(!request_id_ok("0F8E6C1A-1234-4ABC-8DEF-0123456789AB"));
        assert!(model_ok("pipe/deepseek-v4.1-flash:fp8"));
        assert!(!model_ok("DeepSeek"));
        for b in ["cpu", "metal", "mlx", "cuda", "sidecar"] {
            assert!(backend_ok(b));
        }
        assert!(!backend_ok("tpu"));
        assert!(endpoint_ok("tunnel"));
        assert!(endpoint_ok("https://node.example:8443/pipefold"));
        assert!(!endpoint_ok("https://user:pw@node.example"));
        assert!(tunnel_addr_ok("gw1.pipe.network:8443"));
        assert!(!tunnel_addr_ok("https://gw1.pipe.network:8443"));
        assert!(region_ok("us-west-2"));
        assert!(!region_ok("US WEST"));
    }

    #[test]
    fn enroll_requires_wallet_when_no_invite() {
        let mut req = EnrollRequest {
            protocol: PROTOCOL.into(),
            invite: None,
            node_pubkey: "aa".repeat(32),
            node_pq_pubkey: "bb".repeat(ML_DSA_65_PUBKEY_BYTES),
            endpoint: TUNNEL_ENDPOINT.into(),
            label: "node-1".into(),
            payout_wallet: None,
            signed_at: 100,
            signature: "cc".repeat(64),
            pq_signature: "dd".repeat(ML_DSA_65_SIG_BYTES),
        };
        assert!(req.check(100).is_err());
        req.payout_wallet = Some("5YzJQX2fAFjPPERodrCADhaD2yjYnERw2Jzn1T6CTCLD".into());
        assert!(req.check(100).is_ok());
    }

    #[test]
    fn authority_checks_gateway_infos_sorted() {
        let gw1 = GatewayInfo {
            pubkey: "aa".repeat(32),
            pq_pubkey: "11".repeat(ML_DSA_65_PUBKEY_BYTES),
            tunnel_addr: Some("gw1.example:9443".into()),
            region: Some("us-east".into()),
        };
        let gw2 = GatewayInfo {
            pubkey: "bb".repeat(32),
            pq_pubkey: "22".repeat(ML_DSA_65_PUBKEY_BYTES),
            tunnel_addr: None,
            region: None,
        };
        let authority = Authority {
            protocol: PROTOCOL.into(),
            node_pubkey: "cc".repeat(32),
            status: NodeStatus::Probation,
            gateways: vec![gw1.clone(), gw2.clone()],
            issued_at: 100,
            expires_at: 160,
        };
        authority.check(&"cc".repeat(32), 120).unwrap();
        let mut unsorted = authority;
        unsorted.gateways.reverse();
        assert!(unsorted.check(&"cc".repeat(32), 120).is_err());
    }

    #[test]
    fn tee_validators_binding_and_request_checks() {
        assert!(tee_platform_ok("sev_snp"));
        assert!(tee_platform_ok("tdx"));
        assert!(tee_platform_ok("nvidia_cc"));
        assert!(tee_platform_ok("tdx_nvidia_cc"));
        assert!(!tee_platform_ok("sgx"));
        let m = "ab".repeat(48);
        assert!(tee_measurement_ok(&m));
        assert!(tee_measurement_ok(&"cd".repeat(32)));
        assert!(!tee_measurement_ok(&"AB".repeat(32)));
        assert!(!tee_measurement_ok("deadbeef"));
        let n = "11".repeat(32);
        let b1 = tee_binding_sha256(&"aa".repeat(32), &"bb".repeat(32), &n);
        let b2 = tee_binding_sha256(&"aa".repeat(32), &"bb".repeat(32), &"22".repeat(32));
        assert_eq!(b1.len(), 64);
        assert_ne!(b1, b2);
        let req = TeeAttestRequest {
            protocol: PROTOCOL.into(),
            platform: "tdx_nvidia_cc".into(),
            measurement_hex: m,
            challenge_nonce: n,
            evidence_b64: "AAAA".into(),
        };
        assert!(req.check().is_ok());
        let mut bad = req;
        bad.evidence_b64 = String::new();
        assert!(bad.check().is_err());
    }
}
