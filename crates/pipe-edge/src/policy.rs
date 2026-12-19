//! Witness-signed Pipe Edge Policy (`GET /v1/edge/policy`) and Solana JSON-RPC method
//! classification rules.
//!
//! Security invariant: a Pipe node NEVER acts as an open HTTP/gRPC proxy. It ONLY serves and
//! caches routes explicitly declared in a valid Ed25519 witness-signed `EdgePolicy` whose
//! upstream origin URLs pass HTTPS & public-IP SSRF validation.

use crate::error::{EdgeError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pipe_bittorrent::webseed::{is_non_public_ip, LoopbackOrPublicDnsResolver, PublicDnsResolver};
use pipe_pq::mldsa::{PqDetachedSignature, EDGE_POLICY_MLDSA_DOMAIN, ML_DSA_65_ALG};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub const POLICY_SIGNING_DOMAIN: &str = "pipe-edge-policy-v1\n";
pub const MAX_POLICY_BODY_BYTES: usize = 512 * 1024;
pub const DEFAULT_EDGE_PORT: u16 = 6882;
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_CACHE_FRACTION_PCT: u8 = 20;

/// Protocols supported by the Pipe Edge plane on a single HTTP/1.1 + HTTP/2 (`h2c`) listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRouteKind {
    RestGet,
    SolanaJsonRpc,
    GrpcUnary,
    GrpcStream,
}

/// Per-method caching rule for Solana JSON-RPC or gRPC methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "ttl_ms", rename_all = "snake_case")]
pub enum MethodCacheRule {
    /// Immutable finalized data (disk-cached long-term up to `ttl_ms`, e.g. 24h).
    Immutable(u64),
    /// Short-TTL hot read with singleflight coalescing (e.g. 400ms–5000ms).
    ShortMs(u64),
    /// Never cache; never serve via untrusted edge nodes.
    Bypass,
}

/// Single allowed Pipe origin route in an `EdgePolicy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeOriginRoute {
    pub route_id: String,
    pub kind: EdgeRouteKind,
    /// Upstream Pipe origin URL (HTTPS in production; HTTP/h2c loopback allowed only in tests).
    pub upstream_url: String,
    /// Optional URL path prefix filter (e.g. `"/v1/public/"` for REST or `"/geyser.Geyser/"` for gRPC).
    #[serde(default)]
    pub path_prefix: String,
    /// Default TTL in milliseconds for cacheable responses when origin headers omit expiry.
    #[serde(default = "default_ttl_ms")]
    pub default_ttl_ms: u64,
    /// Hard upper bound on any cached body for this route.
    #[serde(default = "default_max_entry_bytes")]
    pub max_entry_bytes: u64,
    /// Whether direct non-TLS reads (without Pipe regional gateway auth) are permitted on this route.
    #[serde(default)]
    pub allow_direct_non_tls: bool,
    /// Optional per-method cache overrides (BTreeMap for deterministic canonical signing).
    #[serde(default)]
    pub method_rules: BTreeMap<String, MethodCacheRule>,
}

fn default_ttl_ms() -> u64 {
    5_000
}

fn default_max_entry_bytes() -> u64 {
    DEFAULT_MAX_ENTRY_BYTES
}

/// A key allowed to sign edge response envelopes (see [`EdgePolicyTrust::response_signers`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeResponseSigner {
    /// Ed25519 public key, 64 lowercase hex chars.
    pub public_key_hex: String,
    /// SHA-256 fingerprint of the signer's ML-DSA-65 public key, 64 lowercase hex chars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey_sha256: Option<String>,
}

/// Optional trust restrictions carried by a signed policy.
///
/// The whole field is left out of the canonical signing bytes while it is empty, so a policy
/// that does not use it verifies unchanged on nodes that predate it. A control plane must only
/// start populating it once its nodes run a build that knows the field (older builds reject the
/// policy, i.e. they fail closed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgePolicyTrust {
    /// When non-empty, response envelopes are accepted ONLY from these keys, and no longer from
    /// the witness keys that sign policies, catalogs and workload bundles. The origin-signing
    /// service, which sits next to a public origin and signs on demand, then holds a key whose
    /// compromise lets an attacker forge cached responses but nothing else.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_signers: Vec<EdgeResponseSigner>,
    /// When non-empty, only these nodes (Ed25519 public keys, 64 lowercase hex chars) serve
    /// streaming gRPC routes. Stream frames carry no signature, so a client must trust the node
    /// it reads from; this names the nodes the control plane vouches for, in a form a client
    /// can check against the node's TLS key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stream_node_pubkeys: Vec<String>,
}

const MAX_POLICY_RESPONSE_SIGNERS: usize = 8;
const MAX_POLICY_STREAM_NODES: usize = 1024;

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl EdgePolicyTrust {
    pub fn is_empty(&self) -> bool {
        self.response_signers.is_empty() && self.stream_node_pubkeys.is_empty()
    }

    /// `(Ed25519 keys, ML-DSA-65 fingerprints)` envelopes must be signed with, when restricted.
    pub fn response_signer_keys(&self) -> Option<(Vec<String>, Vec<String>)> {
        if self.response_signers.is_empty() {
            return None;
        }
        Some((
            self.response_signers
                .iter()
                .map(|s| s.public_key_hex.clone())
                .collect(),
            self.response_signers
                .iter()
                .filter_map(|s| s.pq_pubkey_sha256.clone())
                .collect(),
        ))
    }

    /// Look up the dedicated response signer matching `ed25519_pk_hex` so Ed25519 and ML-DSA-65
    /// keys are always verified as an exact pair rather than flattened across distinct signers.
    pub fn response_signer_for_ed25519(&self, ed25519_pk_hex: &str) -> Option<&EdgeResponseSigner> {
        let norm = ed25519_pk_hex.trim().to_ascii_lowercase();
        self.response_signers
            .iter()
            .find(|s| s.public_key_hex.eq_ignore_ascii_case(&norm))
    }

    /// Whether the node with this Ed25519 public key (lowercase hex) may serve gRPC streams.
    pub fn node_may_serve_streams(&self, node_pubkey_hex: &str) -> bool {
        self.stream_node_pubkeys.is_empty()
            || self
                .stream_node_pubkeys
                .iter()
                .any(|k| k == node_pubkey_hex)
    }

    fn validate_with_pq(&self, require_pq: bool) -> Result<()> {
        if self.response_signers.len() > MAX_POLICY_RESPONSE_SIGNERS
            || self.stream_node_pubkeys.len() > MAX_POLICY_STREAM_NODES
        {
            return Err(EdgeError::Policy(
                "edge policy trust lists exceed their size limits".into(),
            ));
        }
        let mut seen = HashSet::new();
        for signer in &self.response_signers {
            if !is_lower_hex64(&signer.public_key_hex)
                || signer
                    .pq_pubkey_sha256
                    .as_deref()
                    .is_some_and(|fp| !is_lower_hex64(fp))
                || !seen.insert(signer.public_key_hex.as_str())
            {
                return Err(EdgeError::Policy(
                    "edge policy response_signers entry is malformed or duplicated".into(),
                ));
            }
            if require_pq && signer.pq_pubkey_sha256.is_none() {
                return Err(EdgeError::Policy(
                    "edge policy response_signers requires pq_pubkey_sha256 when PQ verification is enabled"
                        .into(),
                ));
            }
        }
        if self.stream_node_pubkeys.iter().any(|k| !is_lower_hex64(k)) {
            return Err(EdgeError::Policy(
                "edge policy stream_node_pubkeys entry is malformed".into(),
            ));
        }
        Ok(())
    }
}

/// Unsigned canonical payload of an `EdgePolicy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgePolicyDocument {
    pub schema_version: u32,
    pub policy_version: u64,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    /// Policy rollout mode advertised by Lattice (`"allowlist"` or `"tier1_verified"`).
    pub rollout_mode: String,
    /// Global switch for direct non-TLS reads of public signed Solana data on edge nodes.
    pub allow_direct_public_solana_reads: bool,
    /// Maximum fraction (1..=50) of the node's storage budget allocated to the LRU edge cache.
    pub max_cache_fraction_pct: u8,
    /// Hard upper bound on any single cached response body (bytes).
    pub max_entry_bytes: u64,
    /// Strict allowlist of Pipe origins and route rules.
    pub origins: Vec<EdgeOriginRoute>,
    /// Optional trust restrictions (absent from the signed bytes while empty).
    #[serde(default, skip_serializing_if = "EdgePolicyTrust::is_empty")]
    pub trust: EdgePolicyTrust,
}

/// Returns `true` if explicit ML-DSA-65 edge witness pins were configured via
/// `PIPE_EDGE_PQ_WITNESS_KEYS`, `PIPE_BT_PQ_WITNESS_KEYS`, or compiled-in
/// `PINNED_PIPE_PQ_WITNESS_SHA256` **before** revocation/format filtering.
pub fn explicit_pq_edge_pins_configured() -> bool {
    let has_edge_env = std::env::var("PIPE_EDGE_PQ_WITNESS_KEYS")
        .ok()
        .is_some_and(|raw| !raw.trim().is_empty());
    has_edge_env || pipe_bittorrent::manifest::has_explicit_pq_witness_pins()
}

/// Optional whitespace/newline/comma-separated 64-hex SHA-256 fingerprints of trusted Pipe Edge
/// `ML-DSA-65` witness public keys (`PIPE_EDGE_PQ_WITNESS_KEYS`, falling back to compiled-in /
/// `PIPE_BT_PQ_WITNESS_KEYS` pins since Pipe uses one unified `PIPE_WITNESS_MLDSA_DOMAIN` identity
/// per witness). Always filters `PIPE_BT_REVOKED_WITNESS_KEYS` so emergency revocation takes effect
/// immediately.
pub fn trusted_pq_edge_witness_sha256() -> Vec<String> {
    if let Ok(raw) = std::env::var("PIPE_EDGE_PQ_WITNESS_KEYS") {
        if !raw.trim().is_empty() {
            let explicit = pipe_bittorrent::manifest::parse_witness_keys_env(&raw);
            let revoked = pipe_bittorrent::manifest::revoked_witness_keys();
            return pipe_bittorrent::manifest::filter_revoked_witness_keys(explicit, &revoked);
        }
    }
    pipe_bittorrent::manifest::trusted_pq_witness_sha256()
}

/// Returns true when strict post-quantum ML-DSA-65 verification is required for edge policies
/// and origin response envelopes (`PIPE_EDGE_REQUIRE_PQ=1` or whenever explicit PQ witness pins
/// were configured — even if revocation/malformation emptied the surviving pin list).
pub fn require_pq_edge() -> bool {
    matches!(
        std::env::var("PIPE_EDGE_REQUIRE_PQ")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    ) || explicit_pq_edge_pins_configured()
}

/// Witness-signed Pipe Edge Policy delivered by `GET /v1/edge/policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEdgePolicy {
    pub document: EdgePolicyDocument,
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    /// Optional FIPS 204 `ML-DSA-65` detached co-signature over the canonical policy bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

impl SignedEdgePolicy {
    /// Sign an `EdgePolicyDocument` using a hybrid Ed25519 + FIPS 204 ML-DSA-65 witness key.
    pub fn sign(
        document: EdgePolicyDocument,
        witness_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let payload = canonical_policy_signing_bytes(&document)?;
        let sig = signing_key.sign(&payload);
        let pq_sig = PqDetachedSignature::sign_mldsa65_from_root(
            EDGE_POLICY_MLDSA_DOMAIN,
            &signing_key.to_bytes(),
            &payload,
        )
        .map_err(|e| EdgeError::Policy(e.to_string()))?;
        Ok(Self {
            document,
            witness_id: witness_id.into(),
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
            pq_signature: Some(pq_sig),
        })
    }

    /// Strictly verify witness signature, expiry, route uniqueness, and upstream SSRF safety.
    pub fn verify(
        &self,
        trusted_pubkeys: &[String],
        now_unix: i64,
        allow_loopback_origins: bool,
    ) -> Result<()> {
        self.verify_with_pq_pins(
            trusted_pubkeys,
            &trusted_pq_edge_witness_sha256(),
            require_pq_edge(),
            now_unix,
            allow_loopback_origins,
        )
    }

    /// Strictly verify witness signature (including optional ML-DSA-65 public-key SHA-256 pinning
    /// to prevent CRQC key-substitution attacks), expiry, route uniqueness, and upstream SSRF safety.
    pub fn verify_with_pq_pins(
        &self,
        trusted_pubkeys: &[String],
        trusted_pq_sha256: &[String],
        require_pq: bool,
        now_unix: i64,
        allow_loopback_origins: bool,
    ) -> Result<()> {
        if self.document.schema_version != 1 {
            return Err(EdgeError::Policy(format!(
                "unsupported edge policy schema_version {}",
                self.document.schema_version
            )));
        }
        if self.document.expires_at_unix <= now_unix {
            return Err(EdgeError::Policy("edge policy has expired".into()));
        }
        if self.document.issued_at_unix > self.document.expires_at_unix {
            return Err(EdgeError::Policy(
                "edge policy issued_at_unix exceeds expires_at_unix".into(),
            ));
        }
        const MAX_EDGE_POLICY_TTL_SECS: i64 = 24 * 3600;
        if self
            .document
            .expires_at_unix
            .saturating_sub(self.document.issued_at_unix)
            > MAX_EDGE_POLICY_TTL_SECS
        {
            return Err(EdgeError::Policy(
                "edge policy validity window exceeds 24h maximum".into(),
            ));
        }
        if self.document.issued_at_unix > now_unix.saturating_add(300) {
            return Err(EdgeError::Policy(
                "edge policy issued_at_unix is too far in the future".into(),
            ));
        }
        if self.document.max_cache_fraction_pct == 0 || self.document.max_cache_fraction_pct > 50 {
            return Err(EdgeError::Policy(
                "edge policy max_cache_fraction_pct must be between 1 and 50".into(),
            ));
        }
        if self.document.max_entry_bytes == 0 || self.document.max_entry_bytes > 64 * 1024 * 1024 {
            return Err(EdgeError::Policy(
                "edge policy max_entry_bytes out of safe bounds (1..=64 MiB)".into(),
            ));
        }
        let mut seen_route_ids =
            std::collections::HashSet::with_capacity(self.document.origins.len());
        for route in &self.document.origins {
            let rid = route.route_id.trim();
            if rid.is_empty() || !seen_route_ids.insert(rid.to_owned()) {
                return Err(EdgeError::Policy(
                    "edge policy route_id must be non-empty and unique".into(),
                ));
            }
            if route.max_entry_bytes == 0 || route.max_entry_bytes > 64 * 1024 * 1024 {
                return Err(EdgeError::Policy(
                    "edge policy route max_entry_bytes out of safe bounds (1..=64 MiB)".into(),
                ));
            }
        }
        let revoked = pipe_bittorrent::manifest::revoked_witness_keys();
        let pk_norm = self.public_key_hex.trim().to_ascii_lowercase();
        if revoked.contains(&pk_norm) {
            return Err(EdgeError::Policy(
                "edge policy witness key has been revoked".into(),
            ));
        }
        let trusted = trusted_pubkeys
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&pk_norm));
        if !trusted {
            return Err(EdgeError::Policy(format!(
                "edge policy witness key '{}' is not in trusted Pipe witness keys",
                self.public_key_hex
            )));
        }
        let pk_bytes: [u8; 32] = hex::decode(&pk_norm)
            .map_err(|_| EdgeError::Policy("invalid witness public_key_hex".into()))?
            .try_into()
            .map_err(|_| EdgeError::Policy("witness public key must be 32 bytes".into()))?;
        let sig_bytes: [u8; 64] = hex::decode(self.signature_hex.trim())
            .map_err(|_| EdgeError::Policy("invalid policy signature_hex".into()))?
            .try_into()
            .map_err(|_| EdgeError::Policy("policy signature must be 64 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| EdgeError::Policy("malformed Ed25519 witness key".into()))?;
        let payload = canonical_policy_signing_bytes(&self.document)?;
        vk.verify_strict(&payload, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| EdgeError::Policy("edge policy Ed25519 signature invalid".into()))?;
        let pq_pins: Vec<String> = pipe_bittorrent::manifest::filter_revoked_witness_keys(
            trusted_pq_sha256
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect(),
            &revoked,
        );
        // Fail closed: strict PQ mode MUST pin trusted ML-DSA-65 fingerprints so a rogue
        // self-embedded PQ key cannot bypass verification if Ed25519 is compromised.
        if (require_pq && pq_pins.is_empty())
            || (!trusted_pq_sha256.is_empty() && pq_pins.is_empty())
        {
            return Err(EdgeError::Policy(
                "strict ML-DSA-65 policy verification requires at least one valid 64-hex trusted PQ witness pin"
                    .into(),
            ));
        }
        match &self.pq_signature {
            Some(pq) => {
                if pq.algorithm != ML_DSA_65_ALG {
                    return Err(EdgeError::Policy(
                        "edge policy PQ signature must use ML-DSA-65".into(),
                    ));
                }
                pq.verify(&payload).map_err(|_| {
                    EdgeError::Policy("edge policy ML-DSA-65 signature invalid".into())
                })?;
                let fp = pq.pubkey_sha256().map_err(|_| {
                    EdgeError::Policy("edge policy ML-DSA-65 public key malformed".into())
                })?;
                if revoked.contains(&fp) {
                    return Err(EdgeError::Policy(
                        "edge policy ML-DSA-65 public key has been revoked".into(),
                    ));
                }
                if !pq_pins.is_empty() && !pq_pins.contains(&fp) {
                    return Err(EdgeError::Policy(
                        "edge policy ML-DSA-65 public key is not in trusted PQ witness pins".into(),
                    ));
                }
            }
            None if require_pq || !pq_pins.is_empty() => {
                return Err(EdgeError::Policy(
                    "edge policy missing required ML-DSA-65 signature".into(),
                ));
            }
            None => {}
        }

        self.document
            .trust
            .validate_with_pq(require_pq || !pq_pins.is_empty())?;
        let mut seen_ids = HashSet::new();
        for route in &self.document.origins {
            if route.route_id.is_empty()
                || route.route_id.len() > 64
                || !route
                    .route_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(EdgeError::Policy(format!(
                    "invalid route_id '{}'",
                    route.route_id
                )));
            }
            if !seen_ids.insert(route.route_id.clone()) {
                return Err(EdgeError::Policy(format!(
                    "duplicate route_id '{}' in edge policy",
                    route.route_id
                )));
            }
            validate_origin_url(&route.upstream_url, allow_loopback_origins)?;
        }
        Ok(())
    }

    pub fn route_by_id(&self, route_id: &str) -> Option<&EdgeOriginRoute> {
        self.document
            .origins
            .iter()
            .find(|r| r.route_id == route_id)
    }

    pub fn route_for_kind(&self, kind: EdgeRouteKind) -> Option<&EdgeOriginRoute> {
        self.document.origins.iter().find(|r| r.kind == kind)
    }

    pub fn route_for_grpc_path(&self, grpc_path: &str) -> Option<&EdgeOriginRoute> {
        if !crate::envelope::is_safe_edge_http_path(grpc_path) {
            return None;
        }
        // Standard gRPC HTTP/2 path MUST be strictly `/{Service}/{Method}` with safe protobuf
        // identifier characters and zero percent-encoding metacharacters (`%3f`/`%23`/`%25`).
        let trimmed = grpc_path.strip_prefix('/')?;
        let (svc, method) = trimmed.split_once('/')?;
        let svc_ok = !svc.is_empty()
            && !svc.starts_with('.')
            && !svc.ends_with('.')
            && !svc.contains("..")
            && svc
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        let method_ok = !method.is_empty()
            && method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if !svc_ok || !method_ok {
            return None;
        }
        // Longest segment-boundary-matching path_prefix wins across GrpcStream and GrpcUnary routes.
        self.document
            .origins
            .iter()
            .filter(|r| matches!(r.kind, EdgeRouteKind::GrpcUnary | EdgeRouteKind::GrpcStream))
            .filter(|r| path_matches_prefix(grpc_path, &r.path_prefix))
            .max_by_key(|r| r.path_prefix.len())
    }
}

/// Segment-boundary-aware HTTP/gRPC path prefix check: prevents `/v1/public` from matching
/// `/v1/public_admin` or `/geyser.Geyser/Subscribe` from matching `/geyser.Geyser/SubscribeAdmin`.
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

pub fn canonical_policy_signing_bytes(doc: &EdgePolicyDocument) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(doc)?;
    let mut out = Vec::with_capacity(POLICY_SIGNING_DOMAIN.len() + json.len());
    out.extend_from_slice(POLICY_SIGNING_DOMAIN.as_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Validate that an origin URL in an `EdgePolicy` uses HTTPS (or loopback HTTP/h2c in tests),
/// contains no embedded credentials, and does not point at private/link-local/metadata IPs.
pub fn validate_origin_url(raw: &str, allow_loopback: bool) -> Result<url::Url> {
    let parsed =
        url::Url::parse(raw).map_err(|e| EdgeError::Policy(format!("invalid origin URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(EdgeError::Policy(
            "origin URL must not contain embedded credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| EdgeError::Policy("origin URL missing host".into()))?
        .trim_matches(|c| c == '[' || c == ']');
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    let is_loopback_host = matches!(host_lower.as_str(), "localhost" | "127.0.0.1" | "::1")
        || host_lower.ends_with(".localhost");
    let is_internal_name =
        is_loopback_host || host_lower.ends_with(".local") || host_lower.ends_with(".internal");
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback && is_loopback_host => {}
        other => {
            return Err(EdgeError::Policy(format!(
                "origin URL scheme '{other}' not permitted (HTTPS required)"
            )));
        }
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) && !(allow_loopback && ip.is_loopback()) {
            return Err(EdgeError::Policy(format!(
                "refusing non-public origin IP {ip}"
            )));
        }
    } else if !allow_loopback && is_internal_name {
        return Err(EdgeError::Policy(format!(
            "refusing local/internal origin hostname '{host}'"
        )));
    }
    Ok(parsed)
}

/// Validate a route's origin URL before the node sends it a request: the SSRF checks of
/// [`validate_origin_url`], then the node's own list of trusted origin hosts
/// (`pipe_bittorrent::origin_trust`), so a signed policy cannot point this node at a host it
/// was not started to serve.
pub fn validate_route_origin(raw: &str, allow_loopback: bool) -> Result<url::Url> {
    let parsed = validate_origin_url(raw, allow_loopback)?;
    pipe_bittorrent::origin_trust::check_url(&parsed, allow_loopback)
        .map_err(|e| EdgeError::Policy(format!("edge route refused: {e}")))?;
    Ok(parsed)
}

/// Methods that MUST ALWAYS bypass caching and untrusted community nodes (MEV, writes, or state mutations).
pub fn is_never_cache_solana_method(method: &str) -> bool {
    matches!(
        method,
        "sendTransaction"
            | "simulateTransaction"
            | "requestAirdrop"
            | "sendRawTransaction"
            | "sendBundle"
            | "simulateBundle"
            | "getBundleStatuses"
    )
}

/// Classify a Solana JSON-RPC method into `Immutable`, `ShortMs`, or `Bypass`.
/// Hard-coded write/MEV methods ALWAYS return `Bypass` even if a policy lists an override.
pub fn classify_solana_rpc_method(
    method: &str,
    commitment: Option<&str>,
    overrides: &BTreeMap<String, MethodCacheRule>,
) -> MethodCacheRule {
    if is_never_cache_solana_method(method) {
        return MethodCacheRule::Bypass;
    }
    if let Some(&rule) = overrides.get(method) {
        return rule;
    }
    let is_finalized = matches!(commitment, None | Some("finalized" | "max" | "root"));
    match method {
        // Finalized immutable chain history (cached long-term on disk; note `getFirstAvailableBlock`
        // advances as ledger storage prunes so it uses a short 5s TTL matching Lattice edge-gateway).
        "getBlock" | "getTransaction" | "getBlockTime" | "getGenesisHash" => {
            if is_finalized {
                MethodCacheRule::Immutable(24 * 60 * 60 * 1000) // 24h
            } else {
                MethodCacheRule::ShortMs(1_500)
            }
        }
        "getBlocks" | "getBlocksWithLimit" => {
            if is_finalized {
                // Bounded historical finalized ranges may be cached long-term when origin-signer
                // stamps a >=60s TTL; open-ended/partial ranges stay short-lived.
                MethodCacheRule::ShortMs(1_500)
            } else {
                MethodCacheRule::ShortMs(1_500)
            }
        }
        "getFirstAvailableBlock" => MethodCacheRule::ShortMs(5_000),
        // Ultra-hot tip-of-chain reads (singleflight coalesced across callers)
        "getLatestBlockhash" | "getSlot" | "getBlockHeight" => MethodCacheRule::ShortMs(400),
        "getRecentPrioritizationFees"
        | "getFeeForMessage"
        | "getAccountInfo"
        | "getMultipleAccounts"
        | "getBalance"
        | "getSignatureStatuses" => MethodCacheRule::ShortMs(1_000),
        "getTokenAccountsByOwner" | "getSignaturesForAddress" => MethodCacheRule::ShortMs(1_500),
        "getEpochInfo" | "getTokenSupply" => MethodCacheRule::ShortMs(2_000),
        "getProgramAccounts" => MethodCacheRule::ShortMs(3_000),
        "getTokenLargestAccounts" | "getSupply" | "getVoteAccounts" => {
            MethodCacheRule::ShortMs(5_000)
        }
        "getVersion" | "getInflationRate" => MethodCacheRule::ShortMs(30_000),
        "getMinimumBalanceForRentExemption" => MethodCacheRule::ShortMs(60_000),
        // Unknown methods fail closed to Bypass
        _ => MethodCacheRule::Bypass,
    }
}

/// Fetch and cryptographically verify `GET /v1/edge/policy` from the Pipe control plane.
pub async fn fetch_verified_policy(
    api_url: &str,
    trusted_pubkeys: &[String],
    allow_loopback: bool,
) -> Result<SignedEdgePolicy> {
    let pq_pins = trusted_pq_edge_witness_sha256();
    fetch_verified_policy_with_pq(
        api_url,
        trusted_pubkeys,
        &pq_pins,
        require_pq_edge() || !pq_pins.is_empty(),
        allow_loopback,
    )
    .await
}

fn policy_http_client(allow_loopback: bool) -> Result<&'static reqwest::Client> {
    static PUBLIC_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    static LOOPBACK_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    let slot = if allow_loopback {
        &LOOPBACK_CLIENT
    } else {
        &PUBLIC_CLIENT
    };
    if let Some(c) = slot.get() {
        return Ok(c);
    }
    pipe_pq::tls::install_default();
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("pipe-edge/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15));
    if allow_loopback {
        builder = builder.dns_resolver(Arc::new(LoopbackOrPublicDnsResolver));
    } else {
        builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
    }
    let built = builder.build()?;
    let _ = slot.set(built);
    Ok(slot.get().expect("edge policy HTTP client initialized"))
}

/// Fetch and cryptographically verify `GET /v1/edge/policy` with explicit Ed25519 + ML-DSA-65
/// public-key SHA-256 pins (supporting zero-ceremony HTTPS JWKS auto-sync).
pub async fn fetch_verified_policy_with_pq(
    api_url: &str,
    trusted_pubkeys: &[String],
    trusted_pq_sha256: &[String],
    require_pq: bool,
    allow_loopback: bool,
) -> Result<SignedEdgePolicy> {
    let base = api_url.trim_end_matches('/');
    let url = format!("{base}/v1/edge/policy");
    validate_origin_url(&url, allow_loopback)?;

    let client = policy_http_client(allow_loopback)?;
    let mut resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(EdgeError::Policy(format!(
            "edge policy fetch failed ({}) at {url}",
            resp.status()
        )));
    }
    if let Some(cl) = resp.content_length() {
        if cl as usize > MAX_POLICY_BODY_BYTES {
            return Err(EdgeError::Policy(
                "edge policy exceeds 512 KiB size limit".into(),
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_POLICY_BODY_BYTES {
            return Err(EdgeError::Policy(
                "edge policy body exceeded 512 KiB size limit".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let signed: SignedEdgePolicy = serde_json::from_slice(&body)?;
    let now_unix = chrono::Utc::now().timestamp();
    signed.verify_with_pq_pins(
        trusted_pubkeys,
        trusted_pq_sha256,
        require_pq,
        now_unix,
        allow_loopback,
    )?;
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_trust_is_absent_from_signed_bytes_and_populated_trust_is_validated() {
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let pk = hex::encode(key.verifying_key().to_bytes());
        let now = chrono::Utc::now().timestamp();

        // A policy that does not use the field serializes exactly as before the field existed,
        // so nodes that predate it still verify the signature.
        let plain = sample_doc(now);
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("trust"));
        assert!(json.ends_with("}]}"));
        SignedEdgePolicy::sign(plain, "w", &key)
            .unwrap()
            .verify_with_pq_pins(std::slice::from_ref(&pk), &[], false, now, true)
            .unwrap();

        // Populated: part of the signed bytes, survives a JSON round trip, and is enforced.
        let mut doc = sample_doc(now);
        doc.trust.response_signers = vec![EdgeResponseSigner {
            public_key_hex: "aa".repeat(32),
            pq_pubkey_sha256: Some("bb".repeat(32)),
        }];
        doc.trust.stream_node_pubkeys = vec!["cc".repeat(32)];
        let signed = SignedEdgePolicy::sign(doc, "w", &key).unwrap();
        let wire = serde_json::to_vec(&signed).unwrap();
        let parsed: SignedEdgePolicy = serde_json::from_slice(&wire).unwrap();
        parsed
            .verify_with_pq_pins(std::slice::from_ref(&pk), &[], false, now, true)
            .unwrap();
        assert_eq!(
            parsed.document.trust.response_signer_keys(),
            Some((vec!["aa".repeat(32)], vec!["bb".repeat(32)]))
        );
        assert!(parsed
            .document
            .trust
            .node_may_serve_streams(&"cc".repeat(32)));
        assert!(!parsed
            .document
            .trust
            .node_may_serve_streams(&"dd".repeat(32)));
        assert!(EdgePolicyTrust::default().node_may_serve_streams(&"dd".repeat(32)));
        assert_eq!(EdgePolicyTrust::default().response_signer_keys(), None);

        // Fixed wire shape (the same vector is asserted on the control-plane side).
        let mut two = parsed.document.trust.clone();
        two.response_signers.push(EdgeResponseSigner {
            public_key_hex: "cc".repeat(32),
            pq_pubkey_sha256: None,
        });
        two.stream_node_pubkeys = vec!["dd".repeat(32), "ee".repeat(32)];
        assert_eq!(
            serde_json::to_string(&two).unwrap(),
            format!(
                r#"{{"response_signers":[{{"public_key_hex":"{}","pq_pubkey_sha256":"{}"}},{{"public_key_hex":"{}"}}],"stream_node_pubkeys":["{}","{}"]}}"#,
                "aa".repeat(32),
                "bb".repeat(32),
                "cc".repeat(32),
                "dd".repeat(32),
                "ee".repeat(32)
            )
        );
        assert!(serde_json::to_string(&parsed.document)
            .unwrap()
            .contains(r#""trust":{"#));

        // Stripping the restriction in transit breaks the signature.
        let mut stripped = parsed.clone();
        stripped.document.trust = EdgePolicyTrust::default();
        assert!(stripped
            .verify_with_pq_pins(std::slice::from_ref(&pk), &[], false, now, true)
            .is_err());

        // Malformed entries are refused even when correctly signed.
        for bad in [
            EdgePolicyTrust {
                response_signers: vec![EdgeResponseSigner {
                    public_key_hex: "AA".repeat(32),
                    pq_pubkey_sha256: None,
                }],
                stream_node_pubkeys: Vec::new(),
            },
            EdgePolicyTrust {
                response_signers: vec![
                    EdgeResponseSigner {
                        public_key_hex: "aa".repeat(32),
                        pq_pubkey_sha256: None,
                    };
                    2
                ],
                stream_node_pubkeys: Vec::new(),
            },
            EdgePolicyTrust {
                response_signers: Vec::new(),
                stream_node_pubkeys: vec!["zz".repeat(32)],
            },
        ] {
            let mut doc = sample_doc(now);
            doc.trust = bad;
            assert!(SignedEdgePolicy::sign(doc, "w", &key)
                .unwrap()
                .verify_with_pq_pins(std::slice::from_ref(&pk), &[], false, now, true)
                .is_err());
        }
    }

    fn sample_doc(now: i64) -> EdgePolicyDocument {
        EdgePolicyDocument {
            schema_version: 1,
            policy_version: 1,
            issued_at_unix: now,
            expires_at_unix: now + 3600,
            rollout_mode: "allowlist".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            origins: vec![
                EdgeOriginRoute {
                    route_id: "solana-rpc".into(),
                    kind: EdgeRouteKind::SolanaJsonRpc,
                    upstream_url: "https://rpc-origin.pipedev.network".into(),
                    path_prefix: String::new(),
                    default_ttl_ms: 1000,
                    max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
                EdgeOriginRoute {
                    route_id: "pipe-api".into(),
                    kind: EdgeRouteKind::RestGet,
                    upstream_url: "https://api.pipedev.network".into(),
                    path_prefix: "/v1/".into(),
                    default_ttl_ms: 5000,
                    max_entry_bytes: 4 * 1024 * 1024,
                    allow_direct_non_tls: false,
                    method_rules: BTreeMap::new(),
                },
            ],
            trust: Default::default(),
        }
    }

    #[test]
    fn signed_policy_verifies_and_rejects_tamper_expiry_and_ssrf() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pk = hex::encode(key.verifying_key().to_bytes());
        let now = 1_800_000_000i64;
        let signed = SignedEdgePolicy::sign(sample_doc(now), "pipe-w1", &key).unwrap();
        let pq_fp = signed
            .pq_signature
            .as_ref()
            .expect("SignedEdgePolicy must emit ML-DSA-65")
            .pubkey_sha256()
            .unwrap();
        signed
            .verify_with_pq_pins(
                std::slice::from_ref(&pk),
                std::slice::from_ref(&pq_fp),
                true,
                now + 10,
                false,
            )
            .unwrap();

        // CRQC Ed25519 key-substitution attack: attacker breaks Ed25519 (has `key`) but attaches
        // a freshly generated attacker ML-DSA-65 keypair -> MUST fail against pinned PQ witness!
        let mut substituted = signed.clone();
        let payload = canonical_policy_signing_bytes(&substituted.document).unwrap();
        substituted.pq_signature = Some(
            PqDetachedSignature::sign_mldsa65_from_root(
                EDGE_POLICY_MLDSA_DOMAIN,
                &[0xEEu8; 32],
                &payload,
            )
            .unwrap(),
        );
        assert!(
            substituted
                .verify_with_pq_pins(
                    std::slice::from_ref(&pk),
                    std::slice::from_ref(&pq_fp),
                    true,
                    now + 10,
                    false,
                )
                .is_err(),
            "CRQC Ed25519 key substitution with untrusted ML-DSA-65 key must fail"
        );

        // Expired policy rejected
        assert!(signed
            .verify(std::slice::from_ref(&pk), now + 4000, false)
            .is_err());

        // Untrusted key rejected
        assert!(signed.verify(&["11".repeat(32)], now + 10, false).is_err());

        // Tampered document rejected
        let mut tampered = signed.clone();
        tampered.document.policy_version = 999;
        assert!(tampered
            .verify(std::slice::from_ref(&pk), now + 10, false)
            .is_err());

        // SSRF private-IP origin rejected even if validly signed
        let mut ssrf_doc = sample_doc(now);
        ssrf_doc.origins[0].upstream_url = "https://169.254.169.254/latest".into();
        let ssrf_signed = SignedEdgePolicy::sign(ssrf_doc, "pipe-w1", &key).unwrap();
        assert!(ssrf_signed.verify(&[pk], now + 10, false).is_err());

        // gRPC path routing rejects path traversal / backslash / control chars
        let mut grpc_doc = sample_doc(now);
        grpc_doc.origins.push(EdgeOriginRoute {
            route_id: "sol-grpc".into(),
            kind: EdgeRouteKind::GrpcUnary,
            upstream_url: "https://grpc.pipe.network".into(),
            path_prefix: "/geyser.Geyser/".into(),
            default_ttl_ms: 5_000,
            max_entry_bytes: 8 * 1024 * 1024,
            allow_direct_non_tls: false,
            method_rules: BTreeMap::new(),
        });
        let grpc_signed = SignedEdgePolicy::sign(grpc_doc, "pipe-w1", &key).unwrap();
        assert!(grpc_signed
            .route_for_grpc_path("/geyser.Geyser/GetSlot")
            .is_some());
        assert!(grpc_signed
            .route_for_grpc_path("/geyser.Geyser/../admin/Op")
            .is_none());
        assert!(grpc_signed
            .route_for_grpc_path("/geyser.Geyser/GetSlot\\x")
            .is_none());
        assert!(grpc_signed
            .route_for_grpc_path("/geyser.Geyser/GetSlot%2fEvil")
            .is_none());
        assert!(grpc_signed
            .route_for_grpc_path("/geyser.Geyser/GetSlot/Extra")
            .is_none());
    }

    #[test]
    fn solana_method_classification_never_caches_writes_even_with_override() {
        let mut overrides = BTreeMap::new();
        overrides.insert("sendTransaction".into(), MethodCacheRule::ShortMs(5_000));
        overrides.insert(
            "simulateTransaction".into(),
            MethodCacheRule::Immutable(60_000),
        );
        assert_eq!(
            classify_solana_rpc_method("sendTransaction", Some("finalized"), &overrides),
            MethodCacheRule::Bypass
        );
        assert_eq!(
            classify_solana_rpc_method("simulateTransaction", Some("finalized"), &overrides),
            MethodCacheRule::Bypass
        );
        assert!(matches!(
            classify_solana_rpc_method("getBlock", Some("finalized"), &BTreeMap::new()),
            MethodCacheRule::Immutable(_)
        ));
        assert_eq!(
            classify_solana_rpc_method("getLatestBlockhash", Some("confirmed"), &BTreeMap::new()),
            MethodCacheRule::ShortMs(400)
        );
        assert_eq!(
            classify_solana_rpc_method("unknownCustomRpc", None, &BTreeMap::new()),
            MethodCacheRule::Bypass
        );
    }

    #[test]
    fn validate_origin_url_rejects_trailing_dot_and_internal_local_hosts() {
        for url in [
            "https://localhost./v1/test",
            "https://sub.localhost/v1/test",
            "https://printer.local/v1/test",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://localhost./v1/test",
        ] {
            assert!(
                validate_origin_url(url, false).is_err(),
                "expected validate_origin_url({url}, false) to fail"
            );
        }
        assert!(validate_origin_url("http://127.0.0.1:8080/v1/test", true).is_ok());
        assert!(validate_origin_url("https://169.254.169.254/latest/meta-data", true).is_err());
    }

    #[test]
    fn pq_pinned_policy_rejects_response_signer_missing_pq_pin() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let pk = hex::encode(key.verifying_key().to_bytes());
        let now = 1_800_000_000i64;
        let mut doc = sample_doc(now);
        doc.trust.response_signers.push(EdgeResponseSigner {
            public_key_hex: "aa".repeat(32),
            pq_pubkey_sha256: None,
        });
        let signed = SignedEdgePolicy::sign(doc, "pipe-w1", &key).unwrap();
        let pq_fp = signed
            .pq_signature
            .as_ref()
            .expect("SignedEdgePolicy must emit ML-DSA-65")
            .pubkey_sha256()
            .unwrap();
        // When PQ pins are enforced, a response_signer without pq_pubkey_sha256 MUST be rejected.
        assert!(
            signed
                .verify_with_pq_pins(
                    std::slice::from_ref(&pk),
                    std::slice::from_ref(&pq_fp),
                    true,
                    now + 10,
                    false,
                )
                .is_err(),
            "response_signer missing pq_pubkey_sha256 must fail under PQ policy verification"
        );
        // Adding a valid 64-hex pq_pubkey_sha256 passes verification.
        let mut fixed_doc = sample_doc(now);
        fixed_doc.trust.response_signers.push(EdgeResponseSigner {
            public_key_hex: "aa".repeat(32),
            pq_pubkey_sha256: Some("bb".repeat(32)),
        });
        let fixed_signed = SignedEdgePolicy::sign(fixed_doc, "pipe-w1", &key).unwrap();
        let fixed_pq_fp = fixed_signed
            .pq_signature
            .as_ref()
            .unwrap()
            .pubkey_sha256()
            .unwrap();
        fixed_signed
            .verify_with_pq_pins(
                std::slice::from_ref(&pk),
                std::slice::from_ref(&fixed_pq_fp),
                true,
                now + 10,
                false,
            )
            .unwrap();
    }
}
