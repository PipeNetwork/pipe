//! Signed WASM workload assignment manifests, Ed25519 + FIPS 204 ML-DSA-65 verification,
//! and authenticated control-plane sync (`GET /v1/models/swarm/workloads/assigned`).

use crate::error::{Result, WasmError};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pipe_bittorrent::manifest::{
    has_explicit_ed25519_witness_pins, has_explicit_pq_witness_pins, revoked_witness_keys,
    TrustedWitnessKeySet,
};
use pipe_bittorrent::webseed::{is_non_public_ip, PublicDnsResolver};
use pipe_pq::mldsa::{
    PqDetachedSignature, BT_WITNESS_MLDSA_DOMAIN, EDGE_ORIGIN_MLDSA_DOMAIN, ML_DSA_65_ALG,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub const WASM_ASSIGNMENT_DOMAIN: &str = "pipe-wasm-assignment-v1\n";
pub const MAX_ASSIGNMENT_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WASM_BINARY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CONCURRENT_WORKLOADS: usize = 8;

/// Declared capabilities and resource requests for a WASM program.
/// Local Pipe node ceilings ALWAYS take precedence over these values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadCapabilities {
    #[serde(default)]
    pub max_udp_sockets: u8,
    #[serde(default)]
    pub http_serve: bool,
    #[serde(default)]
    pub http_fetch: bool,
    #[serde(default)]
    pub shred_store: bool,
    /// Optional least-privilege flag restricting a `shred_store` workload to read-only access
    /// (blocking `pipe_shred_put` poisoning from read-only / analytics modules).
    #[serde(default)]
    pub shred_store_read_only: bool,
    #[serde(default)]
    pub bt_bridge: bool,
    #[serde(default = "default_max_ram_bytes")]
    pub max_ram_bytes: u64,
    #[serde(default = "default_max_disk_bytes")]
    pub max_disk_bytes: u64,
    #[serde(default)]
    pub max_egress_bps: u64,
    #[serde(default)]
    pub cluster_namespace: Option<String>,
}

fn default_max_ram_bytes() -> u64 {
    256 * 1024 * 1024
}

fn default_max_disk_bytes() -> u64 {
    1024 * 1024 * 1024
}

/// Single assigned WASM program entry inside a node's signed assignment bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AssignedWorkloadSpec {
    pub assignment_id: String,
    pub program_id: String,
    pub version: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub wasm_url: String,
    #[serde(default)]
    pub capabilities: WorkloadCapabilities,
    #[serde(default)]
    pub config: Value,
    pub epoch: i64,
}

/// Canonical unsigned document signed for one specific Pipe node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkloadAssignmentDocument {
    pub schema_version: u32,
    pub node_pubkey: String,
    pub workloads_etag: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    #[serde(default)]
    pub assignments: Vec<AssignedWorkloadSpec>,
}

/// Ed25519 + FIPS 204 ML-DSA-65 signed workload assignment bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedWorkloadAssignmentBundle {
    pub document: WorkloadAssignmentDocument,
    pub signer_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

/// Live runtime status for one running WASM assignment (surfaced in heartbeats & `bt status`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WorkloadRuntimeStatus {
    pub assignment_id: String,
    pub program_id: String,
    pub version: String,
    pub state: String,
    pub restarts: u32,
    pub rss_bytes: u64,
    pub disk_used_bytes: u64,
    pub cpu_ms_total: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub custom_metrics: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub fn canonical_assignment_signing_bytes(doc: &WorkloadAssignmentDocument) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(doc)?;
    let mut out = Vec::with_capacity(WASM_ASSIGNMENT_DOMAIN.len() + json.len());
    out.extend_from_slice(WASM_ASSIGNMENT_DOMAIN.as_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// True when the operator explicitly configured `PIPE_WASM_SIGNING_KEYS` (even if all entries
/// were later revoked or malformed) so we fail closed instead of falling back to live JWKS.
pub fn has_explicit_wasm_ed25519_pins() -> bool {
    std::env::var("PIPE_WASM_SIGNING_KEYS")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// True when the operator explicitly configured `PIPE_WASM_PQ_SIGNING_KEYS` (even if all entries
/// were later revoked or malformed) so ML-DSA-65 verification fails closed instead of downgrading.
pub fn has_explicit_wasm_pq_pins() -> bool {
    std::env::var("PIPE_WASM_PQ_SIGNING_KEYS")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// Optional explicit WASM signing key override (`PIPE_WASM_SIGNING_KEYS` / `PIPE_WASM_PQ_SIGNING_KEYS`).
pub fn explicit_wasm_signing_keys() -> TrustedWitnessKeySet {
    let parse_env = |name: &str| -> Vec<String> {
        std::env::var(name)
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect()
    };
    let mut ks = TrustedWitnessKeySet::new(
        parse_env("PIPE_WASM_SIGNING_KEYS"),
        parse_env("PIPE_WASM_PQ_SIGNING_KEYS"),
    )
    .sanitized();
    if has_explicit_wasm_ed25519_pins() && ks.ed25519_pubkeys.is_empty() {
        ks.ed25519_pins_exhausted = true;
    }
    if has_explicit_wasm_pq_pins() && ks.pq_pubkey_sha256.is_empty() {
        ks.pq_pins_exhausted = true;
    }
    ks
}

fn effective_explicit_wasm_pq_pins() -> Option<Vec<String>> {
    if has_explicit_wasm_pq_pins() {
        Some(explicit_wasm_signing_keys().pq_pubkey_sha256)
    } else if !has_explicit_wasm_ed25519_pins() && has_explicit_pq_witness_pins() {
        Some(pipe_bittorrent::manifest::trusted_pq_witness_sha256())
    } else {
        None
    }
}

pub fn require_pq_wasm() -> bool {
    has_explicit_wasm_pq_pins()
        || (!has_explicit_wasm_ed25519_pins()
            && (has_explicit_pq_witness_pins() || pipe_bittorrent::manifest::require_pq_witness()))
        || matches!(
            std::env::var("PIPE_WASM_REQUIRE_PQ")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1" | "true" | "TRUE" | "yes" | "YES")
        )
}

fn wasm_keys_cache_file(cache_dir: &std::path::Path) -> std::path::PathBuf {
    cache_dir.join("workloads").join("trusted-wasm-keys.json")
}

impl SignedWorkloadAssignmentBundle {
    /// Sign a `WorkloadAssignmentDocument` with Ed25519 + FIPS 204 `ML-DSA-65` (for tests/tools).
    pub fn sign(
        document: WorkloadAssignmentDocument,
        signer_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let payload = canonical_assignment_signing_bytes(&document)?;
        let sig = signing_key.sign(&payload);
        let pq_sig = PqDetachedSignature::sign_mldsa65_from_root(
            BT_WITNESS_MLDSA_DOMAIN,
            &signing_key.to_bytes(),
            &payload,
        )
        .map_err(|e| WasmError::Verification(e.to_string()))?;
        Ok(Self {
            document,
            signer_id: signer_id.into(),
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
            pq_signature: Some(pq_sig),
        })
    }

    /// Strictly verify Ed25519 + optional/pinned ML-DSA-65 signature, expiry, target
    /// `expected_node_pubkey` binding, and safe assignment bounds.
    pub fn verify(
        &self,
        expected_node_pubkey: &str,
        trusted: &TrustedWitnessKeySet,
        now_unix: i64,
    ) -> Result<()> {
        self.verify_with_require_pq(expected_node_pubkey, trusted, now_unix, require_pq_wasm())
    }

    pub(crate) fn verify_with_require_pq(
        &self,
        expected_node_pubkey: &str,
        trusted: &TrustedWitnessKeySet,
        now_unix: i64,
        require_pq_flag: bool,
    ) -> Result<()> {
        if self.document.schema_version != 1 {
            return Err(WasmError::Verification(format!(
                "unsupported workload assignment schema_version {}",
                self.document.schema_version
            )));
        }
        if !self
            .document
            .node_pubkey
            .eq_ignore_ascii_case(expected_node_pubkey)
        {
            return Err(WasmError::Verification(
                "workload assignment bundle is bound to a different node_pubkey".into(),
            ));
        }
        if self.document.expires_at_unix <= now_unix {
            return Err(WasmError::Verification(
                "workload assignment bundle has expired".into(),
            ));
        }
        if self.document.issued_at_unix > self.document.expires_at_unix {
            return Err(WasmError::Verification(
                "workload assignment issued_at_unix exceeds expires_at_unix".into(),
            ));
        }
        const MAX_WORKLOAD_BUNDLE_TTL_SECS: i64 = 24 * 3600;
        if self
            .document
            .expires_at_unix
            .saturating_sub(self.document.issued_at_unix)
            > MAX_WORKLOAD_BUNDLE_TTL_SECS
        {
            return Err(WasmError::Verification(
                "workload assignment validity window exceeds 24h maximum".into(),
            ));
        }
        if self.document.issued_at_unix > now_unix.saturating_add(300) {
            return Err(WasmError::Verification(
                "workload assignment issued_at_unix is too far in the future".into(),
            ));
        }
        let etag = self.document.workloads_etag.as_str();
        if etag.is_empty()
            || etag.len() > 128
            || (etag == "none" && !self.document.assignments.is_empty())
            || !etag.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(WasmError::Policy(
                "workload assignment workloads_etag must be 1..=128 printable ASCII bytes".into(),
            ));
        }
        if self.document.assignments.len() > MAX_CONCURRENT_WORKLOADS {
            return Err(WasmError::Policy(format!(
                "assignment bundle exceeds maximum {MAX_CONCURRENT_WORKLOADS} concurrent workloads"
            )));
        }

        let revoked = revoked_witness_keys();
        let pk_norm = self.public_key_hex.trim().to_ascii_lowercase();
        if revoked.contains(&pk_norm) {
            return Err(WasmError::Verification(format!(
                "workload signer key '{}' has been revoked",
                self.public_key_hex
            )));
        }
        if !trusted
            .ed25519_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&pk_norm))
        {
            return Err(WasmError::Verification(format!(
                "workload signer key '{}' is not trusted",
                self.public_key_hex
            )));
        }
        let pk_bytes: [u8; 32] = hex::decode(&pk_norm)
            .map_err(|_| WasmError::Verification("invalid signer public_key_hex".into()))?
            .try_into()
            .map_err(|_| WasmError::Verification("signer public key must be 32 bytes".into()))?;
        let sig_bytes: [u8; 64] = hex::decode(self.signature_hex.trim())
            .map_err(|_| WasmError::Verification("invalid assignment signature_hex".into()))?
            .try_into()
            .map_err(|_| WasmError::Verification("assignment signature must be 64 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| WasmError::Verification("malformed Ed25519 signer key".into()))?;
        let payload = canonical_assignment_signing_bytes(&self.document)?;
        vk.verify_strict(&payload, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| {
                WasmError::Verification("workload assignment Ed25519 signature invalid".into())
            })?;

        let active_pq_pins: Vec<String> = trusted
            .pq_pubkey_sha256
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty() && !revoked.contains(p))
            .collect();
        let require_pq =
            require_pq_flag || trusted.pq_pins_exhausted || !trusted.pq_pubkey_sha256.is_empty();
        // Fail closed: strict ML-DSA-65 verification MUST pin at least one non-revoked trusted PQ
        // fingerprint so an attacker with a broken Ed25519 key cannot self-sign with a throwaway
        // ML-DSA-65 key or rely on a revoked PQ root.
        if require_pq && active_pq_pins.is_empty() {
            return Err(WasmError::Verification(
                "strict ML-DSA-65 workload verification requires at least one trusted PQ pin"
                    .into(),
            ));
        }
        match &self.pq_signature {
            Some(pq) => {
                if pq.algorithm != ML_DSA_65_ALG {
                    return Err(WasmError::Verification(
                        "workload PQ signature must use ML-DSA-65".into(),
                    ));
                }
                let fp = pq.pubkey_sha256().map_err(|_| {
                    WasmError::Verification("workload ML-DSA-65 public key malformed".into())
                })?;
                if revoked.contains(&fp) {
                    return Err(WasmError::Verification(
                        "workload ML-DSA-65 public key has been revoked".into(),
                    ));
                }
                pq.verify(&payload).map_err(|_| {
                    WasmError::Verification(
                        "workload assignment ML-DSA-65 signature invalid".into(),
                    )
                })?;
                if !active_pq_pins.is_empty()
                    && !active_pq_pins.iter().any(|p| p.eq_ignore_ascii_case(&fp))
                {
                    return Err(WasmError::Verification(
                        "workload ML-DSA-65 public key is not in trusted PQ pins".into(),
                    ));
                }
            }
            None if require_pq => {
                return Err(WasmError::Verification(
                    "workload assignment missing required ML-DSA-65 signature".into(),
                ));
            }
            None => {}
        }

        let mut seen_assignment_ids = std::collections::HashSet::new();
        for a in &self.document.assignments {
            if !is_valid_workload_slug(&a.assignment_id) {
                return Err(WasmError::Policy(format!(
                    "invalid assignment_id '{}'",
                    a.assignment_id
                )));
            }
            if !seen_assignment_ids.insert(a.assignment_id.to_ascii_lowercase()) {
                return Err(WasmError::Policy(format!(
                    "duplicate assignment_id '{}'",
                    a.assignment_id
                )));
            }
            if !is_valid_workload_slug(&a.program_id) {
                return Err(WasmError::Policy(format!(
                    "invalid program_id '{}'",
                    a.program_id
                )));
            }
            if !is_valid_workload_slug(&a.version) {
                return Err(WasmError::Policy(format!(
                    "invalid version '{}'",
                    a.version
                )));
            }
            if a.sha256.len() != 64 || !a.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(WasmError::Policy(format!(
                    "invalid sha256 on assignment '{}'",
                    a.assignment_id
                )));
            }
            if a.size_bytes == 0 || a.size_bytes > MAX_WASM_BINARY_BYTES as u64 {
                return Err(WasmError::Policy(format!(
                    "wasm size_bytes out of bounds on assignment '{}'",
                    a.assignment_id
                )));
            }
            if a.capabilities.max_udp_sockets > 8 {
                return Err(WasmError::Policy(
                    "workload requests > 8 UDP sockets".into(),
                ));
            }
            if let Some(ns) = a.capabilities.cluster_namespace.as_deref() {
                if !is_valid_cluster_namespace(ns) {
                    return Err(WasmError::Policy(format!(
                        "invalid cluster_namespace on assignment '{}'",
                        a.assignment_id
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Shared cluster namespaces are plain printable labels. The `isolated:` prefix is reserved for
/// the private per-assignment namespace the supervisor derives itself, so an assignment can never
/// name its way into another workload's private KV / shred store / identity seed.
pub fn is_valid_cluster_namespace(ns: &str) -> bool {
    let trimmed = ns.trim();
    if trimmed.is_empty() {
        // Treated as "no shared namespace" by the supervisor.
        return true;
    }
    trimmed.len() <= 128
        && trimmed.bytes().all(|b| b.is_ascii_graphic())
        && !trimmed.to_ascii_lowercase().starts_with("isolated:")
}

/// Strict workload slug validator (for `assignment_id`, `program_id`, and `version`).
///
/// Permits 1..=64 ASCII alphanumeric / `-` / `_` / `.` characters while rejecting path-traversal
/// segments (`"."`, `".."`, leading/trailing `.`, or embedded `".."` substrings) so slugs are
/// always safe as single filesystem path components under `<data_dir>/workloads/scratch/`.
pub(crate) fn is_valid_workload_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strict IP egress policy: allows only globally routable public IPs, plus strictly
/// loopback (`127.0.0.0/8`, `::1`) when `allow_loopback` is enabled for local tests.
/// NEVER permits RFC1918 LAN, CGNAT, or cloud metadata (`169.254.169.254`) addresses.
pub(crate) fn is_allowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    if !is_non_public_ip(ip) {
        return true;
    }
    allow_loopback && ip.is_loopback()
}

/// Strictly validate an outbound URL against SSRF, including direct IP-literal hosts that
/// bypass DNS resolution (`PublicDnsResolver`).
pub(crate) fn validate_outbound_url(parsed: &reqwest::Url, allow_loopback: bool) -> Result<()> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(WasmError::Policy(
            "refusing outbound URL containing embedded credentials".into(),
        ));
    }
    let host = parsed
        .host()
        .ok_or_else(|| WasmError::Policy("outbound URL missing host".into()))?;
    let host_is_loopback = match host {
        url::Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            if !is_allowed_ip(ip, allow_loopback) {
                return Err(WasmError::Policy(format!(
                    "refusing outbound request to non-public IP {ip}"
                )));
            }
            ip.is_loopback()
        }
        url::Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            if !is_allowed_ip(ip, allow_loopback) {
                return Err(WasmError::Policy(format!(
                    "refusing outbound request to non-public IP {ip}"
                )));
            }
            ip.is_loopback()
        }
        url::Host::Domain(d) => {
            let low = d.to_ascii_lowercase();
            let is_lo = low == "localhost" || low.ends_with(".localhost");
            if is_lo && !allow_loopback {
                return Err(WasmError::Policy(
                    "refusing outbound request to localhost".into(),
                ));
            }
            is_lo
        }
    };
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if allow_loopback && host_is_loopback => Ok(()),
        _ => Err(WasmError::Policy(
            "refusing non-HTTPS outbound URL (plaintext HTTP allowed only for loopback tests)"
                .into(),
        )),
    }
}

/// Validate a URL a workload asks the node to fetch (its own binary, or a guest HTTP fetch):
/// the SSRF checks of [`validate_outbound_url`], then the node's trusted origin hosts
/// (`pipe_bittorrent::origin_trust`). Control-plane calls to the node's own API do not go
/// through this.
#[doc(hidden)]
pub fn validate_workload_fetch_url(parsed: &reqwest::Url, allow_loopback: bool) -> Result<()> {
    validate_outbound_url(parsed, allow_loopback)?;
    pipe_bittorrent::origin_trust::check_url(parsed, allow_loopback)
        .map_err(|e| WasmError::Policy(format!("workload fetch refused: {e}")))
}

/// DNS resolver used in local loopback test mode: permits globally routable public IPs and
/// strictly loopback (`127.0.0.0/8`, `::1`), while still blocking DNS-rebinding SSRF to
/// RFC1918 LAN, CGNAT, or cloud metadata (`169.254.169.254`) addresses.
struct LoopbackOrPublicDnsResolver;

impl reqwest::dns::Resolve for LoopbackOrPublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            let mut filtered = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if is_allowed_ip(addr.ip(), true) {
                    filtered.push(addr);
                } else {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("refusing DNS resolution to non-public IP {}", addr.ip()),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            if filtered.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS returned no allowed addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(filtered.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub(crate) fn build_api_http_client(allow_loopback: bool) -> Result<reqwest::Client> {
    use std::sync::OnceLock;
    static PUBLIC_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    static LOOPBACK_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let slot = if allow_loopback {
        &LOOPBACK_CLIENT
    } else {
        &PUBLIC_CLIENT
    };
    if let Some(existing) = slot.get() {
        return Ok(existing.clone());
    }
    pipe_pq::tls::install_default();
    // `.no_proxy()`: never honour `HTTPS_PROXY` / `ALL_PROXY` from the operator's environment.
    // A proxied request is dialled by the proxy, which would bypass the dial-time public-IP DNS
    // filter installed below.
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("pipe-wasm/{}", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    if allow_loopback {
        builder = builder.dns_resolver(Arc::new(LoopbackOrPublicDnsResolver));
    } else {
        builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
    }
    let client = builder
        .build()
        .map_err(|e| WasmError::Network(e.to_string()))?;
    let _ = slot.set(client.clone());
    Ok(slot.get().cloned().unwrap_or(client))
}

/// Build an SSRF-firewalled HTTP client for long-running streaming downloads (e.g. multi-GiB
/// Solana snapshots). Uses per-read stall timeout (`read_timeout`) instead of a 30s total request
/// timeout so healthy multi-gigabyte transfers never time out mid-stream.
pub(crate) fn build_streaming_http_client(allow_loopback: bool) -> Result<reqwest::Client> {
    use std::sync::OnceLock;
    static PUBLIC_STREAM_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    static LOOPBACK_STREAM_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let slot = if allow_loopback {
        &LOOPBACK_STREAM_CLIENT
    } else {
        &PUBLIC_STREAM_CLIENT
    };
    if let Some(existing) = slot.get() {
        return Ok(existing.clone());
    }
    pipe_pq::tls::install_default();
    // `.no_proxy()`: see `build_api_http_client`.
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("pipe-wasm/{}", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30));
    if allow_loopback {
        builder = builder.dns_resolver(Arc::new(LoopbackOrPublicDnsResolver));
    } else {
        builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
    }
    let client = builder
        .build()
        .map_err(|e| WasmError::Network(e.to_string()))?;
    let _ = slot.set(client.clone());
    Ok(slot.get().cloned().unwrap_or(client))
}

pub(crate) fn is_loopback_api(api_url: &str) -> bool {
    reqwest::Url::parse(api_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]"))
}

/// Maximum HTTP body accepted from `GET /v1/models/swarm/workloads/keys` (64 KiB).
const MAX_WASM_KEYS_BODY_BYTES: usize = 64 * 1024;

/// Resolve trusted WASM signing keys:
/// 1. Explicit `PIPE_WASM_SIGNING_KEYS` / `PIPE_WASM_PQ_SIGNING_KEYS` env override if set (fails
///    closed if all explicitly pinned keys were revoked or malformed);
/// 2. Explicit operator `--witness-key` / `PIPE_BT_WITNESS_KEYS` if set (NEVER overwritten by
///    live `/workloads/keys` responses!);
/// 3. Live `GET /v1/models/swarm/workloads/keys` over HTTPS PQ TLS 1.3 (stream-bounded to 64 KiB,
///    persisted to an isolated `<cache_dir>/workloads/trusted-wasm-keys.json` file so it NEVER
///    collides with BitTorrent's `trusted-witness-keys.json`, enforcing sticky ML-DSA-65 pins ONLY
///    against prior WASM keys so dedicated `LATTICE_WORKLOADS_SIGNING_KEY` bootstraps cleanly, and
///    rejecting entire live responses on PQ stripping or zero-overlap PQ root swaps);
/// 4. Fallback to cached WASM keys or the node's synced `TrustedWitnessKeySet`.
pub async fn resolve_wasm_signing_keys(
    api_url: &str,
    fallback_witnesses: &TrustedWitnessKeySet,
    allow_loopback: bool,
) -> TrustedWitnessKeySet {
    resolve_wasm_signing_keys_with_options(api_url, &[], fallback_witnesses, None, allow_loopback)
        .await
}

pub async fn resolve_wasm_signing_keys_with_options(
    api_url: &str,
    explicit_witness_cli: &[String],
    fallback_witnesses: &TrustedWitnessKeySet,
    cache_dir: Option<&std::path::Path>,
    allow_loopback: bool,
) -> TrustedWitnessKeySet {
    resolve_wasm_signing_keys_with_policy(
        api_url,
        explicit_witness_cli,
        fallback_witnesses,
        cache_dir,
        allow_loopback,
        has_explicit_wasm_ed25519_pins(),
        explicit_wasm_signing_keys(),
        effective_explicit_wasm_pq_pins(),
        require_pq_wasm(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_wasm_signing_keys_with_policy(
    api_url: &str,
    explicit_witness_cli: &[String],
    fallback_witnesses: &TrustedWitnessKeySet,
    cache_dir: Option<&std::path::Path>,
    allow_loopback: bool,
    explicit_wasm_ed_configured: bool,
    explicit: TrustedWitnessKeySet,
    explicit_pq_override: Option<Vec<String>>,
    require_pq_flag: bool,
) -> TrustedWitnessKeySet {
    let base = api_url.trim_end_matches('/');
    let keys_cache_origin = format!("{base}/v1/models/swarm/workloads/keys");
    let cache_file = cache_dir.map(wasm_keys_cache_file);
    let cached_wasm = match cache_file.clone() {
        Some(path) => {
            let origin = keys_cache_origin.clone();
            tokio::task::spawn_blocking(move || {
                TrustedWitnessKeySet::load_cached_from_file(&path, &origin)
            })
            .await
            .ok()
            .filter(TrustedWitnessKeySet::has_any_pin_history)
        }
        None => None,
    };

    // 1. Operator explicitly set `PIPE_WASM_SIGNING_KEYS`: NEVER fall back to live JWKS or BT keys.
    if explicit_wasm_ed_configured {
        if let Some(pq_pins) = explicit_pq_override {
            let mut out = explicit;
            out.pq_pubkey_sha256 = pq_pins;
            out.pq_pins_exhausted = out.pq_pubkey_sha256.is_empty();
            return out.sanitized();
        }
        // Only carry cached WASM PQ pins if the explicit Ed25519 set overlaps them, avoiding
        // cross-contaminating a dedicated WASM key with an unrelated PQ pin.
        if let Some(ref cached) = cached_wasm {
            if (cached.pq_pins_exhausted || !cached.pq_pubkey_sha256.is_empty())
                && explicit
                    .ed25519_pubkeys
                    .iter()
                    .any(|k| cached.ed25519_pubkeys.contains(k))
            {
                return explicit.with_sticky_pq_from(cached);
            }
        }
        return explicit;
    }

    // 2. Operator explicitly pinned witness keys via `--witness-key` or `PIPE_BT_WITNESS_KEYS`:
    //    NEVER let a live `/workloads/keys` response overwrite them (fails closed if revoked).
    if has_explicit_ed25519_witness_pins(explicit_witness_cli) {
        let mut pinned = TrustedWitnessKeySet::explicit(explicit_witness_cli);
        if let Some(pq_pins) = explicit_pq_override {
            pinned.pq_pubkey_sha256 = pq_pins;
            pinned.pq_pins_exhausted = pinned.pq_pubkey_sha256.is_empty();
            return pinned.sanitized();
        }
        if !has_explicit_pq_witness_pins() && pinned.pq_pubkey_sha256.is_empty() {
            // Preserve matching PQ pins from cached WASM or fallback witness set when Ed25519 overlaps.
            for source in cached_wasm
                .iter()
                .chain(std::iter::once(fallback_witnesses))
            {
                if (source.pq_pins_exhausted || !source.pq_pubkey_sha256.is_empty())
                    && pinned
                        .ed25519_pubkeys
                        .iter()
                        .any(|k| source.ed25519_pubkeys.contains(k))
                {
                    pinned = pinned.with_sticky_pq_from(source);
                    break;
                }
            }
        }
        return pinned.sanitized();
    }

    // 3. Fetch live `GET /v1/models/swarm/workloads/keys` and validate against sticky WASM cache.
    let url = keys_cache_origin.clone();
    if let Ok(parsed) = reqwest::Url::parse(&url) {
        if validate_outbound_url(&parsed, allow_loopback).is_ok() {
            if let Ok(client) = build_api_http_client(allow_loopback) {
                if let Ok(mut resp) = client.get(parsed).send().await {
                    if resp.status().is_success() {
                        let mut bytes = Vec::new();
                        let mut read_ok = true;
                        loop {
                            match resp.chunk().await {
                                Ok(Some(chunk)) => {
                                    if bytes.len().saturating_add(chunk.len())
                                        > MAX_WASM_KEYS_BODY_BYTES
                                    {
                                        read_ok = false;
                                        break;
                                    }
                                    bytes.extend_from_slice(&chunk);
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    read_ok = false;
                                    break;
                                }
                            }
                        }
                        if read_ok {
                            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                                if let Some(arr) = v["signers"].as_array() {
                                    let mut ed = Vec::new();
                                    let mut pq = Vec::new();
                                    for s in arr {
                                        if let Some(pk) = s["public_key_hex"].as_str() {
                                            ed.push(pk.to_owned());
                                        }
                                        if let Some(fp) = s["pq_pubkey_sha256"].as_str() {
                                            pq.push(fp.to_owned());
                                        }
                                    }
                                    let live = TrustedWitnessKeySet::new(ed, pq)
                                        .with_endorsement_json(&v["keyset"])
                                        .sanitized();

                                    // The workload signers are a key set DELEGATED by the witness
                                    // keys: a live set is trusted only if a witness key endorses
                                    // it, it consists of witness keys, or it is the set already
                                    // cached. Persist to `trusted-wasm-keys.json` FIRST, then
                                    // overlay any explicit `PIPE_WASM_PQ_SIGNING_KEYS` /
                                    // `PIPE_BT_PQ_WITNESS_KEYS` override at the end.
                                    let pq_from_operator = explicit_pq_override.is_some();
                                    let no_history = TrustedWitnessKeySet::default();
                                    let pq_policy_ok = cached_wasm.is_some()
                                        || pq_from_operator
                                        || !live.pq_pubkey_sha256.is_empty()
                                        || (!fallback_witnesses.requires_pq() && !require_pq_flag);
                                    let accepted_live = if pq_policy_ok {
                                        live.accept_delegated_refresh_with_policy(
                                            cached_wasm.as_ref().unwrap_or(&no_history),
                                            fallback_witnesses,
                                            pq_from_operator,
                                            require_pq_flag,
                                        )
                                    } else {
                                        None
                                    };

                                    if let Some(mut accepted) = accepted_live {
                                        let mut to_save = accepted.clone();
                                        if let Some(ref pq_pins) = explicit_pq_override {
                                            if let Some(ref prev_wasm) = cached_wasm {
                                                to_save.pq_pubkey_sha256 =
                                                    prev_wasm.pq_pubkey_sha256.clone();
                                                to_save.pq_pins_exhausted =
                                                    prev_wasm.pq_pins_exhausted;
                                            } else {
                                                to_save.pq_pubkey_sha256 = pq_pins.clone();
                                                to_save.pq_pins_exhausted = pq_pins.is_empty();
                                            }
                                            to_save = to_save.sanitized();
                                        }
                                        let cache_rejected = match cache_file.clone() {
                                            Some(path) => {
                                                let origin = keys_cache_origin.clone();
                                                let fallback_bg = fallback_witnesses.clone();
                                                match tokio::task::spawn_blocking(move || {
                                                    to_save.save_delegated_to_file_with_policy(
                                                        &path,
                                                        &origin,
                                                        &fallback_bg,
                                                        pq_from_operator,
                                                        require_pq_flag,
                                                    )
                                                })
                                                .await
                                                {
                                                    Ok(Err(
                                                        pipe_bittorrent::error::BtError::Witness(_),
                                                    )) => true,
                                                    Ok(_) | Err(_) => false,
                                                }
                                            }
                                            None => false,
                                        };
                                        if !cache_rejected {
                                            if let Some(ref pq_pins) = explicit_pq_override {
                                                accepted.pq_pubkey_sha256 = pq_pins.clone();
                                                accepted.pq_pins_exhausted =
                                                    accepted.pq_pubkey_sha256.is_empty();
                                                accepted = accepted.sanitized();
                                            }
                                            if !accepted.is_empty() {
                                                return accepted;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Fallback to previously cached WASM keys (even if exhausted by revocation so we fail
    //    closed!) or BT witness set when no WASM key history exists.
    let mut fb = match cached_wasm {
        Some(c) => c,
        None => fallback_witnesses.clone(),
    };
    if let Some(pq_pins) = explicit_pq_override {
        fb.pq_pubkey_sha256 = pq_pins;
        fb.pq_pins_exhausted = fb.pq_pubkey_sha256.is_empty();
    }
    fb.sanitized()
}

/// Fetch and cryptographically verify `GET /v1/models/swarm/workloads/assigned` authenticated
/// with this Pipe node's Ed25519 + FIPS 204 ML-DSA-65 identity headers.
pub async fn fetch_verified_assignments(
    api_url: &str,
    node_key: &SigningKey,
    trusted: &TrustedWitnessKeySet,
    allow_loopback: bool,
) -> Result<SignedWorkloadAssignmentBundle> {
    fetch_verified_assignments_with_hint(api_url, node_key, trusted, allow_loopback, None, None)
        .await
}

/// Returns true when two URLs share the exact same scheme, host (case-insensitive), and effective port.
pub(crate) fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.port_or_known_default() == b.port_or_known_default()
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
}

/// Attach this Pipe node's Ed25519 + FIPS 204 ML-DSA-65 request authentication headers matching
/// Lattice's `verify_node_origin_headers(&headers, route_id, cache_key, now_unix)`.
pub(crate) fn attach_node_auth_headers(
    mut rb: reqwest::RequestBuilder,
    node_key: &SigningKey,
    route_id: &str,
    cache_key: &str,
) -> reqwest::RequestBuilder {
    let node_pk = hex::encode(node_key.verifying_key().to_bytes());
    let ts_unix = chrono::Utc::now().timestamp();
    let msg = format!("pipe-edge-origin-v1\n{node_pk}\n{ts_unix}\n{route_id}\n{cache_key}");
    let sig_hex = hex::encode(node_key.sign(msg.as_bytes()).to_bytes());
    rb = rb
        .header("x-pipe-node-pubkey", &node_pk)
        .header("x-pipe-node-ts", ts_unix.to_string())
        .header("x-pipe-node-sig", sig_hex);
    if let Ok(pq) = PqDetachedSignature::sign_mldsa65_from_root(
        EDGE_ORIGIN_MLDSA_DOMAIN,
        &node_key.to_bytes(),
        msg.as_bytes(),
    ) {
        rb = rb
            .header("x-pipe-node-pq-pubkey", pq.pubkey_hex)
            .header("x-pipe-node-pq-sig", pq.signature_hex);
    }
    rb
}

/// Variant of [`fetch_verified_assignments`] that attaches optional anti-rollback hint headers
/// (`x-pipe-workloads-last-issued-at`, `x-pipe-workloads-current-etag`) so stateless multi-replica
/// control planes always advance `issued_at_unix` past this node's persisted floor on etag changes
/// while retaining 120s cache reuse on steady-state matching etags.
pub async fn fetch_verified_assignments_with_hint(
    api_url: &str,
    node_key: &SigningKey,
    trusted: &TrustedWitnessKeySet,
    allow_loopback: bool,
    last_issued_at: Option<i64>,
    current_etag: Option<&str>,
) -> Result<SignedWorkloadAssignmentBundle> {
    let base = api_url.trim_end_matches('/');
    let url = format!("{base}/v1/models/swarm/workloads/assigned");
    let parsed = reqwest::Url::parse(&url)
        .map_err(|e| WasmError::Network(format!("invalid workloads URL '{url}': {e}")))?;
    validate_outbound_url(&parsed, allow_loopback)?;

    let node_pk = hex::encode(node_key.verifying_key().to_bytes());
    let client = build_api_http_client(allow_loopback)?;
    let mut rb = attach_node_auth_headers(
        client.get(parsed),
        node_key,
        "workloads-assigned",
        "assigned",
    );
    if let Some(issued) = last_issued_at.filter(|&ts| ts > 0) {
        rb = rb.header("x-pipe-workloads-last-issued-at", issued.to_string());
        if let Some(etag) = current_etag.map(str::trim).filter(|s| !s.is_empty()) {
            rb = rb.header("x-pipe-workloads-current-etag", etag);
        }
    }

    let mut resp = rb
        .send()
        .await
        .map_err(|e| WasmError::Network(format!("fetch workloads/assigned failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(WasmError::Network(format!(
            "workloads/assigned returned HTTP {}",
            resp.status()
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| WasmError::Network(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_ASSIGNMENT_BODY_BYTES {
            return Err(WasmError::Policy(
                "workloads/assigned response exceeded 2 MiB limit".into(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let bundle: SignedWorkloadAssignmentBundle = serde_json::from_slice(&buf)?;
    bundle.verify(&node_pk, trusted, chrono::Utc::now().timestamp())?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pipe_bittorrent::manifest::{
        WitnessKeysetEndorsement, WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
    };
    use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256};

    /// A real witness identity: `(key, Ed25519 hex, ML-DSA-65 pubkey fingerprint)`.
    fn test_witness(seed: u8) -> (SigningKey, String, String) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let ed = hex::encode(key.verifying_key().to_bytes());
        let pq =
            mldsa65_pubkey_sha256(&derive_mldsa_seed(BT_WITNESS_MLDSA_DOMAIN, &key.to_bytes()))
                .unwrap();
        (key, ed, pq)
    }

    /// A `/workloads/keys` body whose signer set is vouched for by `witness`, as the control
    /// plane serves it. `signers` is `(signer_id, Ed25519 hex, PQ fingerprint)`.
    fn endorsed_signers_body(
        witness: &SigningKey,
        issued_at: i64,
        signers: &[(&str, &str, &str)],
    ) -> serde_json::Value {
        let ed: Vec<String> = signers.iter().map(|s| s.1.to_owned()).collect();
        let pq: Vec<String> = signers.iter().map(|s| s.2.to_owned()).collect();
        let keyset = WitnessKeysetEndorsement::sign_in(
            WORKLOAD_SIGNER_KEYSET_DOMAIN_PREFIX,
            witness,
            issued_at,
            &ed,
            &pq,
        )
        .unwrap();
        serde_json::json!({
            "signers": signers
                .iter()
                .map(|(id, ed, pq)| serde_json::json!({
                    "signer_id": id,
                    "public_key_hex": ed,
                    "pq_pubkey_sha256": pq,
                }))
                .collect::<Vec<_>>(),
            "keyset": keyset,
        })
    }

    #[test]
    fn signed_assignment_bundle_verifies_pq_and_rejects_node_swap_or_tamper() {
        let signer = SigningKey::from_bytes(&[31u8; 32]);
        let pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![pk], vec![pq_fp]);
        let node_pk = "aa".repeat(32);
        let now = chrono::Utc::now().timestamp();
        let doc = WorkloadAssignmentDocument {
            schema_version: 1,
            node_pubkey: node_pk.clone(),
            workloads_etag: "etag-1".into(),
            issued_at_unix: now,
            expires_at_unix: now + 600,
            assignments: vec![AssignedWorkloadSpec {
                assignment_id: "demo-shreds".into(),
                program_id: "demo-collector".into(),
                version: "0.1.0".into(),
                sha256: "bb".repeat(32),
                size_bytes: 4096,
                wasm_url: "/v1/models/swarm/workloads/programs/demo-collector/0.1.0.wasm".into(),
                capabilities: WorkloadCapabilities {
                    max_udp_sockets: 2,
                    shred_store: true,
                    cluster_namespace: Some("demo:testnet".into()),
                    ..WorkloadCapabilities::default()
                },
                config: serde_json::json!({"cluster": "testnet"}),
                epoch: 1,
            }],
        };
        let mut bundle = SignedWorkloadAssignmentBundle::sign(doc, "signer-1", &signer).unwrap();
        bundle.verify(&node_pk, &trusted, now).unwrap();

        // Wrong node_pubkey MUST fail (cannot replay another node's assignment!)
        assert!(bundle.verify(&"cc".repeat(32), &trusted, now).is_err());

        // Stripping ML-DSA-65 signature when PQ pin exists MUST fail
        let mut stripped = bundle.clone();
        stripped.pq_signature = None;
        assert!(stripped.verify(&node_pk, &trusted, now).is_err());

        // Tampering config MUST fail signature check
        bundle.document.assignments[0].config = serde_json::json!({"cluster": "mainnet-beta"});
        assert!(bundle.verify(&node_pk, &trusted, now).is_err());
    }

    #[test]
    fn outbound_url_and_ip_firewall_blocks_rfc1918_and_metadata_even_in_loopback_mode() {
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/secret",
            "https://10.0.0.1/secret",
            "http://192.168.1.1/",
            "https://192.168.1.1/",
            "http://localhost.evil.com/",
            "http://1.1.1.1/plaintext",
            "https://user:pass@api.pipedev.network/x",
        ] {
            let parsed = reqwest::Url::parse(bad).unwrap();
            assert!(
                validate_outbound_url(&parsed, false).is_err(),
                "prod must reject {bad}"
            );
            assert!(
                validate_outbound_url(&parsed, true).is_err(),
                "loopback test mode must ALSO reject {bad}"
            );
        }
        // Loopback is allowed ONLY in loopback mode, NEVER in prod
        let lo = reqwest::Url::parse("http://127.0.0.1:8080/v1/test").unwrap();
        assert!(validate_outbound_url(&lo, false).is_err());
        assert!(validate_outbound_url(&lo, true).is_ok());
        // Public HTTPS is allowed in both modes
        let pub_https = reqwest::Url::parse("https://api.pipedev.network/v1/test").unwrap();
        assert!(validate_outbound_url(&pub_https, false).is_ok());
        assert!(validate_outbound_url(&pub_https, true).is_ok());
    }

    #[test]
    fn cluster_namespace_cannot_name_another_workloads_private_namespace() {
        for good in ["", "  ", "solana:testnet", "solana-mainnet-beta", "a.b_c:d"] {
            assert!(is_valid_cluster_namespace(good), "expected valid: {good:?}");
        }
        let too_long = "n".repeat(129);
        for bad in [
            "isolated:sol-testnet-shreds",
            "ISOLATED:sol-testnet-shreds",
            "  Isolated:x ",
            "has space",
            "ctl\u{7}",
            too_long.as_str(),
        ] {
            assert!(
                !is_valid_cluster_namespace(bad),
                "expected invalid: {bad:?}"
            );
        }
    }

    #[test]
    fn workload_slug_rejects_dot_dot_traversal_and_accepts_safe_slugs() {
        for good in ["sol-testnet-shreds", "0.1.0", "prog_v2.3-rc1", "a"] {
            assert!(is_valid_workload_slug(good), "expected valid slug: {good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "trailing.",
            "foo..bar",
            "../escape",
            "a/b",
            &"x".repeat(65),
        ] {
            assert!(
                !is_valid_workload_slug(bad),
                "expected invalid slug to be rejected: {bad}"
            );
        }

        let signer = SigningKey::from_bytes(&[41u8; 32]);
        let pk = hex::encode(signer.verifying_key().to_bytes());
        let trusted = TrustedWitnessKeySet::new(vec![pk], vec![]);
        let node_pk = "aa".repeat(32);
        let now = chrono::Utc::now().timestamp();
        for (aid, pid, ver) in [
            ("..", "demo-collector", "0.1.0"),
            ("ok-id", "..", "0.1.0"),
            ("ok-id", "demo-collector", ".."),
        ] {
            let doc = WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "etag-bad".into(),
                issued_at_unix: now,
                expires_at_unix: now + 600,
                assignments: vec![AssignedWorkloadSpec {
                    assignment_id: aid.into(),
                    program_id: pid.into(),
                    version: ver.into(),
                    sha256: "bb".repeat(32),
                    size_bytes: 1024,
                    wasm_url: "/v1/models/swarm/workloads/programs/p/0.1.0.wasm".into(),
                    capabilities: WorkloadCapabilities::default(),
                    config: serde_json::json!({}),
                    epoch: 1,
                }],
            };
            let bundle = SignedWorkloadAssignmentBundle::sign(doc, "s1", &signer).unwrap();
            assert!(
                bundle.verify(&node_pk, &trusted, now).is_err(),
                "signed bundle with traversal slug ({aid}, {pid}, {ver}) must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn resolve_wasm_signing_keys_preserves_sticky_pq_pins_and_bounds_body() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let fallback = TrustedWitnessKeySet::new(vec!["11".repeat(32)], vec!["22".repeat(32)]);

        // 1. Live response omits pq_pubkey_sha256 while fallback already enforces PQ ->
        //    reject the ENTIRE downgrade response (keeping BOTH fallback Ed25519 & PQ pins).
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signers": [{
                    "signer_id": "s-new",
                    "public_key_hex": "33".repeat(32),
                }]
            })))
            .mount(&server)
            .await;

        let resolved = resolve_wasm_signing_keys(&server.uri(), &fallback, true).await;
        assert_eq!(resolved.ed25519_pubkeys, vec!["11".repeat(32)]);
        assert_eq!(
            resolved.pq_pubkey_sha256,
            vec!["22".repeat(32)],
            "sticky ML-DSA-65 pin must never be stripped and rogue Ed25519 must not be adopted"
        );

        // 2. Oversized (> 64 KiB) response MUST be rejected and fall back cleanly
        server.reset().await;
        let huge = vec![b' '; MAX_WASM_KEYS_BODY_BYTES + 1024];
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(huge))
            .mount(&server)
            .await;

        let fallback_res = resolve_wasm_signing_keys(&server.uri(), &fallback, true).await;
        assert_eq!(fallback_res, fallback);
    }

    #[tokio::test]
    async fn resolve_wasm_signing_keys_honors_explicit_witness_and_refuses_zero_overlap_pq_swap() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let (bt_key, bt_ed, bt_pq) = test_witness(0x11);
        let wasm_ed = "44".repeat(32);
        let wasm_pq = "55".repeat(32);
        let wasm_ed2 = "66".repeat(32);
        let wasm_pq2 = "77".repeat(32);
        let rogue_ed = "99".repeat(32);
        let rogue_pq = "88".repeat(32);
        let now = chrono::Utc::now().timestamp();
        let resolve = |server_uri: String,
                       dir: std::path::PathBuf,
                       fallback: TrustedWitnessKeySet| async move {
            resolve_wasm_signing_keys_with_options(&server_uri, &[], &fallback, Some(&dir), true)
                .await
        };
        let serve = |body: serde_json::Value| {
            Mock::given(method("GET"))
                .and(path("/v1/models/swarm/workloads/keys"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
        };

        // Pre-populate BitTorrent's witness cache to verify WASM keys NEVER collide with it.
        let bt_fallback = TrustedWitnessKeySet::new(vec![bt_ed.clone()], vec![bt_pq.clone()]);
        bt_fallback.save_cached(tmp.path(), &server.uri()).unwrap();

        // 0. A dedicated WASM signing key that no witness key vouches for is NOT trusted, not
        //    even on first contact: whoever answers for the API cannot introduce a code signer.
        serve(serde_json::json!({
            "signers": [{
                "signer_id": "wasm-1",
                "public_key_hex": wasm_ed,
                "pq_pubkey_sha256": wasm_pq,
            }]
        }))
        .mount(&server)
        .await;
        let unvouched = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert_eq!(unvouched.ed25519_pubkeys, vec![bt_ed.clone()]);
        assert_eq!(unvouched.pq_pubkey_sha256, vec![bt_pq.clone()]);
        assert!(!wasm_keys_cache_file(tmp.path()).exists());

        // ... nor one vouched for by a key that is not a trusted witness, nor one whose witness
        //     statement was made about the witness set itself (wrong domain).
        let (stranger_key, _, _) = test_witness(0x12);
        server.reset().await;
        serve(endorsed_signers_body(
            &stranger_key,
            now - 100,
            &[("wasm-1", &wasm_ed, &wasm_pq)],
        ))
        .mount(&server)
        .await;
        let by_stranger = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert_eq!(by_stranger.ed25519_pubkeys, vec![bt_ed.clone()]);
        let mut wrong_domain =
            endorsed_signers_body(&bt_key, now - 100, &[("wasm-1", &wasm_ed, &wasm_pq)]);
        wrong_domain["keyset"] = serde_json::to_value(
            WitnessKeysetEndorsement::sign(
                &bt_key,
                now - 100,
                std::slice::from_ref(&wasm_ed),
                std::slice::from_ref(&wasm_pq),
            )
            .unwrap(),
        )
        .unwrap();
        server.reset().await;
        serve(wrong_domain).mount(&server).await;
        let cross_domain = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert_eq!(cross_domain.ed25519_pubkeys, vec![bt_ed.clone()]);

        // 1. First boot with a witness-vouched dedicated WASM signing key (distinct from the BT
        //    witness key) succeeds and persists to isolated `workloads/trusted-wasm-keys.json`.
        server.reset().await;
        serve(endorsed_signers_body(
            &bt_key,
            now - 100,
            &[("wasm-1", &wasm_ed, &wasm_pq)],
        ))
        .mount(&server)
        .await;

        // Explicit `--witness-key` MUST NOT be overwritten by live `/workloads/keys`.
        let explicit_res = resolve_wasm_signing_keys_with_options(
            &server.uri(),
            std::slice::from_ref(&bt_ed),
            &bt_fallback,
            Some(tmp.path()),
            true,
        )
        .await;
        assert_eq!(explicit_res.ed25519_pubkeys, vec![bt_ed.clone()]);
        assert_eq!(explicit_res.pq_pubkey_sha256, vec![bt_pq.clone()]);

        let first_boot = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert_eq!(first_boot.ed25519_pubkeys, vec![wasm_ed.clone()]);
        assert_eq!(first_boot.pq_pubkey_sha256, vec![wasm_pq.clone()]);
        // BitTorrent witness cache MUST remain untouched!
        let bt_after = TrustedWitnessKeySet::load_cached(tmp.path(), &server.uri());
        assert_eq!(bt_after.ed25519_pubkeys, vec![bt_ed.clone()]);
        assert_eq!(bt_after.pq_pubkey_sha256, vec![bt_pq.clone()]);

        // 2. A rogue `/workloads/keys` response MUST be rejected ENTIRELY (retaining the original
        //    `wasm_ed` AND `wasm_pq`), whether it replaces the set or adds a key next to the
        //    genuine one: sharing a key with the cached set is not a statement by the witness.
        for rogue_body in [
            serde_json::json!({
                "signers": [{
                    "signer_id": "rogue",
                    "public_key_hex": rogue_ed,
                    "pq_pubkey_sha256": rogue_pq,
                }]
            }),
            serde_json::json!({
                "signers": [
                    {"signer_id": "wasm-1", "public_key_hex": wasm_ed, "pq_pubkey_sha256": wasm_pq},
                    {"signer_id": "rogue", "public_key_hex": rogue_ed, "pq_pubkey_sha256": rogue_pq}
                ]
            }),
        ] {
            server.reset().await;
            serve(rogue_body).mount(&server).await;
            let rogue_res = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
            assert_eq!(rogue_res.ed25519_pubkeys, vec![wasm_ed.clone()]);
            assert_eq!(rogue_res.pq_pubkey_sha256, vec![wasm_pq.clone()]);
            assert!(!rogue_res.ed25519_pubkeys.contains(&rogue_ed));
            assert!(!rogue_res.pq_pubkey_sha256.contains(&rogue_pq));
        }

        // 3. A witness-vouched dual-key rotation `[wasm, wasm2]` succeeds cleanly.
        server.reset().await;
        serve(endorsed_signers_body(
            &bt_key,
            now - 50,
            &[
                ("wasm-1", &wasm_ed, &wasm_pq),
                ("wasm-2", &wasm_ed2, &wasm_pq2),
            ],
        ))
        .mount(&server)
        .await;
        let rotated = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert!(rotated.pq_pubkey_sha256.contains(&wasm_pq));
        assert!(rotated.pq_pubkey_sha256.contains(&wasm_pq2));
        assert!(rotated.ed25519_pubkeys.contains(&wasm_ed2));

        // 4. Retire `wasm`, then replay the older (genuine) statement that still names it: the
        //    replay is older than what the node already accepted and is refused.
        server.reset().await;
        serve(endorsed_signers_body(
            &bt_key,
            now - 10,
            &[("wasm-2", &wasm_ed2, &wasm_pq2)],
        ))
        .mount(&server)
        .await;
        let retired = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert_eq!(retired.ed25519_pubkeys, vec![wasm_ed2.clone()]);
        server.reset().await;
        serve(endorsed_signers_body(
            &bt_key,
            now - 50,
            &[
                ("wasm-1", &wasm_ed, &wasm_pq),
                ("wasm-2", &wasm_ed2, &wasm_pq2),
            ],
        ))
        .mount(&server)
        .await;
        let replayed = resolve(server.uri(), tmp.path().into(), bt_fallback.clone()).await;
        assert_eq!(replayed.ed25519_pubkeys, vec![wasm_ed2.clone()]);
        assert_eq!(replayed.pq_pubkey_sha256, vec![wasm_pq2.clone()]);

        // 5. No dedicated key: the workload signer IS the witness key, which needs no statement.
        let tmp_shared = tempfile::tempdir().unwrap();
        server.reset().await;
        serve(serde_json::json!({
            "signers": [{
                "signer_id": "pipe-witness-1",
                "public_key_hex": bt_ed,
                "pq_pubkey_sha256": bt_pq,
            }]
        }))
        .mount(&server)
        .await;
        let shared = resolve(server.uri(), tmp_shared.path().into(), bt_fallback.clone()).await;
        assert_eq!(shared.ed25519_pubkeys, vec![bt_ed.clone()]);
        assert_eq!(shared.pq_pubkey_sha256, vec![bt_pq.clone()]);
        assert!(wasm_keys_cache_file(tmp_shared.path()).exists());
    }

    #[test]
    fn strict_pq_fails_closed_when_trusted_pq_pins_are_empty() {
        let signer = SigningKey::from_bytes(&[55u8; 32]);
        let pk = hex::encode(signer.verifying_key().to_bytes());
        let node_pk = "aa".repeat(32);
        let now = chrono::Utc::now().timestamp();
        let doc = WorkloadAssignmentDocument {
            schema_version: 1,
            node_pubkey: node_pk.clone(),
            workloads_etag: "etag-pq-fail-closed".into(),
            issued_at_unix: now,
            expires_at_unix: now + 600,
            assignments: vec![],
        };
        let bundle = SignedWorkloadAssignmentBundle::sign(doc, "s1", &signer).unwrap();
        let ed_only_trusted = TrustedWitnessKeySet::new(vec![pk], vec![]);
        let err = bundle
            .verify_with_require_pq(&node_pk, &ed_only_trusted, now, true)
            .expect_err("strict PQ mode with zero PQ pins MUST fail closed");
        assert!(err.to_string().contains("trusted PQ pin"));
    }

    #[test]
    fn empty_revocation_bundle_accepts_none_etag_while_non_empty_rejects_it() {
        let signer = SigningKey::from_bytes(&[61u8; 32]);
        let pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![pk], vec![pq_fp]);
        let node_pk = "aa".repeat(32);
        let now = chrono::Utc::now().timestamp();

        let empty_revoke = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "none".into(),
                issued_at_unix: now,
                expires_at_unix: now + 600,
                assignments: vec![],
            },
            "s1",
            &signer,
        )
        .unwrap();
        empty_revoke
            .verify(&node_pk, &trusted, now)
            .expect("empty revocation bundle with workloads_etag='none' MUST verify");

        let non_empty_none = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "none".into(),
                issued_at_unix: now,
                expires_at_unix: now + 600,
                assignments: vec![AssignedWorkloadSpec {
                    assignment_id: "job-1".into(),
                    program_id: "demo-collector".into(),
                    version: "0.1.0".into(),
                    sha256: "bb".repeat(32),
                    size_bytes: 1024,
                    wasm_url: "/v1/models/swarm/workloads/programs/p/0.1.0.wasm".into(),
                    capabilities: WorkloadCapabilities::default(),
                    config: serde_json::json!({}),
                    epoch: 1,
                }],
            },
            "s1",
            &signer,
        )
        .unwrap();
        assert!(
            non_empty_none.verify(&node_pk, &trusted, now).is_err(),
            "non-empty assignment bundle with workloads_etag='none' MUST be rejected"
        );
    }

    #[tokio::test]
    async fn resolve_wasm_signing_keys_explicit_pq_override_prevents_cache_poisoning_and_enforces_policy(
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let keys_origin = format!("{}/v1/models/swarm/workloads/keys", server.uri());
        let (key1, ed1, _) = test_witness(0x11);
        let ed2 = "22".repeat(32);
        let ed_rogue = "33".repeat(32);
        let pq_override = "aa".repeat(32);
        let pq_rogue = "bb".repeat(32);
        let pq_cached = "cc".repeat(32);
        let ed_only_fallback = TrustedWitnessKeySet::new(vec![ed1.clone()], vec![]);

        // 1. First boot with `require_pq_flag = true` and NO explicit PQ override MUST reject
        //    an Ed25519-only live JWKS response even when `fallback_witnesses` has no PQ pins.
        let tmp_req_pq = tempfile::tempdir().unwrap();
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signers": [{
                    "signer_id": "s1",
                    "public_key_hex": ed2,
                }]
            })))
            .mount(&server)
            .await;

        let res_req_pq = resolve_wasm_signing_keys_with_policy(
            &server.uri(),
            &[],
            &ed_only_fallback,
            Some(tmp_req_pq.path()),
            true,
            false,
            TrustedWitnessKeySet::default(),
            None,
            true,
        )
        .await;
        assert_eq!(
            res_req_pq.ed25519_pubkeys,
            vec![ed1.clone()],
            "first boot with require_pq must reject Ed25519-only live JWKS"
        );
        assert!(
            !wasm_keys_cache_file(tmp_req_pq.path()).exists(),
            "rejected Ed25519-only live JWKS must not be cached"
        );

        // 2. First boot with `explicit_pq_override` succeeds even when live JWKS PQ keys are
        //    exhausted/malformed or rogue, and persists the explicit PQ override (NEVER rogue PQ).
        let tmp_override = tempfile::tempdir().unwrap();
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signers": [{
                    "signer_id": "s1",
                    "public_key_hex": ed1,
                    "pq_pubkey_sha256": "malformed-or-revoked-pq-key",
                }]
            })))
            .mount(&server)
            .await;

        let first_override = resolve_wasm_signing_keys_with_policy(
            &server.uri(),
            &[],
            &ed_only_fallback,
            Some(tmp_override.path()),
            true,
            false,
            TrustedWitnessKeySet::default(),
            Some(vec![pq_override.clone()]),
            true,
        )
        .await;
        assert_eq!(first_override.ed25519_pubkeys, vec![ed1.clone()]);
        assert_eq!(first_override.pq_pubkey_sha256, vec![pq_override.clone()]);
        let persisted_first = TrustedWitnessKeySet::load_cached_from_file(
            &wasm_keys_cache_file(tmp_override.path()),
            &keys_origin,
        );
        assert_eq!(persisted_first.ed25519_pubkeys, vec![ed1.clone()]);
        assert_eq!(persisted_first.pq_pubkey_sha256, vec![pq_override.clone()]);

        // 3. Cached WASM keys with `pq_cached` + `explicit_pq_override` + witness-vouched Ed25519
        //    rotation [ed1, ed2] + unpinned live PQ key: the Ed25519 rotation MUST persist to
        //    disk while preserving `pq_cached` on disk (NEVER writing `pq_rogue`). The same
        //    rotation without the witness statement is refused.
        let tmp_rot = tempfile::tempdir().unwrap();
        let initial_cached = TrustedWitnessKeySet::new(vec![ed1.clone()], vec![pq_cached.clone()]);
        initial_cached
            .save_cached_to_file(&wasm_keys_cache_file(tmp_rot.path()), &keys_origin)
            .unwrap();

        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signers": [
                    {"signer_id": "s1", "public_key_hex": ed1, "pq_pubkey_sha256": pq_rogue},
                    {"signer_id": "s2", "public_key_hex": ed2, "pq_pubkey_sha256": pq_rogue},
                ]
            })))
            .mount(&server)
            .await;
        let unvouched = resolve_wasm_signing_keys_with_policy(
            &server.uri(),
            &[],
            &ed_only_fallback,
            Some(tmp_rot.path()),
            true,
            false,
            TrustedWitnessKeySet::default(),
            Some(vec![pq_override.clone()]),
            true,
        )
        .await;
        assert_eq!(unvouched.ed25519_pubkeys, vec![ed1.clone()]);

        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(endorsed_signers_body(
                    &key1,
                    chrono::Utc::now().timestamp() - 5,
                    &[("s1", &ed1, &pq_rogue), ("s2", &ed2, &pq_rogue)],
                )),
            )
            .mount(&server)
            .await;

        let rotated = resolve_wasm_signing_keys_with_policy(
            &server.uri(),
            &[],
            &ed_only_fallback,
            Some(tmp_rot.path()),
            true,
            false,
            TrustedWitnessKeySet::default(),
            Some(vec![pq_override.clone()]),
            true,
        )
        .await;
        assert!(rotated.ed25519_pubkeys.contains(&ed1));
        assert!(rotated.ed25519_pubkeys.contains(&ed2));
        assert_eq!(rotated.pq_pubkey_sha256, vec![pq_override.clone()]);

        let persisted_rot = TrustedWitnessKeySet::load_cached_from_file(
            &wasm_keys_cache_file(tmp_rot.path()),
            &keys_origin,
        );
        assert!(
            persisted_rot.ed25519_pubkeys.contains(&ed2),
            "rotated Ed25519 key must persist even under explicit_pq_override"
        );
        assert_eq!(
            persisted_rot.pq_pubkey_sha256,
            vec![pq_cached.clone()],
            "cached PQ pins must be preserved on disk and unpinned live PQ must NEVER be written"
        );

        // 4. `cache_rejected` MUST NOT be bypassed when `explicit_pq_override.is_some()`:
        //    if the on-disk cache contains an exhausted/malformed PQ pin (so `save_cached_to_file`
        //    rejects overwriting it), live Ed25519 updates must NOT bypass `cache_rejected`.
        let tmp_rej = tempfile::tempdir().unwrap();
        let cache_path = wasm_keys_cache_file(tmp_rej.path());
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        let origin_key = server.uri().trim_end_matches('/').to_ascii_lowercase();
        let raw_cache = serde_json::json!({
            "schema_version": 1,
            "by_origin": {
                origin_key: {
                    "ed25519_pubkeys": [ed1],
                    "pq_pubkey_sha256": ["revoked-or-malformed-pq-root"]
                }
            }
        });
        std::fs::write(&cache_path, serde_json::to_vec(&raw_cache).unwrap()).unwrap();

        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signers": [
                    {"signer_id": "s1", "public_key_hex": ed1, "pq_pubkey_sha256": pq_rogue},
                    {"signer_id": "s2", "public_key_hex": ed_rogue, "pq_pubkey_sha256": pq_rogue},
                ]
            })))
            .mount(&server)
            .await;

        let rejected = resolve_wasm_signing_keys_with_policy(
            &server.uri(),
            &[],
            &ed_only_fallback,
            Some(tmp_rej.path()),
            true,
            false,
            TrustedWitnessKeySet::default(),
            Some(vec![pq_override.clone()]),
            true,
        )
        .await;
        assert_eq!(
            rejected.ed25519_pubkeys,
            vec![ed1.clone()],
            "cache_rejected must NOT be bypassed even when explicit_pq_override is set"
        );
        assert!(!rejected.ed25519_pubkeys.contains(&ed_rogue));
        assert_eq!(rejected.pq_pubkey_sha256, vec![pq_override]);
    }
}
