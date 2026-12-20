//! Pipe Swarm Catalog API client (`api.pipedev.network/v1/models/swarm`), static
//! `catalog.jsonl` mirror parser, and signed anonymous/linked seeder heartbeats.

use crate::error::{BtError, Result};
use crate::manifest::{
    Bep44Envelope, ModelManifest, SafetyAudit, TrustedWitnessKeySet, WitnessSignature,
};
use crate::telemetry::NodeTelemetry;
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use pipe_pq::mldsa::{PqDetachedSignature, BT_BOOST_MLDSA_DOMAIN, BT_HEARTBEAT_MLDSA_DOMAIN};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

const MAX_CATALOG_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_TORRENT_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_API_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Anonymous, opt-outable Day-1 pull telemetry report (`POST /v1/models/swarm/telemetry/pull`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PullTelemetryReport {
    pub infohash_v2: String,
    pub client_kind: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u32>,
    pub duration_ms: u64,
    pub bytes_total: u64,
    pub bytes_from_p2p: u64,
    pub bytes_from_webseed: u64,
    pub bytes_from_pipe_edge: u64,
    pub sustained_bps: u64,
    pub peers_connected_max: u32,
}

/// True when the operator opted out via `PIPE_BT_NO_TELEMETRY=1|true|yes`.
pub fn pull_telemetry_disabled_by_env() -> bool {
    matches!(
        std::env::var("PIPE_BT_NO_TELEMETRY")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Built-in static `catalog.jsonl` failover mirrors used automatically when targeting the
/// production Pipe Swarm API (`api.pipedev.network`) unless disabled via `--no-default-mirrors`
/// or `PIPE_BT_DISABLE_DEFAULT_MIRRORS=1`.
pub const DEFAULT_CATALOG_MIRRORS: &[&str] = &["https://mirror.pipedev.network/bt/catalog.jsonl"];

/// Resolve the ordered, deduplicated list of static `catalog.jsonl` failover mirrors:
/// 1) caller/config `explicit` mirrors
/// 2) comma-separated `PIPE_BT_CATALOG_MIRRORS` env overrides
/// 3) `DEFAULT_CATALOG_MIRRORS` (only when `api_url` targets `api.pipedev.network` and defaults are enabled)
pub fn effective_catalog_mirrors(
    api_url: &str,
    explicit: &[String],
    disable_default: bool,
) -> Vec<String> {
    let env_disabled = matches!(
        std::env::var("PIPE_BT_DISABLE_DEFAULT_MIRRORS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    );
    let mut out = Vec::new();
    let mut push_unique = |s: &str| {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    };
    for m in explicit {
        push_unique(m);
    }
    if let Ok(env_mirrors) = std::env::var("PIPE_BT_CATALOG_MIRRORS") {
        for m in env_mirrors.split(',') {
            push_unique(m);
        }
    }
    if !disable_default && !env_disabled {
        let is_prod_pipe_api = reqwest::Url::parse(api_url)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.eq_ignore_ascii_case("api.pipedev.network"))
            })
            .unwrap_or(false);
        if is_prod_pipe_api {
            for &m in DEFAULT_CATALOG_MIRRORS {
                push_unique(m);
            }
        }
    }
    out
}

async fn read_bounded_response(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(BtError::Other(format!(
                "HTTP response Content-Length {cl} exceeds limit of {max_bytes} bytes"
            )));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BtError::Other(format!(
                "HTTP response body exceeded limit of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwarmCatalogEntry {
    pub namespace: String,
    pub name: String,
    #[serde(default = "default_tag")]
    pub tag: String,
    /// All live tags currently pointing to this revision (including `tag`, plus any secondary
    /// release tags such as `v1.0` co-located on `latest_revision`).
    #[serde(default)]
    pub tags: Vec<String>,
    pub revision: String,
    pub torrent_name: String,
    pub infohash_v2: String,
    pub infohash_v1: String,
    pub total_bytes: u64,
    #[serde(default)]
    pub priority_tier: u8,
    #[serde(default)]
    pub active_seeders: u32,
    #[serde(default)]
    pub formats: Vec<String>,
    pub safety: SafetyAudit,
    pub torrent_url: String,
    pub manifest_url: String,
    #[serde(default)]
    pub magnet_uri: String,
    #[serde(default)]
    pub webseeds: Vec<String>,
    #[serde(default)]
    pub bep44_record: Option<Bep44Envelope>,
    #[serde(default)]
    pub witnesses: Vec<WitnessSignature>,
}

fn default_tag() -> String {
    "latest".into()
}

impl SwarmCatalogEntry {
    pub fn canonical_model_ref(&self) -> String {
        format!("{}/{}@{}", self.namespace, self.name, self.tag)
    }

    /// True when either this archive's primary `tag` or any alias in `tags` matches `wanted`.
    pub fn matches_tag(&self, wanted: &str) -> bool {
        self.tag.eq_ignore_ascii_case(wanted)
            || self.tags.iter().any(|t| t.eq_ignore_ascii_case(wanted))
    }

    /// Bind this catalog entry to a matched alias tag so downstream manifest fetches request the
    /// witness-signed manifest for that exact tag (`?tag=<wanted>`).
    fn with_resolved_tag(mut self, wanted: &str) -> Self {
        if !self.tag.eq_ignore_ascii_case(wanted) {
            let normalized = wanted.trim().to_ascii_lowercase();
            self.tag = normalized.clone();
            let mu = self.manifest_url.trim();
            if !mu.is_empty() && !mu.starts_with("file://") {
                let sep = if mu.contains('?') { '&' } else { '?' };
                self.manifest_url = format!("{mu}{sep}tag={}", url_encode_query(&normalized));
            }
        }
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessKeyEntry {
    pub witness_id: String,
    pub public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct WitnessKeysResponse {
    #[serde(default)]
    witnesses: Vec<WitnessKeyEntry>,
    /// Signed endorsement of the complete key set (`WitnessKeysetEndorsement`); kept as raw JSON
    /// so a control plane that sends something unexpected is treated as sending none.
    #[serde(default)]
    keyset: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwarmNetworkStats {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub total_archives: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub active_nodes: u64,
    #[serde(default)]
    pub endangered_archives: u64,
    #[serde(default)]
    pub total_uploaded_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaderboardEntry {
    pub rank: usize,
    pub node_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_account: Option<String>,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub storage_budget_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub total_uploaded_bytes: u64,
    #[serde(default)]
    pub active_seeding: u64,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub last_heartbeat_unix: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaderboardPage {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub items: Vec<LeaderboardEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwarmLeaseResponse {
    pub lease_id: String,
    pub lease_token: String,
    pub tier: String,
    #[serde(default)]
    pub payer_wallet: String,
    #[serde(default)]
    pub pipe_eligible: bool,
    #[serde(default)]
    pub pipe_discount_applied: bool,
    #[serde(default)]
    pub granted_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub remaining_bytes: u64,
    #[serde(default)]
    pub price_atoms: u64,
    #[serde(default)]
    pub payment_source: String,
    #[serde(default)]
    pub rpm_limit: Option<u32>,
    pub max_concurrency: u32,
    pub expires_at_unix: i64,
}

#[derive(Clone, Debug)]
pub enum SwarmLeaseOutcome {
    Issued(SwarmLeaseResponse),
    PaymentRequired {
        payment_required_header: Option<String>,
        body: serde_json::Value,
    },
    Pending {
        body: serde_json::Value,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub struct SwarmCatalogPage {
    #[serde(default)]
    pub items: Vec<SwarmCatalogEntry>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeartbeatSwarmReport {
    pub infohash_v2: String,
    pub complete: bool,
    pub bytes_verified: u64,
    pub bytes_uploaded_delta: u64,
}

/// What the control plane says about this node's storage challenges (`seeder_challenge` in the
/// heartbeat reply). Control planes that predate a field leave it at its default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SeederChallengeStatus {
    /// Too many storage challenges failed in a row: no archive of this node counts as verified
    /// until `retry_after_secs` have passed.
    pub distrusted: bool,
    pub consecutive_failures: u32,
    pub retry_after_secs: Option<u64>,
    pub reason: Option<String>,
    /// Archives whose last challenge found data that does not hash correctly.
    pub data_mismatch_archives: Vec<String>,
}

/// The parts of a heartbeat reply the node acts on.
#[derive(Clone, Debug, Default)]
pub struct HeartbeatReply {
    pub workloads_etag: Option<String>,
    pub seeder_challenge: SeederChallengeStatus,
}

/// Most archives one reply may name for a re-check; more than a node seeds is never useful.
const MAX_DATA_MISMATCH_ARCHIVES: usize = 256;

/// Most archives one heartbeat may report: the control plane refuses a longer `seeding` list
/// outright (`MAX_HEARTBEAT_SEEDING_REPORTS` in lattice's `models/swarm.rs`). Adoption stops at
/// this many archives, and a node serving more reports them in turns.
pub const MAX_HEARTBEAT_REPORTS: usize = 512;

/// Server text shown to the operator verbatim: short, on one line, no terminal control codes.
fn one_line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn parse_heartbeat_reply(body: &[u8]) -> HeartbeatReply {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return HeartbeatReply::default();
    };
    let mut seeder_challenge: SeederChallengeStatus =
        serde_json::from_value(v["seeder_challenge"].clone()).unwrap_or_default();
    seeder_challenge.data_mismatch_archives.retain(|ih| {
        ih.len() == 64
            && ih
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    });
    seeder_challenge
        .data_mismatch_archives
        .truncate(MAX_DATA_MISMATCH_ARCHIVES);
    if let Some(reason) = seeder_challenge.reason.as_mut() {
        *reason = one_line(reason);
    }
    HeartbeatReply {
        workloads_etag: v["workloads_etag"].as_str().map(ToOwned::to_owned),
        seeder_challenge,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub node_pubkey: String,
    pub region: String,
    pub storage_budget_bytes: u64,
    pub used_bytes: u64,
    pub max_upload_bps: u64,
    pub listen_port: u16,
    #[serde(default)]
    pub edge_port: u16,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_account: Option<String>,
    pub seeding: Vec<HeartbeatSwarmReport>,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
    /// Full-body Ed25519 signature over `heartbeat_v2_signing_message(...)`, binding `region`,
    /// `max_upload_bps`, `listen_port`, `edge_port`, and every `seeding` report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_v2_hex: Option<String>,
    /// Full-body FIPS 204 `ML-DSA-65` signature over `heartbeat_v2_signing_message(...)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_v2: Option<PqDetachedSignature>,
    /// Signature over `heartbeat_v3_signing_message(...)`: the v2 message plus `telemetry` and
    /// `workloads`, which v2 leaves out. Control planes that predate it ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_v3_hex: Option<String>,
    /// FIPS 204 `ML-DSA-65` signature over `heartbeat_v3_signing_message(...)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_v3: Option<PqDetachedSignature>,
    /// Optional self-reported host, hardware, networking, BT, and Edge CDN telemetry snapshot
    /// (a [`NodeTelemetry`], sent as the exact JSON value the v3 signature covers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<serde_json::Value>,
    /// Live per-assignment WASM workload status & custom metrics (e.g. Solana shred/slot stats).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<serde_json::Value>,
}

/// Canonical full-body heartbeat v2 signing message matching `lattice-control-plane`
/// bit-for-bit, cryptographically binding `region`, `max_upload_bps`, `listen_port`,
/// `edge_port`, and every `seeding` report.
#[allow(clippy::too_many_arguments)]
pub fn heartbeat_v2_signing_message(
    node_pubkey: &str,
    timestamp: &str,
    region: &str,
    storage_budget_bytes: u64,
    used_bytes: u64,
    max_upload_bps: u64,
    listen_port: u16,
    edge_port: u16,
    seeding: &[HeartbeatSwarmReport],
) -> String {
    let mut h = pipe_pq::Sha256Hasher::new();
    h.update(b"pipe-bt-heartbeat-v2\n");
    h.update(node_pubkey.trim().to_ascii_lowercase().as_bytes());
    h.update(b"\n");
    h.update(timestamp.as_bytes());
    h.update(b"\n");
    h.update(region.as_bytes());
    h.update(b"\n");
    h.update(storage_budget_bytes.to_string().as_bytes());
    h.update(b"\n");
    h.update(used_bytes.to_string().as_bytes());
    h.update(b"\n");
    h.update(max_upload_bps.to_string().as_bytes());
    h.update(b"\n");
    h.update(listen_port.to_string().as_bytes());
    h.update(b"\n");
    h.update(edge_port.to_string().as_bytes());
    h.update(b"\n");
    h.update(seeding.len().to_string().as_bytes());
    h.update(b"\n");
    for s in seeding {
        h.update(s.infohash_v2.trim().to_ascii_lowercase().as_bytes());
        h.update(if s.complete { b":1:" } else { b":0:" });
        h.update(s.bytes_verified.to_string().as_bytes());
        h.update(b":");
        h.update(s.bytes_uploaded_delta.to_string().as_bytes());
        h.update(b"\n");
    }
    format!("pipe-bt-heartbeat-v2\n{}", hex::encode(h.finalize()))
}

/// Largest `custom_metrics` a control plane stores (it stores `{}` in place of more).
const MAX_WORKLOAD_METRICS_BYTES: usize = 8192;
/// Most characters of a workload's `last_error` a control plane stores.
const MAX_WORKLOAD_ERROR_CHARS: usize = 256;

/// A WASM workload's status report as a heartbeat carries it: without what a control plane
/// would drop anyway (metrics past 8 KiB, error text past 256 characters), so eight reports stay
/// well inside the heartbeat's body limit however long the runtime's error text is.
fn heartbeat_workload_report(mut report: serde_json::Value) -> serde_json::Value {
    if let Some(fields) = report.as_object_mut() {
        let metrics_too_big = fields.get("custom_metrics").is_some_and(|m| {
            serde_json::to_vec(m).map_or(true, |b| b.len() > MAX_WORKLOAD_METRICS_BYTES)
        });
        if metrics_too_big {
            fields.insert("custom_metrics".into(), serde_json::json!({}));
        }
        if let Some(serde_json::Value::String(err)) = fields.get_mut("last_error") {
            if err.chars().count() > MAX_WORKLOAD_ERROR_CHARS {
                *err = err.chars().take(MAX_WORKLOAD_ERROR_CHARS).collect();
            }
        }
    }
    report
}

/// JSON text in the canonical form signed messages hash, matching `lattice-control-plane`
/// bit-for-bit: object keys in byte order, no whitespace, strings escaped as `serde_json` writes
/// them, and every number written from its value (integers in decimal, other numbers with Rust's
/// shortest round-trip `f64` formatting). Numbers are re-formatted because this crate keeps
/// number text as received (`arbitrary_precision`) while a reader may not: `1.50` and `1.5` are
/// one value and must hash alike.
pub fn canonical_signing_json(v: &serde_json::Value) -> String {
    fn write(v: &serde_json::Value, out: &mut String) {
        use serde_json::Value;
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    out.push_str(&u.to_string());
                } else if let Some(i) = n.as_i64() {
                    out.push_str(&i.to_string());
                } else {
                    out.push_str(&n.as_f64().unwrap_or(f64::NAN).to_string());
                }
            }
            Value::String(text) => {
                out.push_str(&serde_json::to_string(text).unwrap_or_default());
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                for (i, key) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).unwrap_or_default());
                    out.push(':');
                    write(&map[key], out);
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out
}

/// Canonical heartbeat v3 signing message, matching `lattice-control-plane` bit-for-bit: the
/// v2 message (every field but the self-reported extras) plus `telemetry` (`null` when absent)
/// and the `workloads` array, so neither can be swapped under a node's signature.
pub fn heartbeat_v3_signing_message(
    v2_message: &str,
    telemetry: Option<&serde_json::Value>,
    workloads: &[serde_json::Value],
) -> String {
    let mut h = pipe_pq::Sha256Hasher::new();
    h.update(b"pipe-bt-heartbeat-v3\n");
    h.update(v2_message.as_bytes());
    h.update(b"\n");
    h.update(canonical_signing_json(telemetry.unwrap_or(&serde_json::Value::Null)).as_bytes());
    h.update(b"\n");
    h.update(b"[");
    for (i, w) in workloads.iter().enumerate() {
        if i > 0 {
            h.update(b",");
        }
        h.update(canonical_signing_json(w).as_bytes());
    }
    h.update(b"]");
    format!("pipe-bt-heartbeat-v3\n{}", hex::encode(h.finalize()))
}

/// Freshness ordering key for deduplicating multiple catalog rows that share a `(ns, name, tag)`
/// tuple: prefer the highest signed BEP-44 sequence number, breaking ties by newest witness timestamp.
fn catalog_entry_freshness_key(e: &SwarmCatalogEntry) -> (i64, i64) {
    let seq = e.bep44_record.as_ref().map_or(0, |r| r.seq);
    let signed_at = e
        .witnesses
        .iter()
        .filter_map(|w| {
            chrono::DateTime::parse_from_rfc3339(&w.signed_at)
                .ok()
                .map(|dt| dt.timestamp())
        })
        .max()
        .unwrap_or(0);
    (seq, signed_at)
}

fn keep_fresher_entry(slot: &mut Option<SwarmCatalogEntry>, candidate: SwarmCatalogEntry) {
    let take = match slot {
        None => true,
        Some(cur) => catalog_entry_freshness_key(&candidate) > catalog_entry_freshness_key(cur),
    };
    if take {
        *slot = Some(candidate);
    }
}

/// Unauthenticated public client for `api.pipedev.network/v1/models/swarm`.
#[derive(Clone)]
pub struct CatalogClient {
    base_url: String,
    http: Client,
    public_http: Client,
    ipv4_http: Option<Client>,
    public_ipv4_http: Option<Client>,
    /// Canonical directories explicitly opened via local `fetch_catalog_jsonl` mirrors.
    /// `file://` artifact fetches are strictly confined inside these directories.
    allowed_local_mirror_dirs: std::sync::Arc<std::sync::Mutex<Vec<std::path::PathBuf>>>,
}

impl CatalogClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        pipe_pq::tls::install_default();
        // SECURITY: Disable automatic redirects AND ambient HTTP_PROXY/HTTPS_PROXY on all clients
        // so proxy injection, cross-origin 30x redirects, or DNS rebinding cannot bypass SSRF
        // checks or forward `X-Pipe-Swarm-Lease` / `PAYMENT-SIGNATURE` headers.
        let ua = format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION"));
        let http = Client::builder()
            .user_agent(&ua)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .dns_resolver(std::sync::Arc::new(
                crate::webseed::LoopbackOrPublicDnsResolver,
            ))
            .build()?;
        let public_http = Client::builder()
            .user_agent(&ua)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .dns_resolver(std::sync::Arc::new(crate::webseed::PublicDnsResolver))
            .build()?;
        // Dedicated IPv4-bound clients for seeder heartbeats so dual-stack hosts listening on
        // IPv4 `0.0.0.0:<port>` send heartbeats from their reachable IPv4 address (matching
        // Lattice's BEP-52 active seeder verifier) while preserving strict DNS SSRF pinning.
        let ipv4_http = Client::builder()
            .user_agent(&ua)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .dns_resolver(std::sync::Arc::new(
                crate::webseed::LoopbackOrPublicDnsResolver,
            ))
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            .build()
            .ok();
        let public_ipv4_http = Client::builder()
            .user_agent(&ua)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .dns_resolver(std::sync::Arc::new(crate::webseed::PublicDnsResolver))
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            .build()
            .ok();
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            http,
            public_http,
            ipv4_http,
            public_ipv4_http,
            allowed_local_mirror_dirs: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn validated_api_url_and_loopback(
        &self,
        path: &str,
        label: &str,
    ) -> Result<(reqwest::Url, bool)> {
        let url = format!("{}{}", self.base_url, path);
        let parsed = reqwest::Url::parse(&url)
            .map_err(|e| BtError::Other(format!("invalid {label} URL '{url}': {e}")))?;
        let host_clean = parsed
            .host_str()
            .map(|h| h.trim_matches(|c| c == '[' || c == ']'))
            .unwrap_or("");
        let allow_loopback = matches!(
            host_clean.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        );
        // Validate scheme, internal hostnames, and IP literals (because `hyper-util` bypasses
        // custom `dns_resolver` hooks for IP literals such as `https://169.254.169.254` or
        // `https://10.0.0.1`).
        let validated = crate::webseed::validate_webseed_url(&url, allow_loopback)
            .map_err(|e| BtError::Other(format!("refusing {label} URL '{url}': {e}")))?;
        Ok((validated, allow_loopback))
    }

    fn validated_api_client_and_url(
        &self,
        path: &str,
        label: &str,
    ) -> Result<(&Client, reqwest::Url)> {
        let (validated, allow_loopback) = self.validated_api_url_and_loopback(path, label)?;
        let client = if allow_loopback {
            &self.http
        } else {
            &self.public_http
        };
        Ok((client, validated))
    }

    /// Fetch the control plane's live Ed25519 + FIPS 204 `ML-DSA-65` witness keys from
    /// `GET /v1/models/swarm/witness-keys` over PQ TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD).
    pub async fn fetch_trusted_witness_key_set(&self) -> Result<TrustedWitnessKeySet> {
        let (client, parsed) =
            self.validated_api_client_and_url("/v1/models/swarm/witness-keys", "witness-keys")?;
        let resp = client.get(parsed).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "witness-keys endpoint returned HTTP {}",
                resp.status()
            )));
        }
        let bytes = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        let body: WitnessKeysResponse = serde_json::from_slice(&bytes)?;
        if body.witnesses.len() > crate::manifest::MAX_WITNESS_KEYSET_KEYS {
            return Err(BtError::Witness(format!(
                "witness-keys endpoint returned too many keys ({}, max {})",
                body.witnesses.len(),
                crate::manifest::MAX_WITNESS_KEYSET_KEYS
            )));
        }
        let mut ed25519_pubkeys = Vec::new();
        let mut pq_pubkey_sha256 = Vec::new();
        for w in body.witnesses {
            ed25519_pubkeys.push(w.public_key_hex);
            if let Some(pq) = w.pq_pubkey_sha256 {
                pq_pubkey_sha256.push(pq);
            }
        }
        // Also collect any unpaired ML-DSA-65 pins published directly inside the signed
        // `keyset.pq_pubkey_sha256` array (e.g. during PQ-only key rotation where `pq_pubkey_sha256`
        // has more entries than `witnesses`).
        if let Some(extra_pqs) = body
            .keyset
            .get("pq_pubkey_sha256")
            .and_then(|v| v.as_array())
        {
            for val in extra_pqs {
                if pq_pubkey_sha256.len() >= crate::manifest::MAX_WITNESS_KEYSET_KEYS {
                    break;
                }
                if let Some(pq) = val.as_str() {
                    let clean = pq.trim().to_ascii_lowercase();
                    if clean.len() == 64
                        && clean.bytes().all(|b| b.is_ascii_hexdigit())
                        && !pq_pubkey_sha256
                            .iter()
                            .any(|e| e.eq_ignore_ascii_case(&clean))
                    {
                        pq_pubkey_sha256.push(clean);
                    }
                }
            }
        }
        let ks = TrustedWitnessKeySet::new(ed25519_pubkeys, pq_pubkey_sha256)
            .with_endorsement_json(&body.keyset)
            .sanitized();
        if ks.is_empty() {
            return Err(BtError::Witness(
                "witness-keys endpoint returned no valid Ed25519 witness keys".into(),
            ));
        }
        if ks.pq_pins_exhausted {
            return Err(BtError::Witness(
                "witness-keys endpoint returned only revoked or malformed ML-DSA-65 pins".into(),
            ));
        }
        Ok(ks)
    }

    /// Resolve the active [`TrustedWitnessKeySet`] in zero-ceremony JWKS mode:
    /// 1. If the operator explicitly supplied `--witness-key` / `PIPE_BT_WITNESS_KEYS` (or
    ///    optional compiled-in pins), honor those exact pins without network lookup.
    /// 2. Otherwise fetch live Ed25519 + `ML-DSA-65` keys from `GET /v1/models/swarm/witness-keys`
    ///    over HTTPS PQ TLS 1.3 and persist them to `<cache_dir>/trusted-witness-keys.json` (`0600`).
    /// 3. If the API is unreachable, fall back to the previously HTTPS-synced local disk cache
    ///    so static mirrors and DHT failover remain cryptographically verified.
    pub async fn resolve_trusted_witness_keys(
        &self,
        explicit_extra: &[String],
        cache_dir: Option<&Path>,
    ) -> TrustedWitnessKeySet {
        // If explicit Ed25519 pins (`--witness-key` / `PIPE_BT_WITNESS_KEYS` / compiled-in) were
        // configured, honor them strictly without network JWKS fallback or grafting unrelated
        // cached origin PQ pins (failing closed if revocation/typo emptied the surviving list).
        if crate::manifest::has_explicit_ed25519_witness_pins(explicit_extra) {
            return TrustedWitnessKeySet::explicit(explicit_extra);
        }
        let fallback_baseline = cache_dir
            .map(|dir| TrustedWitnessKeySet::load_cached(dir, &self.base_url))
            .unwrap_or_else(crate::manifest::witness_trust_anchors);
        let mut resolved = if let Ok(live) = self.fetch_trusted_witness_key_set().await {
            if let Some(effective) = live.accept_live_refresh(&fallback_baseline) {
                let cache_rejected = match cache_dir {
                    Some(dir) => matches!(
                        effective.save_cached(dir, &self.base_url),
                        Err(BtError::Witness(_))
                    ),
                    None => false,
                };
                if cache_rejected {
                    fallback_baseline
                } else {
                    effective
                }
            } else {
                fallback_baseline
            }
        } else {
            fallback_baseline
        };
        // If explicit PQ witness pins (`PIPE_BT_PQ_WITNESS_KEYS` / compiled-in) were configured,
        // they ALWAYS override live/cached PQ fingerprints (and fail closed if revoked/malformed).
        if crate::manifest::has_explicit_pq_witness_pins() {
            resolved.pq_pubkey_sha256 = crate::manifest::trusted_pq_witness_sha256();
            resolved.pq_pins_exhausted = resolved.pq_pubkey_sha256.is_empty();
            resolved = resolved.sanitized();
        }
        resolved
    }

    /// Fetch public swarm catalog entries from `GET /v1/models/swarm`.
    pub async fn list_swarm(&self, query: Option<&str>, limit: u32) -> Result<SwarmCatalogPage> {
        self.list_swarm_page(query, limit, None).await
    }

    /// Fetch a single page of public swarm catalog entries from `GET /v1/models/swarm`.
    pub async fn list_swarm_page(
        &self,
        query: Option<&str>,
        limit: u32,
        after: Option<&str>,
    ) -> Result<SwarmCatalogPage> {
        let mut path = format!("/v1/models/swarm?limit={limit}");
        if let Some(q) = query.filter(|s| !s.is_empty()) {
            path.push_str("&q=");
            path.push_str(&url_encode_query(q));
        }
        if let Some(cursor) = after.filter(|s| !s.is_empty()) {
            path.push_str("&after=");
            path.push_str(&url_encode_query(cursor));
        }
        let (client, parsed) = self.validated_api_client_and_url(&path, "swarm catalog")?;
        let resp = client.get(parsed.clone()).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "swarm catalog request failed ({}): {parsed}",
                resp.status()
            )));
        }
        let body = read_bounded_response(resp, MAX_CATALOG_BODY_BYTES).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Paginate through the entire public swarm catalog (up to 50 pages / 10,000 entries),
    /// falling back across static `catalog.jsonl` mirrors if the primary API is unreachable.
    /// Returns `(entries, is_complete_catalog)` so callers only perform remote delisting detection
    /// when a complete catalog snapshot was fetched without truncation.
    pub async fn list_all_swarm_with_mirrors(
        &self,
        query: Option<&str>,
        mirrors: &[String],
    ) -> Result<(Vec<SwarmCatalogEntry>, bool)> {
        const PAGE_LIMIT: u32 = 200;
        const MAX_PAGES: usize = 50;
        const MAX_TOTAL_CATALOG_ENTRIES: usize = 10_000;
        let mut all = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut cursor: Option<String> = None;
        let mut first_err: Option<BtError> = None;
        let mut complete = true;

        for page_idx in 0..MAX_PAGES {
            match self
                .list_swarm_page(query, PAGE_LIMIT, cursor.as_deref())
                .await
            {
                Ok(page) => {
                    let mut hit_entry_cap = false;
                    for item in page.items {
                        if seen.insert(item.infohash_v2.clone()) {
                            if all.len() >= MAX_TOTAL_CATALOG_ENTRIES {
                                hit_entry_cap = true;
                                complete = false;
                                break;
                            }
                            all.push(item);
                        }
                    }
                    if hit_entry_cap {
                        return Ok((all, false));
                    }
                    match page.next_cursor {
                        Some(next)
                            if !next.is_empty() && cursor.as_deref() != Some(next.as_str()) =>
                        {
                            cursor = Some(next);
                            if page_idx + 1 == MAX_PAGES {
                                complete = false;
                            }
                        }
                        _ => return Ok((all, complete)),
                    }
                }
                Err(e) => {
                    if page_idx == 0 {
                        first_err = Some(e);
                        break;
                    }
                    // Partial pagination succeeded before transient error: return what we have
                    // marked incomplete so callers do not falsely delist entries on later pages.
                    return Ok((all, false));
                }
            }
        }
        if !all.is_empty() {
            return Ok((all, complete));
        }

        // Primary API failed on page 0 -> try static catalog.jsonl mirrors
        let primary_err = first_err
            .unwrap_or_else(|| BtError::Other("primary swarm catalog request failed".into()));
        let q_lower = query.unwrap_or("").trim().to_ascii_lowercase();
        for mirror in mirrors {
            if let Ok(entries) = self.fetch_catalog_jsonl(mirror).await {
                let filtered: Vec<SwarmCatalogEntry> = entries
                    .into_iter()
                    .filter(|e| {
                        q_lower.is_empty()
                            || format!("{}/{} {}", e.namespace, e.name, e.torrent_name)
                                .to_ascii_lowercase()
                                .contains(&q_lower)
                    })
                    .collect();
                // SECURITY: Never mark a static failover mirror as `complete_catalog = true`;
                // a stale or truncated mirror must never trigger `--sync-delistings` wipes or
                // automatic rebalance evictions of healthy local archives.
                return Ok((filtered, false));
            }
        }
        Err(primary_err)
    }

    /// Fetch public swarm catalog entries from `GET /v1/models/swarm`, falling back across
    /// static `catalog.jsonl` mirrors (HTTP/HTTPS or local file path) if the primary API is down.
    pub async fn list_swarm_with_mirrors(
        &self,
        query: Option<&str>,
        limit: u32,
        mirrors: &[String],
    ) -> Result<SwarmCatalogPage> {
        match self.list_swarm(query, limit).await {
            Ok(page) => Ok(page),
            Err(primary_err) => {
                for mirror in mirrors {
                    if let Ok(entries) = self.fetch_catalog_jsonl(mirror).await {
                        let q_lower = query.unwrap_or("").trim().to_ascii_lowercase();
                        let filtered: Vec<SwarmCatalogEntry> = entries
                            .into_iter()
                            .filter(|e| {
                                q_lower.is_empty()
                                    || format!("{}/{} {}", e.namespace, e.name, e.torrent_name)
                                        .to_ascii_lowercase()
                                        .contains(&q_lower)
                            })
                            .take(limit as usize)
                            .collect();
                        return Ok(SwarmCatalogPage {
                            items: filtered,
                            next_cursor: None,
                        });
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// Fetch and parse a static newline-delimited `catalog.jsonl` mirror from an HTTP(S) URL or local path.
    /// Rewrites relative `torrent_url` / `manifest_url` entries against the mirror's base URL or directory
    /// so offline/failover mirrors work even when the primary Pipe API is down.
    pub async fn fetch_catalog_jsonl(&self, url_or_path: &str) -> Result<Vec<SwarmCatalogEntry>> {
        let trimmed = url_or_path.trim();
        let (body, mirror_http_base, mirror_local_dir) = if trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
        {
            let raw = self
                .get_validated_artifact(trimmed, MAX_CATALOG_BODY_BYTES, "catalog mirror")
                .await?;
            let text = String::from_utf8(raw)
                .map_err(|_| BtError::Other("catalog mirror was not valid UTF-8".into()))?;
            let parsed = reqwest::Url::parse(trimmed).ok();
            (text, parsed, None)
        } else {
            let path = std::path::Path::new(trimmed.strip_prefix("file://").unwrap_or(trimmed))
                .to_path_buf();
            let path_bg = path.clone();
            let (raw, dir) = tokio::task::spawn_blocking(move || -> Result<_> {
                let raw = crate::storage::read_regular_file_bounded_nofollow(
                    &path_bg,
                    MAX_CATALOG_BODY_BYTES,
                    "catalog mirror",
                )?;
                let parent_dir = path_bg
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let dir = std::fs::canonicalize(parent_dir).ok();
                Ok((raw, dir))
            })
            .await
            .map_err(|e| BtError::Other(format!("catalog mirror read task failed: {e}")))??;
            let text = String::from_utf8(raw)
                .map_err(|_| BtError::Other("local catalog mirror was not valid UTF-8".into()))?;
            if let Some(ref canon_dir) = dir {
                let mut allowed = self
                    .allowed_local_mirror_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !allowed.contains(canon_dir) {
                    if allowed.len() >= 32 {
                        allowed.remove(0);
                    }
                    allowed.push(canon_dir.clone());
                }
            }
            (text, None, dir)
        };
        let mut entries = parse_catalog_jsonl(&body)?;
        for entry in &mut entries {
            rewrite_mirror_artifact_url(
                &mut entry.torrent_url,
                mirror_http_base.as_ref(),
                mirror_local_dir.as_deref(),
            );
            rewrite_mirror_artifact_url(
                &mut entry.manifest_url,
                mirror_http_base.as_ref(),
                mirror_local_dir.as_deref(),
            );
        }
        Ok(entries)
    }

    /// Fetch global public swarm statistics (`GET /v1/models/swarm/stats`).
    pub async fn fetch_stats(&self) -> Result<SwarmNetworkStats> {
        let (client, parsed) =
            self.validated_api_client_and_url("/v1/models/swarm/stats", "swarm stats")?;
        let resp = client.get(parsed.clone()).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "swarm stats request failed ({}): {parsed}",
                resp.status()
            )));
        }
        let body = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Fetch the measured download ETA & acceleration cost estimate
    /// (`GET /v1/models/swarm/estimate?infohash_v2=...`).
    pub async fn fetch_download_estimate(&self, infohash_v2: &str) -> Result<serde_json::Value> {
        let ih2 = infohash_v2.trim().to_ascii_lowercase();
        let path = format!("/v1/models/swarm/estimate?infohash_v2={ih2}");
        let (client, parsed) = self.validated_api_client_and_url(&path, "download estimate")?;
        let resp = client.get(parsed.clone()).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "download estimate request failed ({}): {parsed}",
                resp.status()
            )));
        }
        let body = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Emit a best-effort, anonymous, opt-outable Day-1 pull telemetry report
    /// (`POST /v1/models/swarm/telemetry/pull`). Uses a 2-second timeout and never fails the pull.
    pub async fn send_pull_telemetry(&self, report: &PullTelemetryReport) {
        let Ok((client, parsed)) =
            self.validated_api_client_and_url("/v1/models/swarm/telemetry/pull", "pull telemetry")
        else {
            return;
        };
        let _ = client
            .post(parsed)
            .timeout(Duration::from_secs(2))
            .json(report)
            .send()
            .await;
    }

    /// Fetch the public seeder leaderboard (`GET /v1/models/swarm/leaderboard`).
    pub async fn fetch_leaderboard(
        &self,
        limit: u32,
        linked_only: bool,
    ) -> Result<LeaderboardPage> {
        let path = format!("/v1/models/swarm/leaderboard?limit={limit}&linked_only={linked_only}");
        let (client, parsed) = self.validated_api_client_and_url(&path, "swarm leaderboard")?;
        let resp = client.get(parsed.clone()).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "swarm leaderboard request failed ({}): {parsed}",
                resp.status()
            )));
        }
        let body = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Look up a specific public model (`namespace/name` and optional tag), with static mirror fallback.
    /// When `tag` is `None`, prefers `"latest"` and falls back to `"main"` (for HF-indexed repos).
    pub async fn resolve_model_with_mirrors(
        &self,
        namespace: &str,
        name: &str,
        tag: Option<&str>,
        mirrors: &[String],
    ) -> Result<Option<SwarmCatalogEntry>> {
        match self.resolve_model(namespace, name, tag).await {
            Ok(found) => Ok(found),
            Err(primary_err) => {
                let mut any_mirror_ok = false;
                for mirror in mirrors {
                    if let Ok(entries) = self.fetch_catalog_jsonl(mirror).await {
                        any_mirror_ok = true;
                        let matches: Vec<SwarmCatalogEntry> = entries
                            .into_iter()
                            .filter(|e| {
                                e.namespace.eq_ignore_ascii_case(namespace)
                                    && e.name.eq_ignore_ascii_case(name)
                            })
                            .collect();
                        let found = if let Some(wanted_tag) = tag {
                            matches
                                .into_iter()
                                .filter(|e| e.matches_tag(wanted_tag))
                                .max_by_key(catalog_entry_freshness_key)
                                .map(|e| e.with_resolved_tag(wanted_tag))
                        } else {
                            matches
                                .iter()
                                .filter(|e| e.matches_tag("latest"))
                                .max_by_key(|e| catalog_entry_freshness_key(e))
                                .cloned()
                                .map(|e| e.with_resolved_tag("latest"))
                                .or_else(|| {
                                    matches
                                        .iter()
                                        .filter(|e| e.matches_tag("main"))
                                        .max_by_key(|e| catalog_entry_freshness_key(e))
                                        .cloned()
                                        .map(|e| e.with_resolved_tag("main"))
                                })
                        };
                        if found.is_some() {
                            return Ok(found);
                        }
                    }
                }
                if any_mirror_ok {
                    Ok(None)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    /// Look up a specific public model (`namespace/name` and optional tag), paginating across
    /// `next_cursor` so exact matches beyond page 1 are never missed and always choosing the
    /// freshest entry (by BEP-44 `seq`, then latest witness `signed_at`) when multiple active
    /// archives share the same tag.
    /// When `tag` is `None`, prefers `"latest"` and falls back to `"main"` (for HF-indexed repos).
    pub async fn resolve_model(
        &self,
        namespace: &str,
        name: &str,
        tag: Option<&str>,
    ) -> Result<Option<SwarmCatalogEntry>> {
        const MAX_RESOLVE_PAGES: usize = 20;
        let q = format!("{namespace}/{name}");
        let mut cursor: Option<String> = None;
        let mut best_exact: Option<SwarmCatalogEntry> = None;
        let mut fallback_main: Option<SwarmCatalogEntry> = None;
        for _ in 0..MAX_RESOLVE_PAGES {
            let page = self
                .list_swarm_page(Some(&q), 100, cursor.as_deref())
                .await?;
            for entry in page.items {
                if !entry.namespace.eq_ignore_ascii_case(namespace)
                    || !entry.name.eq_ignore_ascii_case(name)
                {
                    continue;
                }
                if let Some(wanted_tag) = tag {
                    if entry.matches_tag(wanted_tag) {
                        keep_fresher_entry(&mut best_exact, entry.with_resolved_tag(wanted_tag));
                    }
                } else if entry.matches_tag("latest") {
                    keep_fresher_entry(&mut best_exact, entry.with_resolved_tag("latest"));
                } else if entry.matches_tag("main") {
                    keep_fresher_entry(&mut fallback_main, entry.with_resolved_tag("main"));
                }
            }
            match page.next_cursor {
                Some(next) if !next.is_empty() && cursor.as_deref() != Some(next.as_str()) => {
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(if tag.is_some() {
            best_exact
        } else {
            best_exact.or(fallback_main)
        })
    }

    /// Look up a public model (`namespace/name`) by tag, revision commit SHA, or `infohash_v2`
    /// across ALL tags for that model (so non-default tags like `q4_k_m` resolve cleanly when a
    /// client follows up with `/resolve/{revision}/{file}` after reading `/api/models/...`),
    /// selecting the freshest matching entry when multiple active rows exist.
    pub async fn resolve_model_by_ref(
        &self,
        namespace: &str,
        name: &str,
        reference: &str,
    ) -> Result<Option<SwarmCatalogEntry>> {
        const MAX_RESOLVE_PAGES: usize = 20;
        let wanted = reference.trim();
        if wanted.is_empty() {
            return self.resolve_model(namespace, name, None).await;
        }
        let q = format!("{namespace}/{name}");
        let mut cursor: Option<String> = None;
        let mut best_tag: Option<SwarmCatalogEntry> = None;
        let mut fallback_rev: Option<SwarmCatalogEntry> = None;
        for _ in 0..MAX_RESOLVE_PAGES {
            let page = self
                .list_swarm_page(Some(&q), 100, cursor.as_deref())
                .await?;
            for entry in page.items {
                if !entry.namespace.eq_ignore_ascii_case(namespace)
                    || !entry.name.eq_ignore_ascii_case(name)
                {
                    continue;
                }
                if entry.matches_tag(wanted) {
                    keep_fresher_entry(&mut best_tag, entry.with_resolved_tag(wanted));
                } else if entry.revision.eq_ignore_ascii_case(wanted)
                    || entry.infohash_v2.eq_ignore_ascii_case(wanted)
                {
                    keep_fresher_entry(&mut fallback_rev, entry);
                }
            }
            match page.next_cursor {
                Some(next) if !next.is_empty() && cursor.as_deref() != Some(next.as_str()) => {
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(best_tag.or(fallback_rev))
    }

    /// Fetch public WebSeed pricing, tier limits, x402, and LovePIPE availability (`GET /v1/models/swarm/pricing`).
    pub async fn fetch_pricing(&self) -> Result<serde_json::Value> {
        let (client, parsed) =
            self.validated_api_client_and_url("/v1/models/swarm/pricing", "swarm pricing")?;
        let resp = client.get(parsed.clone()).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "swarm pricing request failed ({}): {parsed}",
                resp.status()
            )));
        }
        let body = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Request a free `pipe_boost` (LovePIPE 5x WebSeed + 50% Turbo discount) lease via either
    /// Pipe Bearer auth or an anonymous Ed25519 + ML-DSA-65 Solana wallet-signed proof.
    pub async fn request_pipe_boost_lease(
        &self,
        bearer_token: Option<&str>,
        wallet_key: Option<&SigningKey>,
    ) -> Result<SwarmLeaseResponse> {
        self.request_pipe_boost_lease_with_mesh(bearer_token, wallet_key, None)
            .await
    }

    /// Same as [`Self::request_pipe_boost_lease`], signing domain-bound `pipe-bt-boost-v2`
    /// (`mesh_id` + `mode`) when `mesh_id` is supplied, falling back to `pipe-bt-boost-v1`
    /// otherwise.
    pub async fn request_pipe_boost_lease_with_mesh(
        &self,
        bearer_token: Option<&str>,
        wallet_key: Option<&SigningKey>,
        mesh_id: Option<&str>,
    ) -> Result<SwarmLeaseResponse> {
        let (client, parsed_url) =
            self.validated_api_client_and_url("/v1/models/swarm/leases", "PIPE boost lease")?;
        let body = if let Some(key) = wallet_key {
            let (wallet_hex, ts, sig, pq_sig) =
                build_wallet_ownership_proof(key, "pipe_boost", mesh_id)?;
            let mut b = serde_json::json!({
                "mode": "pipe_boost",
                "wallet": wallet_hex,
                "timestamp": ts,
                "signature_hex": sig,
            });
            if let Some(pq) = pq_sig {
                b["pq_signature"] = serde_json::json!(pq);
            }
            b
        } else {
            serde_json::json!({ "mode": "pipe_boost" })
        };
        let mut req = client.post(parsed_url).json(&body);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let raw = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        if !status.is_success() {
            return Err(BtError::Other(format!(
                "PIPE boost lease failed ({status}): {}",
                one_line_error_body(&raw)
            )));
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Request a Paid USDC Turbo byte-pack lease (`POST /v1/models/swarm/leases`) via either
    /// logged-in Pipe USDC credit (0 ms) or anonymous x402 v2 USDC payment.
    /// When `wallet_key` is provided, a fresh Ed25519 + ML-DSA-65 ownership proof is signed so
    /// anonymous LovePIPE wallets qualify for the 50% Turbo discount without spoofing.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_turbo_lease(
        &self,
        requested_bytes: u64,
        idempotency_key: &str,
        bearer_token: Option<&str>,
        wallet: Option<&str>,
        wallet_key: Option<&SigningKey>,
        payment_signature: Option<&str>,
        max_price_atoms: Option<u64>,
    ) -> Result<SwarmLeaseOutcome> {
        self.request_turbo_lease_with_mesh(
            requested_bytes,
            idempotency_key,
            bearer_token,
            wallet,
            wallet_key,
            payment_signature,
            max_price_atoms,
            None,
        )
        .await
    }

    /// Same as [`Self::request_turbo_lease`], signing domain-bound `pipe-bt-boost-v2`
    /// (`mesh_id` + `mode`) when `mesh_id` is supplied, falling back to `pipe-bt-boost-v1`
    /// otherwise.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_turbo_lease_with_mesh(
        &self,
        requested_bytes: u64,
        idempotency_key: &str,
        bearer_token: Option<&str>,
        wallet: Option<&str>,
        wallet_key: Option<&SigningKey>,
        payment_signature: Option<&str>,
        max_price_atoms: Option<u64>,
        mesh_id: Option<&str>,
    ) -> Result<SwarmLeaseOutcome> {
        let (client, parsed_url) =
            self.validated_api_client_and_url("/v1/models/swarm/leases", "Turbo lease")?;
        let mut body = serde_json::json!({
            "mode": "turbo",
            "requested_bytes": requested_bytes,
        });
        if let Some(cap) = max_price_atoms {
            body["max_price_atoms"] = serde_json::json!(cap);
        }
        if let Some(key) = wallet_key {
            let (wallet_hex, ts, sig, pq_sig) =
                build_wallet_ownership_proof(key, "turbo", mesh_id)?;
            body["wallet"] = serde_json::json!(wallet_hex);
            body["timestamp"] = serde_json::json!(ts);
            body["signature_hex"] = serde_json::json!(sig);
            if let Some(pq) = pq_sig {
                body["pq_signature"] = serde_json::json!(pq);
            }
        } else if let Some(w) = wallet {
            body["wallet"] = serde_json::json!(w);
        }
        let mut req = client
            .post(parsed_url)
            .header("idempotency-key", idempotency_key)
            .json(&body);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        if let Some(sig) = payment_signature {
            req = req.header("payment-signature", sig);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let mut pr_headers = resp.headers().get_all("payment-required").iter();
        let payment_required_header = match (pr_headers.next(), pr_headers.next()) {
            (Some(_), Some(_)) => {
                return Err(BtError::Other(
                    "x402 response contained duplicate PAYMENT-REQUIRED headers".into(),
                ));
            }
            (Some(v), None) => Some(
                v.to_str()
                    .map_err(|_| {
                        BtError::Other("x402 PAYMENT-REQUIRED header is not valid UTF-8".into())
                    })?
                    .to_owned(),
            ),
            (None, _) => None,
        };
        let raw = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        if status == reqwest::StatusCode::PAYMENT_REQUIRED {
            let body_present = !raw.iter().all(|b| b.is_ascii_whitespace());
            let body: serde_json::Value = if body_present {
                serde_json::from_slice(&raw).map_err(|e| {
                    BtError::Other(format!("x402 402 response body is not valid JSON: {e}"))
                })?
            } else {
                serde_json::json!({})
            };
            // Lattice Step-2 rejects malformed/failed `PAYMENT-SIGNATURE` submissions with HTTP
            // 402 `{"code":"invalid_payment","message":...}` and NO `PAYMENT-REQUIRED` header or
            // x402 invoice fields. Surface that as an error instead of misclassifying it as a
            // fresh Step-1 payment quote.
            let is_invoice = payment_required_header.is_some()
                || body.get("accepts").is_some()
                || body.get("x402Version").is_some();
            if !is_invoice && (payment_signature.is_some() || body_present) {
                return Err(BtError::Other(format!(
                    "Turbo lease payment rejected (402): {}",
                    one_line_error_body(&raw)
                )));
            }
            if let Some(cap) = max_price_atoms {
                verify_x402_invoice_within_cap(
                    body_present,
                    &body,
                    payment_required_header.as_deref(),
                    cap,
                )?;
            }
            return Ok(SwarmLeaseOutcome::PaymentRequired {
                payment_required_header,
                body,
            });
        }
        if status == reqwest::StatusCode::ACCEPTED {
            let body: serde_json::Value =
                serde_json::from_slice(&raw).unwrap_or(serde_json::json!({}));
            return Ok(SwarmLeaseOutcome::Pending { body });
        }
        if !status.is_success() {
            return Err(BtError::Other(format!(
                "Turbo lease request failed ({status}): {}",
                one_line_error_body(&raw)
            )));
        }
        let issued: SwarmLeaseResponse = serde_json::from_slice(&raw)?;
        if let Some(cap) = max_price_atoms {
            if issued.price_atoms > cap {
                return Err(BtError::Other(format!(
                    "Turbo lease price ({} USDC atoms) exceeded --max-spend cap ({cap} USDC atoms)",
                    issued.price_atoms
                )));
            }
        }
        Ok(SwarmLeaseOutcome::Issued(issued))
    }

    /// Inspect live status & remaining bytes for a stored `X-Pipe-Swarm-Lease` token.
    pub async fn fetch_current_lease(&self, lease_token: &str) -> Result<serde_json::Value> {
        let (client, parsed_url) =
            self.validated_api_client_and_url("/v1/models/swarm/leases/current", "lease status")?;
        let resp = client
            .get(parsed_url)
            .header(crate::webseed::SWARM_LEASE_HEADER, lease_token)
            .send()
            .await?;
        let status = resp.status();
        let raw = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        if !status.is_success() {
            return Err(BtError::Other(format!(
                "lease status check failed ({status}): {}",
                one_line_error_body(&raw)
            )));
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Fetch the API server's advertised Ed25519 witness public keys (`GET /v1/models/swarm/witness-keys`)
    /// over HTTPS PQ TLS 1.3 (or loopback HTTP in tests) with `PublicDnsResolver` SSRF protection.
    pub async fn fetch_witness_keys(&self) -> Result<Vec<WitnessKeyEntry>> {
        let (client, parsed) =
            self.validated_api_client_and_url("/v1/models/swarm/witness-keys", "witness-keys")?;
        let url = parsed.as_str().to_owned();
        let resp = client.get(parsed).send().await?;
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "witness-keys request failed ({}): {url}",
                resp.status()
            )));
        }
        let raw = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        let body: WitnessKeysResponse = serde_json::from_slice(&raw)?;
        Ok(body.witnesses)
    }

    /// Fetch a `.torrent` file from an absolute or relative URL (bounded to 16 MiB, SSRF-guarded).
    pub async fn fetch_torrent(&self, url_or_path: &str) -> Result<Vec<u8>> {
        self.get_validated_artifact(url_or_path, MAX_TORRENT_BODY_BYTES, "torrent")
            .await
    }

    /// Fetch a signed `ModelManifest` JSON from an absolute or relative URL (bounded to 4 MiB, SSRF-guarded).
    pub async fn fetch_manifest(&self, url_or_path: &str) -> Result<ModelManifest> {
        let body = self
            .get_validated_artifact(url_or_path, MAX_MANIFEST_BODY_BYTES, "manifest")
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Submit an indexed `.torrent` + `ModelManifest` to `POST /v1/models/swarm/submit`.
    pub async fn submit_indexed(
        &self,
        torrent_bytes: &[u8],
        manifest: &ModelManifest,
        bearer_token: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (client, parsed_url) =
            self.validated_api_client_and_url("/v1/models/swarm/submit", "swarm submit")?;
        let body = serde_json::json!({
            "manifest": manifest,
            "torrent_hex": hex::encode(torrent_bytes),
        });
        let mut req = client.post(parsed_url).json(&body);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let raw = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        if !status.is_success() {
            return Err(BtError::Other(format!(
                "swarm submit failed ({status}): {}",
                one_line_error_body(&raw)
            )));
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Send an Ed25519-signed seeder heartbeat to `POST /v1/models/swarm/heartbeat`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_heartbeat(
        &self,
        node_key: &SigningKey,
        region: &str,
        storage_budget_bytes: u64,
        used_bytes: u64,
        max_upload_bps: u64,
        listen_port: u16,
        linked_account: Option<String>,
        seeding: Vec<HeartbeatSwarmReport>,
    ) -> Result<()> {
        self.send_heartbeat_with_family(
            node_key,
            region,
            storage_budget_bytes,
            used_bytes,
            max_upload_bps,
            listen_port,
            linked_account,
            seeding,
            true,
        )
        .await
    }

    /// Send an Ed25519-signed seeder heartbeat, preferring IPv4 (`prefer_ipv4 = true`) when the
    /// local seeder is listening on IPv4 so Lattice's BEP-52 active verifier dials the matching
    /// address family, or using the default dual-stack/IPv6 client when bound to IPv6.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_heartbeat_with_family(
        &self,
        node_key: &SigningKey,
        region: &str,
        storage_budget_bytes: u64,
        used_bytes: u64,
        max_upload_bps: u64,
        listen_port: u16,
        linked_account: Option<String>,
        seeding: Vec<HeartbeatSwarmReport>,
        prefer_ipv4: bool,
    ) -> Result<()> {
        self.send_heartbeat_full(
            node_key,
            region,
            storage_budget_bytes,
            used_bytes,
            max_upload_bps,
            listen_port,
            0,
            linked_account,
            seeding,
            prefer_ipv4,
        )
        .await
    }

    /// Send an Ed25519-signed seeder heartbeat including the optional companion `edge_port`
    /// so Lattice's Tier-1 Edge Prober can measure RTT & verify ownership.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_heartbeat_full(
        &self,
        node_key: &SigningKey,
        region: &str,
        storage_budget_bytes: u64,
        used_bytes: u64,
        max_upload_bps: u64,
        listen_port: u16,
        edge_port: u16,
        linked_account: Option<String>,
        seeding: Vec<HeartbeatSwarmReport>,
        prefer_ipv4: bool,
    ) -> Result<()> {
        self.send_heartbeat_with_telemetry(
            node_key,
            region,
            storage_budget_bytes,
            used_bytes,
            max_upload_bps,
            listen_port,
            edge_port,
            linked_account,
            seeding,
            None,
            prefer_ipv4,
        )
        .await
    }

    /// Send an Ed25519 + ML-DSA-65 signed seeder heartbeat carrying optional self-reported
    /// host, hardware, disk, RAM, networking, BitTorrent, and Edge CDN telemetry.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_heartbeat_with_telemetry(
        &self,
        node_key: &SigningKey,
        region: &str,
        storage_budget_bytes: u64,
        used_bytes: u64,
        max_upload_bps: u64,
        listen_port: u16,
        edge_port: u16,
        linked_account: Option<String>,
        seeding: Vec<HeartbeatSwarmReport>,
        telemetry: Option<NodeTelemetry>,
        prefer_ipv4: bool,
    ) -> Result<()> {
        let _ = self
            .send_heartbeat_with_telemetry_and_workloads(
                node_key,
                region,
                storage_budget_bytes,
                used_bytes,
                max_upload_bps,
                listen_port,
                edge_port,
                linked_account,
                seeding,
                telemetry,
                Vec::new(),
                prefer_ipv4,
            )
            .await?;
        Ok(())
    }

    /// Send an Ed25519 + ML-DSA-65 signed seeder heartbeat carrying telemetry and live WASM
    /// workload status reports, returning the parts of the reply the node acts on.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_heartbeat_with_telemetry_and_workloads(
        &self,
        node_key: &SigningKey,
        region: &str,
        storage_budget_bytes: u64,
        used_bytes: u64,
        max_upload_bps: u64,
        listen_port: u16,
        edge_port: u16,
        linked_account: Option<String>,
        seeding: Vec<HeartbeatSwarmReport>,
        telemetry: Option<NodeTelemetry>,
        workloads: Vec<serde_json::Value>,
        prefer_ipv4: bool,
    ) -> Result<HeartbeatReply> {
        let node_pubkey = hex::encode(node_key.verifying_key().to_bytes());
        let timestamp = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let sign_msg = format!(
            "pipe-bt-heartbeat-v1\n{node_pubkey}\n{timestamp}\n{storage_budget_bytes}\n{used_bytes}\n{}",
            seeding.len()
        );
        let sig = node_key.sign(sign_msg.as_bytes());
        let pq_signature = PqDetachedSignature::sign_mldsa65_from_root(
            BT_HEARTBEAT_MLDSA_DOMAIN,
            &node_key.to_bytes(),
            sign_msg.as_bytes(),
        )
        .ok();
        let sign_msg_v2 = heartbeat_v2_signing_message(
            &node_pubkey,
            &timestamp,
            region,
            storage_budget_bytes,
            used_bytes,
            max_upload_bps,
            listen_port,
            edge_port,
            &seeding,
        );
        let sig_v2 = node_key.sign(sign_msg_v2.as_bytes());
        let pq_signature_v2 = PqDetachedSignature::sign_mldsa65_from_root(
            BT_HEARTBEAT_MLDSA_DOMAIN,
            &node_key.to_bytes(),
            sign_msg_v2.as_bytes(),
        )
        .ok();
        // The extras are signed as the exact JSON values sent.
        let telemetry = telemetry.map(serde_json::to_value).transpose()?;
        let workloads: Vec<serde_json::Value> = workloads
            .into_iter()
            .map(heartbeat_workload_report)
            .collect();
        let sign_msg_v3 =
            heartbeat_v3_signing_message(&sign_msg_v2, telemetry.as_ref(), &workloads);
        let sig_v3 = node_key.sign(sign_msg_v3.as_bytes());
        let pq_signature_v3 = PqDetachedSignature::sign_mldsa65_from_root(
            BT_HEARTBEAT_MLDSA_DOMAIN,
            &node_key.to_bytes(),
            sign_msg_v3.as_bytes(),
        )
        .ok();
        let payload = HeartbeatPayload {
            node_pubkey,
            region: region.to_owned(),
            storage_budget_bytes,
            used_bytes,
            max_upload_bps,
            listen_port,
            edge_port,
            timestamp,
            linked_account,
            seeding,
            signature_hex: hex::encode(sig.to_bytes()),
            pq_signature,
            signature_v2_hex: Some(hex::encode(sig_v2.to_bytes())),
            pq_signature_v2,
            signature_v3_hex: Some(hex::encode(sig_v3.to_bytes())),
            pq_signature_v3,
            telemetry,
            workloads,
        };
        let (parsed, allow_loopback) =
            self.validated_api_url_and_loopback("/v1/models/swarm/heartbeat", "heartbeat")?;
        let (primary_client, ipv4_client) = if allow_loopback {
            (&self.http, self.ipv4_http.as_ref())
        } else {
            (&self.public_http, self.public_ipv4_http.as_ref())
        };
        let resp = match (prefer_ipv4, ipv4_client) {
            (true, Some(c)) => match c.post(parsed.clone()).json(&payload).send().await {
                Ok(r) => r,
                Err(_) => primary_client.post(parsed).json(&payload).send().await?,
            },
            _ => primary_client.post(parsed).json(&payload).send().await?,
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let retry_after_secs = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            // The server says why (cooldown, too many identities on this IP, bad signature).
            let detail = read_bounded_response(resp, 4096)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v["message"].as_str().map(one_line))
                .map(|m| format!(": {m}"))
                .unwrap_or_default();
            return Err(BtError::HeartbeatRejected {
                status: status.to_string(),
                detail,
                retry_after_secs,
            });
        }
        let body = read_bounded_response(resp, MAX_API_JSON_BODY_BYTES).await?;
        Ok(parse_heartbeat_reply(&body))
    }

    /// Fetch a catalog artifact (`.torrent`, `.manifest.json`, or `catalog.jsonl` mirror) with
    /// redirect-disabled HTTP, bounded body reads, local `file://` mirror support, and
    /// `PublicDnsResolver` public-IP SSRF enforcement for cross-origin URLs.
    async fn get_validated_artifact(
        &self,
        url_or_path: &str,
        max_bytes: usize,
        label: &str,
    ) -> Result<Vec<u8>> {
        let trimmed = url_or_path.trim();
        if let Some(local_raw) = trimmed.strip_prefix("file://") {
            let local_buf = std::path::PathBuf::from(local_raw);
            let allowed_dirs = self
                .allowed_local_mirror_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let label_owned = label.to_owned();
            return tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let md = std::fs::symlink_metadata(&local_buf)?;
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(BtError::InvalidPath(format!(
                        "refusing symlinked or non-regular local {label_owned}"
                    )));
                }
                let canon = std::fs::canonicalize(&local_buf).map_err(|_| {
                    BtError::InvalidPath(format!("refusing unresolvable local {label_owned}"))
                })?;
                if !allowed_dirs.iter().any(|dir| canon.starts_with(dir)) {
                    return Err(BtError::InvalidPath(format!(
                        "refusing local file:// {label_owned} outside explicitly configured local catalog mirror directory"
                    )));
                }
                crate::storage::read_regular_file_bounded_nofollow(&canon, max_bytes, &label_owned)
            })
            .await
            .map_err(|e| BtError::Other(format!("local artifact read task failed: {e}")))?;
        }
        let (url, needs_public_dns_pin) = self.validate_artifact_url(trimmed)?;
        let resp = if needs_public_dns_pin {
            self.public_http.get(&url).send().await?
        } else {
            self.http.get(&url).send().await?
        };
        if !resp.status().is_success() {
            return Err(BtError::Other(format!(
                "failed to fetch {label} ({}): {url}",
                resp.status()
            )));
        }
        read_bounded_response(resp, max_bytes).await
    }

    fn validate_artifact_url(&self, url_or_path: &str) -> Result<(String, bool)> {
        let trimmed = url_or_path.trim();
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            let rel_path = format!("/{}", trimmed.trim_start_matches('/'));
            let (validated, allow_loopback) =
                self.validated_api_url_and_loopback(&rel_path, "catalog artifact")?;
            return Ok((validated.to_string(), !allow_loopback));
        }
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| BtError::WebSeed(format!("invalid catalog URL '{trimmed}': {e}")))?;
        let base_parsed = reqwest::Url::parse(&self.base_url).ok();
        let same_origin_as_base = base_parsed.as_ref().is_some_and(|b| {
            crate::webseed::normalize_origin(b) == crate::webseed::normalize_origin(&parsed)
        });
        let base_is_loopback = base_parsed.as_ref().is_some_and(|b| {
            matches!(
                b.host_str()
                    .map(|h| h
                        .trim_matches(|c| c == '[' || c == ']')
                        .to_ascii_lowercase())
                    .as_deref(),
                Some("127.0.0.1" | "localhost" | "::1")
            )
        });
        // Allow same-origin loopback URLs (local test servers on the exact API port) or strict
        // public HTTPS URLs pinned to `public_http`.
        if same_origin_as_base && base_is_loopback {
            let validated = crate::webseed::validate_webseed_url(trimmed, true)?;
            return Ok((validated.to_string(), false));
        }
        let validated = crate::webseed::validate_webseed_url(trimmed, false)?;
        Ok((validated.to_string(), true))
    }
}

/// Resolve relative artifact URLs found in a `catalog.jsonl` mirror against the mirror's own
/// base URL or local directory (avoiding fallback to a down primary API).
fn rewrite_mirror_artifact_url(
    url_field: &mut String,
    mirror_http_base: Option<&reqwest::Url>,
    mirror_local_dir: Option<&std::path::Path>,
) {
    let trimmed = url_field.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("file:") {
        // SECURITY: Remote HTTP(S) mirrors and catalog entries must NEVER inject arbitrary
        // local `file://` URIs. Local mirror entries may only reference files inside `dir`.
        if let Some(dir) = mirror_local_dir {
            if let Some(local_raw) = trimmed.strip_prefix("file://") {
                let p = std::path::Path::new(local_raw);
                if let (Ok(md), Ok(canon_dir), Ok(canon_p)) = (
                    std::fs::symlink_metadata(p),
                    std::fs::canonicalize(dir),
                    std::fs::canonicalize(p),
                ) {
                    if !md.file_type().is_symlink()
                        && md.is_file()
                        && canon_p.starts_with(&canon_dir)
                    {
                        *url_field = format!("file://{}", canon_p.display());
                        return;
                    }
                }
            }
        }
        url_field.clear();
        return;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return;
    }
    if let Some(dir) = mirror_local_dir {
        let Ok(canon_dir) = std::fs::canonicalize(dir) else {
            url_field.clear();
            return;
        };
        let rel = trimmed.trim_start_matches('/');
        let mut chosen: Option<std::path::PathBuf> = None;
        if crate::pack::valid_relative_path(rel) {
            let direct = canon_dir.join(rel);
            if let (Ok(md), Ok(canon_p)) = (
                std::fs::symlink_metadata(&direct),
                std::fs::canonicalize(&direct),
            ) {
                if !md.file_type().is_symlink() && md.is_file() && canon_p.starts_with(&canon_dir) {
                    chosen = Some(canon_p);
                }
            }
        }
        if chosen.is_none() {
            if let Some(fname) = std::path::Path::new(rel)
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|f| crate::pack::valid_relative_path(f))
            {
                let flat = canon_dir.join(fname);
                if let (Ok(md), Ok(canon_p)) = (
                    std::fs::symlink_metadata(&flat),
                    std::fs::canonicalize(&flat),
                ) {
                    if !md.file_type().is_symlink()
                        && md.is_file()
                        && canon_p.starts_with(&canon_dir)
                    {
                        chosen = Some(canon_p);
                    }
                }
            }
        }
        if let Some(p) = chosen {
            *url_field = format!("file://{}", p.display());
        } else {
            url_field.clear();
        }
    } else if let Some(base) = mirror_http_base {
        // Prefer relative path next to `catalog.jsonl` (e.g. `https://mirror/swarm/artifacts/<ih>.torrent`)
        if let Ok(joined) = base.join(trimmed) {
            if matches!(joined.scheme(), "http" | "https") {
                *url_field = joined.to_string();
            } else {
                url_field.clear();
            }
        }
    }
}

/// Parse a standalone newline-delimited `catalog.jsonl` mirror file.
pub fn parse_catalog_jsonl(content: &str) -> Result<Vec<SwarmCatalogEntry>> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(serde_json::from_str(trimmed)?);
    }
    Ok(out)
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn one_line_error_body(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() >= 256 {
            out.push_str("...");
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Decode standard RFC 4648 base64 (ignoring ASCII whitespace, tolerant of optional padding)
/// without adding a new crate dependency to `pipe-bittorrent`.
fn decode_base64_standard(input: &str) -> Result<Vec<u8>> {
    let mut clean: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !b.is_ascii_whitespace() {
            clean.push(b);
        }
    }
    if clean.is_empty() {
        return Err(BtError::Protocol("empty base64 payload".into()));
    }
    while !clean.len().is_multiple_of(4) {
        clean.push(b'=');
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a =
            val(chunk[0]).ok_or_else(|| BtError::Protocol("invalid base64 character".into()))?;
        let b =
            val(chunk[1]).ok_or_else(|| BtError::Protocol("invalid base64 character".into()))?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(BtError::Protocol("invalid base64 padding".into()));
            }
            break;
        }
        let c =
            val(chunk[2]).ok_or_else(|| BtError::Protocol("invalid base64 character".into()))?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return Err(BtError::Protocol("invalid base64 padding".into()));
            }
            break;
        }
        let d =
            val(chunk[3]).ok_or_else(|| BtError::Protocol("invalid base64 character".into()))?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

const X402_SOLANA_MAINNET: &str = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const X402_SOLANA_USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

#[derive(Debug, PartialEq, Eq)]
struct X402AcceptTerms {
    scheme: String,
    network: String,
    asset: String,
    decimals: u64,
    pay_to: String,
    amount_atoms: u64,
}

fn parse_x402_accept_terms(doc: &serde_json::Value, label: &str) -> Result<Vec<X402AcceptTerms>> {
    if doc.get("x402Version").and_then(|v| v.as_u64()) != Some(2) {
        return Err(BtError::Other(format!(
            "x402 {label} must declare x402Version == 2"
        )));
    }
    let Some(arr) = doc.get("accepts").and_then(|v| v.as_array()) else {
        return Err(BtError::Other(format!(
            "x402 {label} missing required 'accepts' array"
        )));
    };
    if arr.is_empty() {
        return Err(BtError::Other(format!(
            "x402 {label} 'accepts' array is empty"
        )));
    }
    let mut terms = Vec::with_capacity(arr.len());
    for item in arr {
        let scheme = item
            .get("scheme")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if scheme != "exact" {
            return Err(BtError::Other(format!(
                "x402 {label} uses unsupported payment scheme '{scheme}' (expected 'exact')"
            )));
        }
        let network = item
            .get("network")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if network != X402_SOLANA_MAINNET {
            return Err(BtError::Other(format!(
                "x402 {label} uses unexpected network '{network}' (expected canonical Solana mainnet)"
            )));
        }
        let asset = item
            .get("asset")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if asset != X402_SOLANA_USDC_MINT {
            return Err(BtError::Other(format!(
                "x402 {label} uses unexpected asset mint '{asset}' (expected canonical USDC)"
            )));
        }
        let decimals = item
            .get("extra")
            .and_then(|e| e.get("decimals"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                BtError::Other(format!(
                    "x402 {label} missing required 'extra.decimals' field"
                ))
            })?;
        if decimals != 6 {
            return Err(BtError::Other(format!(
                "x402 {label} uses unexpected token decimals {decimals} (expected 6 for USDC)"
            )));
        }
        let pay_to = item
            .get("payTo")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BtError::Other(format!("x402 {label} missing required 'payTo'")))?;
        let Some(amt_val) = item.get("amount") else {
            return Err(BtError::Other(format!(
                "x402 {label} 'accepts' entry missing 'amount'"
            )));
        };
        let atoms = if let Some(s) = amt_val.as_str() {
            s.trim()
                .parse::<u64>()
                .map_err(|_| BtError::Other(format!("invalid x402 {label} amount '{s}'")))?
        } else if let Some(n) = amt_val.as_u64() {
            n
        } else {
            return Err(BtError::Other(format!(
                "x402 {label} 'amount' must be a decimal string or unsigned integer"
            )));
        };
        if atoms == 0 {
            return Err(BtError::Other(format!(
                "x402 {label} 'amount' must be greater than zero"
            )));
        }
        terms.push(X402AcceptTerms {
            scheme: scheme.to_owned(),
            network: network.to_owned(),
            asset: asset.to_owned(),
            decimals,
            pay_to: pay_to.to_owned(),
            amount_atoms: atoms,
        });
    }
    Ok(terms)
}

/// Fail-closed client-side enforcement of `--max-spend` (`max_price_atoms`) on HTTP 402 x402 v2
/// invoices: validates canonical Solana mainnet 6-decimal USDC terms on EVERY present
/// representation (JSON body and/or base64 `PAYMENT-REQUIRED` header), rejects any mismatch across
/// scheme/network/asset/decimals/payTo/amount between body and header, and rejects any amount
/// above `max_price_atoms`.
fn verify_x402_invoice_within_cap(
    body_present: bool,
    body: &serde_json::Value,
    payment_required_header: Option<&str>,
    max_price_atoms: u64,
) -> Result<()> {
    let body_terms = if body_present {
        Some(parse_x402_accept_terms(body, "response body")?)
    } else {
        None
    };
    let header_terms = match payment_required_header {
        Some(hdr) => {
            let trimmed = hdr.trim();
            if trimmed.is_empty() {
                return Err(BtError::Other(
                    "x402 PAYMENT-REQUIRED header is empty".into(),
                ));
            }
            let decoded = decode_base64_standard(trimmed).map_err(|e| {
                BtError::Other(format!(
                    "failed to decode x402 PAYMENT-REQUIRED header for --max-spend check: {e}"
                ))
            })?;
            let hdr_doc: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
                BtError::Other(format!(
                    "failed to parse x402 PAYMENT-REQUIRED header JSON for --max-spend check: {e}"
                ))
            })?;
            Some(parse_x402_accept_terms(
                &hdr_doc,
                "PAYMENT-REQUIRED header",
            )?)
        }
        None => None,
    };

    if let (Some(ref b_terms), Some(ref h_terms)) = (&body_terms, &header_terms) {
        if b_terms != h_terms {
            return Err(BtError::Other(
                "x402 invoice terms mismatch between response body and PAYMENT-REQUIRED header"
                    .into(),
            ));
        }
    }

    let mut checked = 0usize;
    for terms in [&body_terms, &header_terms].into_iter().flatten() {
        for t in terms {
            checked += 1;
            if t.amount_atoms > max_price_atoms {
                return Err(BtError::Other(format!(
                    "x402 invoice price ({} USDC atoms) exceeds --max-spend cap ({max_price_atoms} USDC atoms)",
                    t.amount_atoms
                )));
            }
        }
    }
    if checked == 0 {
        return Err(BtError::Other(
            "x402 402 invoice did not include verifiable canonical USDC payment terms for --max-spend enforcement"
                .into(),
        ));
    }
    Ok(())
}

/// Build a fresh Ed25519 + ML-DSA-65 wallet ownership proof for `/v1/models/swarm/leases`.
/// Signs `pipe-bt-boost-v2\n{mesh_id}\n{mode}\n{wallet_hex}\n{ts}` when `mesh_id` is known
/// (binding the proof to both mesh and lease mode), falling back to `pipe-bt-boost-v1` otherwise.
fn build_wallet_ownership_proof(
    key: &SigningKey,
    mode: &str,
    mesh_id: Option<&str>,
) -> Result<(String, String, String, Option<PqDetachedSignature>)> {
    let wallet_hex = hex::encode(key.verifying_key().to_bytes());
    let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let msg = match mesh_id.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => {
            if m.len() > 128
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(BtError::Protocol(
                    "invalid mesh_id for wallet ownership proof".into(),
                ));
            }
            format!("pipe-bt-boost-v2\n{m}\n{mode}\n{wallet_hex}\n{ts}")
        }
        None => format!("pipe-bt-boost-v1\n{wallet_hex}\n{ts}"),
    };
    let sig = hex::encode(key.sign(msg.as_bytes()).to_bytes());
    let pq = PqDetachedSignature::sign_mldsa65_from_root(
        BT_BOOST_MLDSA_DOMAIN,
        &key.to_bytes(),
        msg.as_bytes(),
    )
    .ok();
    Ok((wallet_hex, ts, sig, pq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::SafetyStatus;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn rejected_heartbeat_carries_the_servers_reason_and_retry_after() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "30")
                    .set_body_json(serde_json::json!({
                        "code": "rate_limited",
                        "message": "Heartbeat cooldown active (minimum 30s between reports)"
                    })),
            )
            .mount(&server)
            .await;
        let client = CatalogClient::new(server.uri()).unwrap();
        let key = SigningKey::from_bytes(&[23u8; 32]);
        let err = client
            .send_heartbeat(&key, "global", 1, 0, 0, 6881, None, Vec::new())
            .await
            .unwrap_err();
        match &err {
            BtError::HeartbeatRejected {
                retry_after_secs, ..
            } => assert_eq!(*retry_after_secs, Some(30)),
            other => panic!("unexpected error {other:?}"),
        }
        assert_eq!(
            err.to_string(),
            "heartbeat rejected (429 Too Many Requests): Heartbeat cooldown active \
             (minimum 30s between reports)"
        );
    }

    #[test]
    fn heartbeat_reply_keeps_only_well_formed_challenge_findings() {
        let good = "ab".repeat(32);
        let body = serde_json::to_vec(&serde_json::json!({
            "ok": true,
            "workloads_etag": "w1",
            "seeder_challenge": {
                "distrusted": true,
                "consecutive_failures": 3,
                "retry_after_secs": 1800,
                "reason": "bad\u{1b}[2J news",
                "data_mismatch_archives": [good, "AB".repeat(32), "zz", "ab".repeat(33)],
                "something_new": 1
            }
        }))
        .unwrap();
        let reply = parse_heartbeat_reply(&body);
        assert_eq!(reply.workloads_etag.as_deref(), Some("w1"));
        let status = reply.seeder_challenge;
        assert!(status.distrusted);
        assert_eq!(status.consecutive_failures, 3);
        assert_eq!(status.retry_after_secs, Some(1800));
        assert_eq!(status.reason.as_deref(), Some("bad[2J news"));
        assert_eq!(status.data_mismatch_archives, vec!["ab".repeat(32)]);

        // Older control planes send no `seeder_challenge`; garbage is not an error either.
        let old = parse_heartbeat_reply(br#"{"ok": true, "workloads_etag": "w2"}"#);
        assert_eq!(old.workloads_etag.as_deref(), Some("w2"));
        assert_eq!(old.seeder_challenge, SeederChallengeStatus::default());
        assert_eq!(
            parse_heartbeat_reply(b"not json").seeder_challenge,
            SeederChallengeStatus::default()
        );
    }

    #[tokio::test]
    async fn catalog_list_and_signed_heartbeat_work() {
        let server = MockServer::start().await;
        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "coder".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: "abcd1234".into(),
            torrent_name: "pipe--acme--coder@abcd1234".into(),
            infohash_v2: "11".repeat(32),
            infohash_v1: "22".repeat(20),
            total_bytes: 1024,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["gguf".into()],
            safety: SafetyAudit {
                status: SafetyStatus::Safe,
                caution_pickle: false,
                has_python_code: false,
                flagged_files: Vec::new(),
            },
            torrent_url: "/v1/models/swarm/11.torrent".into(),
            manifest_url: "/v1/models/swarm/11.manifest.json".into(),
            magnet_uri: "magnet:?xt=urn:btmh:1220...".into(),
            webseeds: vec![],
            bep44_record: None,
            witnesses: vec![],
        };

        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"items": [entry], "next_cursor": null})),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .expect(1)
            .mount(&server)
            .await;

        let client = CatalogClient::new(server.uri()).unwrap();
        let found = client.resolve_model("acme", "coder", None).await.unwrap();
        assert!(found.is_some());

        let key = SigningKey::from_bytes(&[5u8; 32]);
        client
            .send_heartbeat(
                &key,
                "us-west",
                100_000,
                1024,
                10_000_000,
                6881,
                None,
                vec![],
            )
            .await
            .unwrap();

        // Cross-repo golden vector must match `lattice-control-plane/src/models/swarm.rs` bit-for-bit
        let v2_msg = heartbeat_v2_signing_message(
            &"aa".repeat(32),
            "2026-12-13T12:00:00Z",
            "eu-central",
            500_000_000_000,
            123_456,
            10_000_000,
            6881,
            6882,
            &[HeartbeatSwarmReport {
                infohash_v2: "BB".repeat(32),
                complete: true,
                bytes_verified: 4096,
                bytes_uploaded_delta: 8192,
            }],
        );
        assert_eq!(
            v2_msg,
            "pipe-bt-heartbeat-v2\nb53271b7560695e51c10d8865ab88c185c477264b1792836c3debfbd26e82299"
        );
    }

    #[test]
    fn heartbeat_v3_signing_message_is_canonical_and_matches_the_control_plane() {
        // One value, one form: key order, whitespace and number spelling (this crate keeps
        // the text `1.50`; the control plane reads 1.5) do not change the canonical text.
        let a: serde_json::Value = serde_json::from_str(
            r#"{"b": [1.50, -2, 18446744073709551615, 5.0], "a": "x\né", "c": {"z": null, "y": true}}"#,
        )
        .unwrap();
        let b: serde_json::Value = serde_json::from_str(
            r#"{"c":{"y":true,"z":null},"a":"x\né","b":[1.5,-2,18446744073709551615,5]}"#,
        )
        .unwrap();
        assert_eq!(canonical_signing_json(&a), canonical_signing_json(&b));
        assert_eq!(
            canonical_signing_json(&a),
            r#"{"a":"x\né","b":[1.5,-2,18446744073709551615,5],"c":{"y":true,"z":null}}"#
        );

        // Cross-repo golden vector: must match `lattice-control-plane/src/models/swarm.rs`.
        let v2 = heartbeat_v2_signing_message(
            &"aa".repeat(32),
            "2026-12-13T12:00:00Z",
            "eu-central",
            500_000_000_000,
            123_456,
            10_000_000,
            6881,
            6882,
            &[HeartbeatSwarmReport {
                infohash_v2: "BB".repeat(32),
                complete: true,
                bytes_verified: 4096,
                bytes_uploaded_delta: 8192,
            }],
        );
        let telemetry: serde_json::Value =
            serde_json::from_str(r#"{"pipe_version":"1.2.3","load":{"one":0.25,"cores":8}}"#)
                .unwrap();
        let workloads: Vec<serde_json::Value> = serde_json::from_str(
            r#"[{"assignment_id":"a1","custom_metrics":{"rate":1.50,"slot":123}}]"#,
        )
        .unwrap();
        let v3 = heartbeat_v3_signing_message(&v2, Some(&telemetry), &workloads);
        assert_eq!(v3, "pipe-bt-heartbeat-v3\n5fa8b8dc997673caa0c60c70f89c0fb7fba4967711eead4fb36c7257b2d9d7d7");
        assert_ne!(heartbeat_v3_signing_message(&v2, None, &workloads), v3);
        assert_ne!(heartbeat_v3_signing_message(&v2, Some(&telemetry), &[]), v3);
    }

    #[tokio::test]
    async fn heartbeat_workload_reports_are_bounded_as_a_control_plane_stores_them() {
        let server = MockServer::builder().start().await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&server)
            .await;
        // An error text longer than a control plane keeps, and metrics larger than it stores.
        let long_error: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"assignment_id":"a1","program_id":"p","version":"1","state":"error",
                "last_error":"{}","custom_metrics":{{"rate":1.5}}}}"#,
            "e".repeat(1000)
        ))
        .unwrap();
        let big = serde_json::json!({
            "assignment_id": "a2", "program_id": "p", "version": "1", "state": "running",
            "custom_metrics": {"log": "x".repeat(9000)},
        });
        CatalogClient::new(server.uri())
            .unwrap()
            .send_heartbeat_with_telemetry_and_workloads(
                &SigningKey::from_bytes(&[8u8; 32]),
                "us-west",
                100_000,
                1024,
                10_000_000,
                6881,
                0,
                None,
                Vec::new(),
                None,
                vec![long_error, big],
                true,
            )
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let heartbeat = requests
            .iter()
            .find(|r| r.method == "POST" && r.url.path() == "/v1/models/swarm/heartbeat")
            .expect("the heartbeat was received");
        let body: serde_json::Value = serde_json::from_slice(&heartbeat.body).unwrap();
        assert_eq!(
            body["workloads"][0]["custom_metrics"],
            serde_json::json!({"rate": 1.5})
        );
        let error = body["workloads"][0]["last_error"].as_str().unwrap();
        assert_eq!(error.chars().count(), 256);
        assert_eq!(
            body["workloads"][1]["custom_metrics"],
            serde_json::json!({})
        );
        assert_eq!(body["workloads"][1]["assignment_id"], "a2");
    }

    #[tokio::test]
    async fn the_v3_heartbeat_signature_covers_telemetry_and_workloads_as_sent() {
        let server = MockServer::builder().start().await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&server)
            .await;
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let workload: serde_json::Value = serde_json::from_str(
            r#"{"assignment_id":"a1","program_id":"p","version":"1","state":"running","custom_metrics":{"rate":1.50}}"#,
        )
        .unwrap();
        CatalogClient::new(server.uri())
            .unwrap()
            .send_heartbeat_with_telemetry_and_workloads(
                &key,
                "us-west",
                100_000,
                1024,
                10_000_000,
                6881,
                0,
                None,
                vec![HeartbeatSwarmReport {
                    infohash_v2: "11".repeat(32),
                    complete: true,
                    bytes_verified: 1024,
                    bytes_uploaded_delta: 99,
                }],
                Some(NodeTelemetry {
                    pipe_version: "9.9.9".into(),
                    ..NodeTelemetry::default()
                }),
                vec![workload],
                true,
            )
            .await
            .unwrap();

        // Check it as the control plane does: from the body as received.
        let requests = server.received_requests().await.unwrap();
        let heartbeat = requests
            .iter()
            .find(|r| r.method == "POST" && r.url.path() == "/v1/models/swarm/heartbeat")
            .expect("the heartbeat was received");
        let body: serde_json::Value = serde_json::from_slice(&heartbeat.body).unwrap();
        let seeding: Vec<HeartbeatSwarmReport> =
            serde_json::from_value(body["seeding"].clone()).unwrap();
        let v2 = heartbeat_v2_signing_message(
            body["node_pubkey"].as_str().unwrap(),
            body["timestamp"].as_str().unwrap(),
            body["region"].as_str().unwrap(),
            body["storage_budget_bytes"].as_u64().unwrap(),
            body["used_bytes"].as_u64().unwrap(),
            body["max_upload_bps"].as_u64().unwrap(),
            body["listen_port"].as_u64().unwrap() as u16,
            0,
            &seeding,
        );
        let workloads = body["workloads"].as_array().unwrap().clone();
        assert_eq!(body["telemetry"]["pipe_version"], "9.9.9");
        let signature = ed25519_dalek::Signature::from_slice(
            &hex::decode(body["signature_v3_hex"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let verify = |telemetry: &serde_json::Value| {
            key.verifying_key().verify_strict(
                heartbeat_v3_signing_message(&v2, Some(telemetry), &workloads).as_bytes(),
                &signature,
            )
        };
        assert!(verify(&body["telemetry"]).is_ok());
        let mut swapped = body["telemetry"].clone();
        swapped["pipe_version"] = "0.0.1".into();
        assert!(
            verify(&swapped).is_err(),
            "a changed telemetry field must not verify"
        );
        let pq = body["pq_signature_v3"].clone();
        assert!(pq.is_object(), "the ML-DSA-65 v3 signature is sent too");
    }

    #[tokio::test]
    async fn catalog_falls_back_to_static_jsonl_mirror_and_fetches_stats_and_leaderboard() {
        let server = MockServer::start().await;
        let mirror_entry = SwarmCatalogEntry {
            namespace: "qwen".into(),
            name: "qwen3-0.6b".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: "deadbeef".into(),
            torrent_name: "pipe--qwen--qwen3-0.6b@deadbeef".into(),
            infohash_v2: "aa".repeat(32),
            infohash_v1: "bb".repeat(20),
            total_bytes: 512_000,
            priority_tier: 1,
            active_seeders: 2,
            formats: vec!["gguf".into()],
            safety: SafetyAudit {
                status: SafetyStatus::Safe,
                caution_pickle: false,
                has_python_code: false,
                flagged_files: Vec::new(),
            },
            torrent_url: "https://mirror.example/aa.torrent".into(),
            manifest_url: "https://mirror.example/aa.manifest.json".into(),
            magnet_uri: "magnet:?xt=urn:btmh:1220...".into(),
            webseeds: vec![],
            bep44_record: None,
            witnesses: vec![],
        };
        let jsonl_body = format!("{}\n", serde_json::to_string(&mirror_entry).unwrap());

        // Primary API returns 503 -> must fall back seamlessly to static mirror
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/static/catalog.jsonl"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jsonl_body))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/stats"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "available": true,
                "total_archives": 12,
                "total_bytes": 9_000_000_000u64,
                "active_nodes": 7,
                "endangered_archives": 2,
                "total_uploaded_bytes": 42_000_000_000u64,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/leaderboard"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "available": true,
                "items": [{
                    "rank": 1,
                    "node_pubkey": "cc".repeat(32),
                    "linked_account": "acct_1",
                    "region": "us-west",
                    "storage_budget_bytes": 500_000_000_000u64,
                    "used_bytes": 100_000_000_000u64,
                    "total_uploaded_bytes": 42_000_000_000u64,
                    "active_seeding": 4,
                    "online": true,
                    "last_heartbeat_unix": 1_700_000_000
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/witness-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "witnesses": [{
                    "witness_id": "pipe-witness-1",
                    "public_key_hex": "dd".repeat(32)
                }]
            })))
            .mount(&server)
            .await;

        let client = CatalogClient::new(server.uri()).unwrap();
        let mirror_url = format!("{}/static/catalog.jsonl", server.uri());
        let resolved = client
            .resolve_model_with_mirrors("qwen", "qwen3-0.6b", None, &[mirror_url])
            .await
            .unwrap();
        assert_eq!(resolved.unwrap().infohash_v2, "aa".repeat(32));

        let stats = client.fetch_stats().await.unwrap();
        assert_eq!(stats.total_archives, 12);
        assert_eq!(stats.active_nodes, 7);

        let lb = client.fetch_leaderboard(10, false).await.unwrap();
        assert_eq!(lb.items.len(), 1);
        assert_eq!(lb.items[0].linked_account.as_deref(), Some("acct_1"));

        let wks = client.fetch_witness_keys().await.unwrap();
        assert_eq!(wks.len(), 1);
        assert_eq!(wks[0].witness_id, "pipe-witness-1");
    }

    #[tokio::test]
    async fn swarm_pricing_and_lease_client_handles_pipe_boost_turbo_and_402() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/pricing"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "currency": "USDC",
                "decimals": 6,
                "x402_enabled": true,
                "lovepipe_enabled": true,
                "tiers": {
                    "free": { "rpm_limit": 60, "max_concurrency": 4 },
                    "pipe_boost": { "rpm_limit": 300, "max_concurrency": 12, "turbo_discount_pct": 50 },
                    "paid_turbo": { "price_atoms_per_gb": 20_000, "min_lease_atoms": 500_000, "max_concurrency": 32 }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/leases"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"mode": "pipe_boost"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "lease_id": "11111111-1111-1111-1111-111111111111",
                "lease_token": "pbt_lease_pipe_tok",
                "tier": "pipe_boost",
                "payer_wallet": "aa".repeat(32),
                "pipe_eligible": true,
                "rpm_limit": 300,
                "max_concurrency": 12,
                "expires_at_unix": 2_000_000_000
            })))
            .mount(&server)
            .await;

        // Base64 of canonical x402 v2 Solana mainnet USDC invoice matching body below.
        let canonical_402_body = serde_json::json!({
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": X402_SOLANA_MAINNET,
                "asset": X402_SOLANA_USDC_MINT,
                "amount": "500000",
                "payTo": "11111111111111111111111111111111",
                "extra": {"decimals": 6}
            }]
        });
        let encode_b64 = |bytes: &[u8]| -> String {
            const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(ALPH[((n >> 18) & 63) as usize] as char);
                out.push(ALPH[((n >> 12) & 63) as usize] as char);
                out.push(if chunk.len() > 1 {
                    ALPH[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    ALPH[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let canonical_402_hdr = encode_b64(&serde_json::to_vec(&canonical_402_body).unwrap());
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/leases"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"mode": "turbo"}),
            ))
            .respond_with(
                ResponseTemplate::new(402)
                    .insert_header("payment-required", canonical_402_hdr.as_str())
                    .set_body_json(canonical_402_body),
            )
            .mount(&server)
            .await;

        let client = CatalogClient::new(server.uri()).unwrap();
        let pricing = client.fetch_pricing().await.unwrap();
        assert_eq!(pricing["tiers"]["free"]["rpm_limit"], 60);
        assert_eq!(pricing["tiers"]["paid_turbo"]["price_atoms_per_gb"], 20_000);

        let key = SigningKey::from_bytes(&[12u8; 32]);
        let boost = client
            .request_pipe_boost_lease(None, Some(&key))
            .await
            .unwrap();
        assert_eq!(boost.tier, "pipe_boost");
        assert_eq!(boost.max_concurrency, 12);

        let outcome = client
            .request_turbo_lease(
                25_000_000_000,
                "22222222-2222-2222-2222-222222222222",
                None,
                Some(&"aa".repeat(32)),
                Some(&key),
                None,
                Some(1_000_000),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            SwarmLeaseOutcome::PaymentRequired {
                payment_required_header: Some(_),
                ..
            }
        ));

        // Exceeding `--max-spend` cap on HTTP 402 MUST fail closed client-side.
        let over_cap = client
            .request_turbo_lease(
                25_000_000_000,
                "33333333-3333-3333-3333-333333333333",
                None,
                Some(&"aa".repeat(32)),
                Some(&key),
                None,
                Some(499_999),
            )
            .await
            .unwrap_err();
        assert!(
            over_cap.to_string().contains("--max-spend cap"),
            "unexpected error: {over_cap}"
        );
    }

    #[test]
    fn verify_x402_invoice_enforces_cap_on_body_and_payment_required_header() {
        let encode_b64 = |val: &serde_json::Value| -> String {
            const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let bytes = serde_json::to_vec(val).unwrap();
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(ALPH[((n >> 18) & 63) as usize] as char);
                out.push(ALPH[((n >> 12) & 63) as usize] as char);
                out.push(if chunk.len() > 1 {
                    ALPH[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    ALPH[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let mk = |amount: &str, asset: &str, decimals: u64, pay_to: &str| {
            serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": X402_SOLANA_MAINNET,
                    "asset": asset,
                    "amount": amount,
                    "payTo": pay_to,
                    "extra": {"decimals": decimals}
                }]
            })
        };
        let ok_body = mk(
            "500000",
            X402_SOLANA_USDC_MINT,
            6,
            "Recipient1111111111111111111111111111111111",
        );
        let ok_hdr = encode_b64(&ok_body);
        assert!(verify_x402_invoice_within_cap(true, &ok_body, Some(&ok_hdr), 500_000).is_ok());
        assert!(verify_x402_invoice_within_cap(true, &ok_body, None, 500_000).is_ok());
        assert!(verify_x402_invoice_within_cap(true, &ok_body, None, 499_999).is_err());

        // Header-only canonical invoice exceeding cap MUST fail.
        let over_doc = mk(
            "900000",
            X402_SOLANA_USDC_MINT,
            6,
            "Recipient1111111111111111111111111111111111",
        );
        let over_hdr = encode_b64(&over_doc);
        assert!(verify_x402_invoice_within_cap(
            false,
            &serde_json::json!({}),
            Some(&over_hdr),
            500_000
        )
        .is_err());
        // Conflicting body vs header amount MUST be rejected even if both are <= cap.
        assert!(
            verify_x402_invoice_within_cap(true, &ok_body, Some(&over_hdr), 1_000_000).is_err()
        );
        // Conflicting payTo between body and header MUST be rejected.
        let diff_payto_hdr = encode_b64(&mk(
            "500000",
            X402_SOLANA_USDC_MINT,
            6,
            "Attacker11111111111111111111111111111111111",
        ));
        assert!(
            verify_x402_invoice_within_cap(true, &ok_body, Some(&diff_payto_hdr), 1_000_000)
                .is_err()
        );
        // Header omitting `accepts` while body carries `accepts` MUST fail closed (no bypass).
        let stripped_hdr = encode_b64(&serde_json::json!({"x402Version": 2}));
        assert!(
            verify_x402_invoice_within_cap(true, &ok_body, Some(&stripped_hdr), 1_000_000).is_err()
        );
        // Non-canonical asset mint or non-6 decimals MUST be rejected.
        let wrong_asset = mk(
            "100",
            "So11111111111111111111111111111111111111112",
            6,
            "Recipient1111111111111111111111111111111111",
        );
        assert!(verify_x402_invoice_within_cap(true, &wrong_asset, None, 1_000_000).is_err());
        let wrong_dec = mk(
            "100",
            X402_SOLANA_USDC_MINT,
            9,
            "Recipient1111111111111111111111111111111111",
        );
        assert!(verify_x402_invoice_within_cap(true, &wrong_dec, None, 1_000_000).is_err());
        // Missing `accepts` MUST fail closed.
        assert!(verify_x402_invoice_within_cap(
            true,
            &serde_json::json!({"x402Version": 2}),
            None,
            1_000_000
        )
        .is_err());
    }

    #[test]
    fn wallet_ownership_proof_signs_v2_with_mesh_id_and_v1_fallback() {
        use ed25519_dalek::{Signature, Verifier};

        let key = SigningKey::from_bytes(&[44u8; 32]);
        let mesh = "11111111-2222-4333-8444-555555555555";
        let (wallet_hex, ts, sig_hex, pq) =
            build_wallet_ownership_proof(&key, "turbo", Some(mesh)).unwrap();
        let expected_v2 = format!("pipe-bt-boost-v2\n{mesh}\nturbo\n{wallet_hex}\n{ts}");
        let sig_arr: [u8; 64] = hex::decode(&sig_hex).unwrap().try_into().unwrap();
        key.verifying_key()
            .verify(expected_v2.as_bytes(), &Signature::from_bytes(&sig_arr))
            .expect("v2 Ed25519 signature must verify");
        pq.expect("ML-DSA-65 co-signature must be present")
            .verify(expected_v2.as_bytes())
            .expect("v2 ML-DSA-65 signature must verify");

        // Cross-mode / cross-mesh verification must fail on v2 proof
        let wrong_mode = format!("pipe-bt-boost-v2\n{mesh}\npipe_boost\n{wallet_hex}\n{ts}");
        assert!(key
            .verifying_key()
            .verify(wrong_mode.as_bytes(), &Signature::from_bytes(&sig_arr))
            .is_err());

        // Malformed mesh_id with newline injection must be rejected before signing
        assert!(build_wallet_ownership_proof(&key, "turbo", Some("evil\npipe_boost")).is_err());

        // Fallback v1 proof when mesh_id is absent
        let (w1, ts1, s1, pq1) = build_wallet_ownership_proof(&key, "pipe_boost", None).unwrap();
        let expected_v1 = format!("pipe-bt-boost-v1\n{w1}\n{ts1}");
        let sig1_arr: [u8; 64] = hex::decode(&s1).unwrap().try_into().unwrap();
        key.verifying_key()
            .verify(expected_v1.as_bytes(), &Signature::from_bytes(&sig1_arr))
            .expect("v1 Ed25519 signature must verify");
        pq1.expect("v1 ML-DSA-65 co-signature must be present")
            .verify(expected_v1.as_bytes())
            .expect("v1 ML-DSA-65 signature must verify");
    }

    #[tokio::test]
    async fn catalog_client_blocks_redirect_ssrf_and_private_artifact_urls() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/redirect.torrent"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;

        // Loopback base allows reaching the mock server, which returns a 302 redirect:
        // CatalogClient MUST refuse to follow redirects (Policy::none).
        let client = CatalogClient::new(server.uri()).unwrap();
        assert!(client.fetch_torrent("/redirect.torrent").await.is_err());

        // Public API base MUST reject non-HTTPS or private-IP cross-origin artifact URLs.
        let prod_client = CatalogClient::new("https://api.pipedev.network").unwrap();
        assert!(prod_client
            .fetch_torrent("https://169.254.169.254/secret.torrent")
            .await
            .is_err());
        assert!(prod_client
            .fetch_catalog_jsonl("http://127.0.0.1:8081/catalog.jsonl")
            .await
            .is_err());
    }

    #[test]
    fn effective_catalog_mirrors_adds_default_only_for_prod_api_unless_disabled() {
        let custom = vec!["https://custom.example/catalog.jsonl".to_string()];
        let prod =
            effective_catalog_mirrors("https://api.pipedev.network/control-api", &custom, false);
        assert_eq!(prod[0], "https://custom.example/catalog.jsonl");
        assert!(prod.iter().any(|u| u == DEFAULT_CATALOG_MIRRORS[0]));

        let prod_disabled =
            effective_catalog_mirrors("https://api.pipedev.network/control-api", &custom, true);
        assert_eq!(prod_disabled, custom);

        let local = effective_catalog_mirrors("http://127.0.0.1:8080", &custom, false);
        assert_eq!(local, custom);
    }

    #[tokio::test]
    async fn resolve_trusted_witness_keys_fetches_jwks_caches_and_survives_offline() {
        let server = MockServer::start().await;
        let ed_pk = "11".repeat(32);
        let pq_fp = "2d23ab2ac431ca04bdc9f8c849cc47c7728d4014a543a3002f8cc61c6d39b343";
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/witness-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "witnesses": [{
                    "witness_id": "pipe-witness-1",
                    "public_key_hex": ed_pk,
                    "pq_algorithm": "ML-DSA-65",
                    "pq_pubkey_sha256": pq_fp,
                }]
            })))
            .mount(&server)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let client = CatalogClient::new(server.uri()).unwrap();
        let live = client
            .resolve_trusted_witness_keys(&[], Some(tmp.path()))
            .await;
        assert_eq!(live.ed25519_pubkeys, vec![ed_pk.clone()]);
        assert_eq!(live.pq_pubkey_sha256, vec![pq_fp.to_owned()]);

        // Drop mock server: offline client MUST still recover the cached JWKS keys cleanly
        let uri = server.uri();
        drop(server);
        let offline = CatalogClient::new(uri).unwrap();
        let cached = offline
            .resolve_trusted_witness_keys(&[], Some(tmp.path()))
            .await;
        assert_eq!(cached.ed25519_pubkeys, vec![ed_pk]);
        assert_eq!(cached.pq_pubkey_sha256, vec![pq_fp.to_owned()]);
    }

    #[tokio::test]
    async fn heartbeat_with_telemetry_serializes_hardware_and_runtime_metrics() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "telemetry": {
                    "os": "linux",
                    "arch": "x86_64",
                    "cpu_cores": 32,
                    "disk_kind": "nvme",
                    "edge_enabled": true,
                    "edge_cache_hits": 123,
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .expect(1)
            .mount(&server)
            .await;

        let client = CatalogClient::new(server.uri()).unwrap();
        let key = SigningKey::from_bytes(&[19u8; 32]);
        let telem = NodeTelemetry {
            pipe_version: "3.0.0-rc.3".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            cpu_cores: 32,
            cpu_model: Some("AMD EPYC 9654".into()),
            ram_total_bytes: Some(128 * 1024 * 1024 * 1024),
            ram_available_bytes: Some(96 * 1024 * 1024 * 1024),
            disk_total_bytes: Some(4_000_000_000_000),
            disk_available_bytes: Some(3_000_000_000_000),
            disk_kind: Some("nvme".into()),
            edge_enabled: true,
            edge_tls_enabled: true,
            edge_cache_hits: 123,
            ..NodeTelemetry::default()
        };
        client
            .send_heartbeat_with_telemetry(
                &key,
                "us-east",
                500_000_000_000,
                100_000_000_000,
                100_000_000,
                6881,
                6882,
                None,
                vec![],
                Some(telem),
                true,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn catalog_file_url_restricts_to_allowed_mirror_dir_and_rejects_traversal() {
        let secret_dir = tempfile::tempdir().unwrap();
        let secret_file = secret_dir.path().join("secret.txt");
        std::fs::write(&secret_file, b"top-secret").unwrap();
        let mirror_dir = tempfile::tempdir().unwrap();
        let ok_file = mirror_dir.path().join("aa.torrent");
        std::fs::write(&ok_file, b"d4:infod4:name1:aee").unwrap();
        #[cfg(unix)]
        {
            let link_path = mirror_dir.path().join("escape.torrent");
            std::os::unix::fs::symlink(&secret_file, &link_path).unwrap();
        }

        // `rewrite_mirror_artifact_url` clears injected `file:` URIs and traversal attempts
        let http_base = reqwest::Url::parse("https://mirror.example/catalog.jsonl").unwrap();
        let mut injected_file = "file:///etc/passwd".to_string();
        rewrite_mirror_artifact_url(&mut injected_file, Some(&http_base), None);
        assert!(injected_file.is_empty());
        let mut trav = "../escape.torrent".to_string();
        rewrite_mirror_artifact_url(&mut trav, None, Some(mirror_dir.path()));
        assert!(trav.is_empty());

        // Without opening a local mirror dir, arbitrary `file://` fetch MUST fail closed
        let client = CatalogClient::new("http://127.0.0.1:1").unwrap();
        let secret_url = format!("file://{}", secret_file.display());
        assert!(client.fetch_torrent(&secret_url).await.is_err());

        // Even after opening `mirror_dir` as a local mirror, outside files AND symlinks are blocked
        let mirror_jsonl = mirror_dir.path().join("catalog.jsonl");
        std::fs::write(&mirror_jsonl, b"").unwrap();
        let _ = client
            .fetch_catalog_jsonl(&format!("file://{}", mirror_jsonl.display()))
            .await
            .unwrap();
        assert!(client.fetch_torrent(&secret_url).await.is_err());
        #[cfg(unix)]
        {
            let link_url = format!(
                "file://{}",
                mirror_dir.path().join("escape.torrent").display()
            );
            assert!(
                client.fetch_torrent(&link_url).await.is_err(),
                "symlink escaping allowed mirror dir must be rejected"
            );
        }
        let ok_bytes = client
            .fetch_torrent(&format!("file://{}", ok_file.display()))
            .await
            .unwrap();
        assert_eq!(ok_bytes, b"d4:infod4:name1:aee");
    }

    #[tokio::test]
    async fn resolve_model_selects_highest_bep44_seq_across_duplicate_tag_entries() {
        let server = MockServer::start().await;
        let stale = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "llama".into(),
            tag: "latest".into(),
            tags: vec!["latest".into(), "v1.0".into()],
            revision: "rev-old".into(),
            torrent_name: "llama".into(),
            infohash_v2: "11".repeat(32),
            infohash_v1: "11".repeat(20),
            total_bytes: 1024,
            priority_tier: 1,
            active_seeders: 10,
            formats: vec!["gguf".into()],
            safety: crate::manifest::SafetyAudit::inspect(["model.gguf"]),
            torrent_url: "/v1/models/swarm/old.torrent".into(),
            manifest_url: "/v1/models/swarm/old.manifest.json".into(),
            magnet_uri: "magnet:?xt=urn:btmh:12201111".into(),
            webseeds: vec![],
            bep44_record: Some(crate::manifest::Bep44Envelope {
                public_key_hex: "aa".repeat(32),
                salt_hex: hex::encode("pipe:acme/llama:latest"),
                seq: 2,
                value_bencode_hex: "00".into(),
                signature_hex: "bb".repeat(64),
            }),
            witnesses: vec![],
        };
        let mut fresh = stale.clone();
        fresh.revision = "rev-new".into();
        fresh.infohash_v2 = "22".repeat(32);
        fresh.infohash_v1 = "22".repeat(20);
        fresh.total_bytes = 2048;
        fresh.priority_tier = 2;
        fresh.active_seeders = 1;
        fresh.torrent_url = "/v1/models/swarm/new.torrent".into();
        fresh.manifest_url = "/v1/models/swarm/new.manifest.json".into();
        fresh.bep44_record.as_mut().unwrap().seq = 5;

        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [stale, fresh]
            })))
            .mount(&server)
            .await;

        let client = CatalogClient::new(server.uri()).unwrap();
        let resolved = client
            .resolve_model("acme", "llama", None)
            .await
            .unwrap()
            .expect("model must resolve");
        assert_eq!(resolved.revision, "rev-new");
        assert_eq!(resolved.infohash_v2, "22".repeat(32));

        // Alias release tags co-located on `latest` (`tags: ["latest", "v1.0"]`) must resolve via
        // both `resolve_model` and `resolve_model_by_ref` and request `?tag=v1.0` for manifest signing.
        let alias = client
            .resolve_model("acme", "llama", Some("v1.0"))
            .await
            .unwrap()
            .expect("alias tag v1.0 must resolve");
        assert_eq!(alias.tag, "v1.0");
        assert_eq!(alias.revision, "rev-new");
        assert_eq!(
            alias.manifest_url,
            "/v1/models/swarm/new.manifest.json?tag=v1.0"
        );
        let by_ref = client
            .resolve_model_by_ref("acme", "llama", "v1.0")
            .await
            .unwrap()
            .expect("alias tag v1.0 must resolve by ref");
        assert_eq!(by_ref.tag, "v1.0");
        assert_eq!(
            by_ref.manifest_url,
            "/v1/models/swarm/new.manifest.json?tag=v1.0"
        );
    }

    #[tokio::test]
    async fn turbo_lease_step2_402_invalid_payment_returns_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/leases"))
            .respond_with(ResponseTemplate::new(402).set_body_json(serde_json::json!({
                "code": "invalid_payment",
                "message": "payment signature verification failed: bad signature"
            })))
            .mount(&server)
            .await;

        let client = CatalogClient::new(server.uri()).unwrap();
        for cap in [None, Some(1_000_000)] {
            let err = client
                .request_turbo_lease(
                    10_000_000_000,
                    "44444444-4444-4444-4444-444444444444",
                    None,
                    None,
                    None,
                    Some("bad-payment-sig"),
                    cap,
                )
                .await
                .expect_err("Step-2 402 invalid_payment must return an error, not PaymentRequired");
            assert!(
                err.to_string()
                    .contains("Turbo lease payment rejected (402)"),
                "unexpected error for cap={cap:?}: {err}"
            );
            assert!(
                err.to_string().contains("bad signature"),
                "server detail must be preserved: {err}"
            );
        }
    }
}
