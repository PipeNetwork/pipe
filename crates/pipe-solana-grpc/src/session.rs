//! Lattice stream session enrollment (`POST /v1/solana/stream/session`).
//!
//! Security invariant: the customer's `psol_` API key is sent STRICTLY ONLY to `lattice_url`
//! over HTTPS/TLS (`Authorization: Bearer psol_...`) to exchange for a short-lived Witness-signed
//! `StreamSessionGrant` bound to our ephemeral in-memory Ed25519 mTLS keypair. The `psol_` API
//! key NEVER leaves this call and NEVER touches any Pipe Edge node.

use crate::crypto::EphemeralClientIdentity;
use crate::error::{Result, StreamError};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqDetachedSignatureDto {
    pub algorithm: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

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
    pub pq_signature: Option<PqDetachedSignatureDto>,
}

impl StreamSessionGrant {
    /// Encode the grant into the compact base64url header value for `x-pipe-stream-grant`.
    pub fn encode_header(&self) -> Result<String> {
        let json = serde_json::to_vec(self)
            .map_err(|e| StreamError::Protocol(format!("serialize StreamSessionGrant: {e}")))?;
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&json))
    }

    /// True if the grant is within `margin_ms` of expiring and should be renewed in the background.
    pub fn should_renew(&self, now_ms: i64, margin_ms: i64) -> bool {
        now_ms.saturating_add(margin_ms) >= self.expires_at_ms
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeNodeCandidate {
    pub node_pubkey: String,
    pub region: String,
    pub edge_ip: String,
    pub edge_port: u16,
    #[serde(default)]
    pub rtt_ms: Option<i32>,
    #[serde(default)]
    pub upstream_pop: String,
}

impl EdgeNodeCandidate {
    pub fn socket_addr_string(&self) -> String {
        let host = self.edge_ip.trim().trim_matches(|c| c == '[' || c == ']');
        if host.contains(':') {
            format!("[{host}]:{}", self.edge_port)
        } else {
            format!("{host}:{}", self.edge_port)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnrollmentResponse {
    pub grant: StreamSessionGrant,
    pub nodes: Vec<EdgeNodeCandidate>,
    #[serde(default)]
    pub gateway_fallback_url: Option<String>,
    #[serde(default)]
    pub trusted_origin_pubkeys: Vec<String>,
}

/// Exchange a customer's `psol_` API key + ephemeral mTLS Proof-of-Possession with Lattice
/// `POST /v1/solana/stream/session` for a short-lived signed `StreamSessionGrant` and GeoIP/RTT
/// ranked public-IP verified Pipe Edge node candidates.
pub async fn enroll_stream_session(
    lattice_url: &str,
    api_key: &str,
    identity: &EphemeralClientIdentity,
    region: Option<&str>,
    dual_stream: bool,
) -> Result<SessionEnrollmentResponse> {
    if api_key.trim().is_empty() {
        return Err(StreamError::Auth("api_key must not be empty".into()));
    }
    pipe_pq::tls::install_default();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| StreamError::Network(format!("build HTTP client: {e}")))?;

    let now_unix = chrono::Utc::now().timestamp();
    let pop_sig_hex = identity.sign_pop(now_unix);
    let mut payload = serde_json::json!({
        "client_pubkey": identity.pubkey_hex(),
        "pop_ts_unix": now_unix,
        "pop_sig_hex": pop_sig_hex,
        "dual_stream": dual_stream,
    });
    if let Some(r) = region.map(str::trim).filter(|s| !s.is_empty()) {
        payload["region"] = serde_json::Value::String(r.to_owned());
    }

    let url = format!(
        "{}/v1/solana/stream/session",
        lattice_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .header("authorization", format!("Bearer {}", api_key.trim()))
        .json(&payload)
        .send()
        .await
        .map_err(|e| StreamError::Network(format!("session enrollment request failed: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(StreamError::Auth(format!(
            "Lattice session enrollment returned HTTP {status}: {body}"
        )));
    }
    resp.json::<SessionEnrollmentResponse>()
        .await
        .map_err(|e| StreamError::Protocol(format!("decode session enrollment response: {e}")))
}
