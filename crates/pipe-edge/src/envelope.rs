//! Cryptographic Ed25519 envelopes for origin-signed cache responses/gRPC frames,
//! node-signed origin-fill requests, Tier-1 health probes, and canonical cache keys.

use crate::error::{EdgeError, Result};
use crate::policy::{
    classify_solana_rpc_method, require_pq_edge, trusted_pq_edge_witness_sha256, EdgeOriginRoute,
    MethodCacheRule,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use http::HeaderMap;
use pipe_pq::mldsa::{
    verify_mldsa65_hex, PqDetachedSignature, EDGE_HEALTH_MLDSA_DOMAIN, EDGE_ORIGIN_MLDSA_DOMAIN,
    EDGE_RESP_MLDSA_DOMAIN, ML_DSA_65_ALG,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const HDR_EDGE_KEY: &str = "x-pipe-edge-key";
pub const HDR_EDGE_ROUTE: &str = "x-pipe-edge-route";
pub const HDR_EDGE_SLOT: &str = "x-pipe-edge-slot";
pub const HDR_EDGE_ISSUED: &str = "x-pipe-edge-issued";
pub const HDR_EDGE_EXPIRES: &str = "x-pipe-edge-expires";
pub const HDR_EDGE_BODY_SHA256: &str = "x-pipe-edge-body-sha256";
pub const HDR_EDGE_WITNESS: &str = "x-pipe-edge-witness";
pub const HDR_EDGE_PUBKEY: &str = "x-pipe-edge-pubkey";
pub const HDR_EDGE_SIG: &str = "x-pipe-edge-sig";
pub const HDR_EDGE_PQ_PUBKEY: &str = "x-pipe-edge-pq-pubkey";
pub const HDR_EDGE_PQ_SIG: &str = "x-pipe-edge-pq-sig";
pub const HDR_EDGE_CACHE: &str = "x-pipe-edge-cache";
pub const HDR_EDGE_RAW: &str = "x-pipe-edge-raw";

pub const HDR_NODE_PUBKEY: &str = "x-pipe-node-pubkey";
pub const HDR_NODE_TS: &str = "x-pipe-node-ts";
pub const HDR_NODE_SIG: &str = "x-pipe-node-sig";
pub const HDR_NODE_PQ_PUBKEY: &str = "x-pipe-node-pq-pubkey";
pub const HDR_NODE_PQ_SIG: &str = "x-pipe-node-pq-sig";

const RESP_DOMAIN: &str = "pipe-edge-resp-v1\n";
const ORIGIN_REQ_DOMAIN: &str = "pipe-edge-origin-v1\n";
const HEALTH_DOMAIN: &str = "pipe-edge-health-v1\n";

/// Origin-signed metadata binding a cached REST/Solana RPC/gRPC response body to its exact
/// route, canonical cache key, HTTP/gRPC status, slot/version, and expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeEnvelope {
    pub route_id: String,
    pub cache_key: String,
    pub status: u16,
    pub slot: u64,
    pub issued_ms: i64,
    pub expires_ms: i64,
    pub body_sha256: String,
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    /// Optional FIPS 204 `ML-DSA-65` detached post-quantum co-signature over the exact envelope
    /// signing message (carried via `x-pipe-edge-pq-pubkey` / `x-pipe-edge-pq-sig`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

impl EdgeEnvelope {
    /// Sign response `body` with Pipe's origin hybrid Ed25519 + FIPS 204 ML-DSA-65 key.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        route_id: impl Into<String>,
        cache_key: impl Into<String>,
        status: u16,
        slot: u64,
        issued_ms: i64,
        expires_ms: i64,
        body: &[u8],
        witness_id: impl Into<String>,
        key: &SigningKey,
    ) -> Self {
        let route_id = route_id.into();
        let cache_key = cache_key.into();
        let witness_id = witness_id.into();
        let body_sha256 = sha256_hex(body);
        let msg = envelope_signing_message(
            &route_id,
            &cache_key,
            status,
            slot,
            issued_ms,
            expires_ms,
            &body_sha256,
        );
        let sig = key.sign(msg.as_bytes());
        let pq_signature = PqDetachedSignature::sign_mldsa65_from_root(
            EDGE_RESP_MLDSA_DOMAIN,
            &key.to_bytes(),
            msg.as_bytes(),
        )
        .ok();
        Self {
            route_id,
            cache_key,
            status,
            slot,
            issued_ms,
            expires_ms,
            body_sha256,
            witness_id,
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
            pq_signature,
        }
    }

    /// Strictly verify Ed25519 + ML-DSA-65 signatures, body SHA-256 digest, route/key binding, and freshness.
    pub fn verify(
        &self,
        body: &[u8],
        expected_route_id: &str,
        expected_cache_key: &str,
        expected_status: u16,
        trusted_pubkeys: &[String],
        now_ms: i64,
    ) -> Result<()> {
        self.verify_with_pq_pins(
            body,
            expected_route_id,
            expected_cache_key,
            expected_status,
            trusted_pubkeys,
            &trusted_pq_edge_witness_sha256(),
            require_pq_edge(),
            now_ms,
        )
    }

    /// Strictly verify Ed25519 + ML-DSA-65 signatures with explicit ML-DSA-65 SHA-256 public-key
    /// pins (preventing CRQC key-substitution attacks).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_pq_pins(
        &self,
        body: &[u8],
        expected_route_id: &str,
        expected_cache_key: &str,
        expected_status: u16,
        trusted_pubkeys: &[String],
        trusted_pq_sha256: &[String],
        require_pq: bool,
        now_ms: i64,
    ) -> Result<()> {
        if self.route_id != expected_route_id {
            return Err(EdgeError::Envelope(format!(
                "envelope route mismatch: expected '{expected_route_id}', got '{}'",
                self.route_id
            )));
        }
        if self.cache_key != expected_cache_key {
            return Err(EdgeError::Envelope("envelope cache_key mismatch".into()));
        }
        if self.status != expected_status {
            return Err(EdgeError::Envelope(format!(
                "envelope status mismatch: expected {expected_status}, got {}",
                self.status
            )));
        }
        if self.expires_ms <= now_ms {
            return Err(EdgeError::Envelope("envelope has expired".into()));
        }
        if self.issued_ms > self.expires_ms {
            return Err(EdgeError::Envelope(
                "envelope issued_ms exceeds expires_ms".into(),
            ));
        }
        const MAX_EDGE_ENVELOPE_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
        if self.expires_ms.saturating_sub(self.issued_ms) > MAX_EDGE_ENVELOPE_TTL_MS {
            return Err(EdgeError::Envelope(
                "envelope validity window exceeds 7d maximum".into(),
            ));
        }
        if self.issued_ms > now_ms.saturating_add(30_000) {
            return Err(EdgeError::Envelope(
                "envelope issued_ms is too far in the future".into(),
            ));
        }
        let actual_sha = sha256_hex(body);
        if !actual_sha.eq_ignore_ascii_case(&self.body_sha256) {
            return Err(EdgeError::Envelope(
                "response body SHA-256 does not match signed envelope".into(),
            ));
        }
        let revoked = pipe_bittorrent::manifest::revoked_witness_keys();
        let pk_norm = self.public_key_hex.trim().to_ascii_lowercase();
        if revoked.contains(&pk_norm) {
            return Err(EdgeError::Envelope(
                "envelope signer public key has been revoked".into(),
            ));
        }
        if !trusted_pubkeys
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&pk_norm))
        {
            return Err(EdgeError::Envelope(
                "envelope signer public key is not trusted".into(),
            ));
        }
        let msg = envelope_signing_message(
            &self.route_id,
            &self.cache_key,
            self.status,
            self.slot,
            self.issued_ms,
            self.expires_ms,
            &self.body_sha256,
        );
        verify_ed25519_strict(&pk_norm, &self.signature_hex, msg.as_bytes())?;
        let pq_pins: Vec<String> = pipe_bittorrent::manifest::filter_revoked_witness_keys(
            trusted_pq_sha256
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect(),
            &revoked,
        );
        // Fail closed: strict PQ mode MUST have valid 64-hex PQ witness pins (blocking
        // self-embedded rogue ML-DSA-65 pubkeys if Ed25519 is compromised), and malformed or
        // fully revoked non-empty `trusted_pq_sha256` must never silently degrade to unpinned.
        if (require_pq && pq_pins.is_empty())
            || (!trusted_pq_sha256.is_empty() && pq_pins.is_empty())
        {
            return Err(EdgeError::Envelope(
                "strict ML-DSA-65 verification requires at least one valid 64-hex trusted PQ witness pin"
                    .into(),
            ));
        }
        match &self.pq_signature {
            Some(pq) => {
                if pq.algorithm != ML_DSA_65_ALG {
                    return Err(EdgeError::Envelope(
                        "envelope PQ signature must use ML-DSA-65".into(),
                    ));
                }
                pq.verify(msg.as_bytes()).map_err(|_| {
                    EdgeError::Envelope("envelope ML-DSA-65 signature invalid".into())
                })?;
                let fp = pq.pubkey_sha256().map_err(|_| {
                    EdgeError::Envelope("envelope ML-DSA-65 public key malformed".into())
                })?;
                if revoked.contains(&fp) {
                    return Err(EdgeError::Envelope(
                        "envelope ML-DSA-65 public key has been revoked".into(),
                    ));
                }
                if !pq_pins.is_empty() && !pq_pins.contains(&fp) {
                    return Err(EdgeError::Envelope(
                        "envelope ML-DSA-65 public key is not in trusted PQ witness pins".into(),
                    ));
                }
            }
            None if require_pq || !pq_pins.is_empty() => {
                return Err(EdgeError::Envelope(
                    "envelope missing required ML-DSA-65 signature".into(),
                ));
            }
            None => {}
        }
        Ok(())
    }

    /// Parse `EdgeEnvelope` from HTTP headers or gRPC response metadata.
    pub fn from_headers(headers: &HeaderMap, status: u16) -> Result<Self> {
        let req_str = |name: &str| -> Result<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| EdgeError::Envelope(format!("missing required header '{name}'")))
        };
        let slot: u64 = req_str(HDR_EDGE_SLOT)?
            .parse()
            .map_err(|_| EdgeError::Envelope("invalid x-pipe-edge-slot".into()))?;
        let issued_ms: i64 = req_str(HDR_EDGE_ISSUED)?
            .parse()
            .map_err(|_| EdgeError::Envelope("invalid x-pipe-edge-issued".into()))?;
        let expires_ms: i64 = req_str(HDR_EDGE_EXPIRES)?
            .parse()
            .map_err(|_| EdgeError::Envelope("invalid x-pipe-edge-expires".into()))?;
        let has_pq_pk = headers.contains_key(HDR_EDGE_PQ_PUBKEY);
        let has_pq_sig = headers.contains_key(HDR_EDGE_PQ_SIG);
        let pq_signature = match (has_pq_pk, has_pq_sig) {
            (true, true) => {
                let pubkey_hex = req_str(HDR_EDGE_PQ_PUBKEY)?;
                let signature_hex = req_str(HDR_EDGE_PQ_SIG)?;
                Some(PqDetachedSignature {
                    algorithm: ML_DSA_65_ALG.into(),
                    pubkey_hex,
                    signature_hex,
                })
            }
            (false, false) => None,
            _ => {
                return Err(EdgeError::Envelope(
                    "partial ML-DSA-65 envelope headers (both pubkey and sig required)".into(),
                ))
            }
        };
        Ok(Self {
            route_id: req_str(HDR_EDGE_ROUTE)?,
            cache_key: req_str(HDR_EDGE_KEY)?,
            status,
            slot,
            issued_ms,
            expires_ms,
            body_sha256: req_str(HDR_EDGE_BODY_SHA256)?,
            witness_id: req_str(HDR_EDGE_WITNESS)?,
            public_key_hex: req_str(HDR_EDGE_PUBKEY)?,
            signature_hex: req_str(HDR_EDGE_SIG)?,
            pq_signature,
        })
    }

    /// Attach envelope headers onto an outgoing HTTP/gRPC `HeaderMap`.
    pub fn write_headers(&self, headers: &mut HeaderMap) {
        use http::header::HeaderName;
        let pairs = [
            (
                HeaderName::from_static(HDR_EDGE_ROUTE),
                self.route_id.as_str(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_KEY),
                self.cache_key.as_str(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_BODY_SHA256),
                self.body_sha256.as_str(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_WITNESS),
                self.witness_id.as_str(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_PUBKEY),
                self.public_key_hex.as_str(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_SIG),
                self.signature_hex.as_str(),
            ),
        ];
        for (hn, val) in pairs {
            if let Ok(hv) = http::HeaderValue::from_str(val) {
                headers.insert(hn, hv);
            }
        }
        if let Some(ref pq) = self.pq_signature {
            for (hn, val) in [
                (
                    HeaderName::from_static(HDR_EDGE_PQ_PUBKEY),
                    pq.pubkey_hex.as_str(),
                ),
                (
                    HeaderName::from_static(HDR_EDGE_PQ_SIG),
                    pq.signature_hex.as_str(),
                ),
            ] {
                if let Ok(hv) = http::HeaderValue::from_str(val) {
                    headers.insert(hn, hv);
                }
            }
        }
        let nums = [
            (
                HeaderName::from_static(HDR_EDGE_SLOT),
                self.slot.to_string(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_ISSUED),
                self.issued_ms.to_string(),
            ),
            (
                HeaderName::from_static(HDR_EDGE_EXPIRES),
                self.expires_ms.to_string(),
            ),
        ];
        for (hn, val) in nums {
            if let Ok(hv) = http::HeaderValue::from_str(&val) {
                headers.insert(hn, hv);
            }
        }
    }
}

fn envelope_signing_message(
    route_id: &str,
    cache_key: &str,
    status: u16,
    slot: u64,
    issued_ms: i64,
    expires_ms: i64,
    body_sha256: &str,
) -> String {
    format!(
        "{RESP_DOMAIN}{route_id}\n{cache_key}\n{status}\n{slot}\n{issued_ms}\n{expires_ms}\n{body_sha256}"
    )
}

/// Sign an origin-fill or upstream gRPC request so Pipe's origin authenticates the Pipe node.
pub fn sign_node_origin_request(
    node_key: &SigningKey,
    ts_unix: i64,
    route_id: &str,
    cache_key: &str,
) -> (String, String, String) {
    let pubkey_hex = hex::encode(node_key.verifying_key().to_bytes());
    let msg = format!("{ORIGIN_REQ_DOMAIN}{pubkey_hex}\n{ts_unix}\n{route_id}\n{cache_key}");
    let sig_hex = hex::encode(node_key.sign(msg.as_bytes()).to_bytes());
    (pubkey_hex, ts_unix.to_string(), sig_hex)
}

/// Verify an incoming node-signed origin-fill request (bounded to +-60s timestamp skew).
pub fn verify_node_origin_request(
    pubkey_hex: &str,
    ts_unix: i64,
    sig_hex: &str,
    route_id: &str,
    cache_key: &str,
    now_unix: i64,
) -> Result<()> {
    if now_unix.abs_diff(ts_unix) > 60 {
        return Err(EdgeError::Envelope(
            "node origin-fill timestamp outside 60s window".into(),
        ));
    }
    let pk_norm = pubkey_hex.trim().to_ascii_lowercase();
    let msg = format!("{ORIGIN_REQ_DOMAIN}{pk_norm}\n{ts_unix}\n{route_id}\n{cache_key}");
    verify_ed25519_strict(&pk_norm, sig_hex, msg.as_bytes())
}

/// Produce a FIPS 204 `ML-DSA-65` co-signature `(pq_pubkey_hex, pq_sig_hex)` for a node origin-fill request.
pub fn sign_node_origin_request_pq(
    node_key: &SigningKey,
    ts_unix: i64,
    route_id: &str,
    cache_key: &str,
) -> Option<(String, String)> {
    let pubkey_hex = hex::encode(node_key.verifying_key().to_bytes());
    let msg = format!("{ORIGIN_REQ_DOMAIN}{pubkey_hex}\n{ts_unix}\n{route_id}\n{cache_key}");
    PqDetachedSignature::sign_mldsa65_from_root(
        EDGE_ORIGIN_MLDSA_DOMAIN,
        &node_key.to_bytes(),
        msg.as_bytes(),
    )
    .ok()
    .map(|pq| (pq.pubkey_hex, pq.signature_hex))
}

/// Verify an incoming node-signed origin-fill ML-DSA-65 co-signature with optional PQ pubkey
/// SHA-256 fingerprint pinning (fail-closed against CRQC Ed25519 key-substitution when pinned).
#[allow(clippy::too_many_arguments)]
pub fn verify_node_origin_request_pq_pinned(
    pubkey_hex: &str,
    pq_pubkey_hex: &str,
    pq_sig_hex: &str,
    ts_unix: i64,
    route_id: &str,
    cache_key: &str,
    now_unix: i64,
    expected_pq_sha256: Option<&str>,
) -> Result<()> {
    if now_unix.abs_diff(ts_unix) > 60 {
        return Err(EdgeError::Envelope(
            "node origin-fill timestamp outside 60s window".into(),
        ));
    }
    let pk_norm = pubkey_hex.trim().to_ascii_lowercase();
    let msg = format!("{ORIGIN_REQ_DOMAIN}{pk_norm}\n{ts_unix}\n{route_id}\n{cache_key}");
    verify_mldsa65_hex(pq_pubkey_hex, pq_sig_hex, msg.as_bytes())
        .map_err(|_| EdgeError::Envelope("node origin-fill ML-DSA-65 signature invalid".into()))?;
    if let Some(pin) = expected_pq_sha256 {
        let pin_norm = pin.trim().to_ascii_lowercase();
        if pin_norm.len() != 64 || !pin_norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EdgeError::Envelope(
                "invalid expected node PQ pubkey SHA-256 pin".into(),
            ));
        }
        let actual_fp = PqDetachedSignature {
            algorithm: ML_DSA_65_ALG.into(),
            pubkey_hex: pq_pubkey_hex.trim().to_owned(),
            signature_hex: pq_sig_hex.trim().to_owned(),
        }
        .pubkey_sha256()
        .map_err(|_| EdgeError::Envelope("malformed node ML-DSA-65 public key".into()))?;
        if actual_fp != pin_norm {
            return Err(EdgeError::Envelope(
                "node origin-fill ML-DSA-65 public key does not match pinned fingerprint".into(),
            ));
        }
    }
    Ok(())
}

/// Verify an incoming node-signed origin-fill ML-DSA-65 co-signature.
pub fn verify_node_origin_request_pq(
    pubkey_hex: &str,
    pq_pubkey_hex: &str,
    pq_sig_hex: &str,
    ts_unix: i64,
    route_id: &str,
    cache_key: &str,
    now_unix: i64,
) -> Result<()> {
    verify_node_origin_request_pq_pinned(
        pubkey_hex,
        pq_pubkey_hex,
        pq_sig_hex,
        ts_unix,
        route_id,
        cache_key,
        now_unix,
        None,
    )
}

/// Sign a Tier-1 edge health probe nonce proving the responder owns `node-key.ed25519`.
pub fn sign_health_challenge(
    node_key: &SigningKey,
    nonce: &str,
    edge_port: u16,
    ts_unix: i64,
) -> (String, String) {
    let pubkey_hex = hex::encode(node_key.verifying_key().to_bytes());
    let msg = format!("{HEALTH_DOMAIN}{pubkey_hex}\n{nonce}\n{edge_port}\n{ts_unix}");
    let sig_hex = hex::encode(node_key.sign(msg.as_bytes()).to_bytes());
    (pubkey_hex, sig_hex)
}

/// Produce a FIPS 204 `ML-DSA-65` co-signature `(pq_pubkey_hex, pq_sig_hex)` for `/_pipe/edge/health`.
pub fn sign_health_challenge_pq(
    node_key: &SigningKey,
    nonce: &str,
    edge_port: u16,
    ts_unix: i64,
) -> Option<(String, String)> {
    let pubkey_hex = hex::encode(node_key.verifying_key().to_bytes());
    let msg = format!("{HEALTH_DOMAIN}{pubkey_hex}\n{nonce}\n{edge_port}\n{ts_unix}");
    PqDetachedSignature::sign_mldsa65_from_root(
        EDGE_HEALTH_MLDSA_DOMAIN,
        &node_key.to_bytes(),
        msg.as_bytes(),
    )
    .ok()
    .map(|pq| (pq.pubkey_hex, pq.signature_hex))
}

/// Verify a Tier-1 edge health probe ML-DSA-65 co-signature with optional PQ pubkey SHA-256
/// fingerprint pinning.
#[allow(clippy::too_many_arguments)]
pub fn verify_health_challenge_pq_pinned(
    pubkey_hex: &str,
    pq_pubkey_hex: &str,
    pq_sig_hex: &str,
    nonce: &str,
    edge_port: u16,
    ts_unix: i64,
    now_unix: i64,
    expected_pq_sha256: Option<&str>,
) -> Result<()> {
    if now_unix.abs_diff(ts_unix) > 60 {
        return Err(EdgeError::Envelope("health probe timestamp stale".into()));
    }
    let pk_norm = pubkey_hex.trim().to_ascii_lowercase();
    let msg = format!("{HEALTH_DOMAIN}{pk_norm}\n{nonce}\n{edge_port}\n{ts_unix}");
    verify_mldsa65_hex(pq_pubkey_hex, pq_sig_hex, msg.as_bytes())
        .map_err(|_| EdgeError::Envelope("health probe ML-DSA-65 signature invalid".into()))?;
    if let Some(pin) = expected_pq_sha256 {
        let pin_norm = pin.trim().to_ascii_lowercase();
        if pin_norm.len() != 64 || !pin_norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EdgeError::Envelope(
                "invalid expected health PQ pubkey SHA-256 pin".into(),
            ));
        }
        let actual_fp = PqDetachedSignature {
            algorithm: ML_DSA_65_ALG.into(),
            pubkey_hex: pq_pubkey_hex.trim().to_owned(),
            signature_hex: pq_sig_hex.trim().to_owned(),
        }
        .pubkey_sha256()
        .map_err(|_| EdgeError::Envelope("malformed health ML-DSA-65 public key".into()))?;
        if actual_fp != pin_norm {
            return Err(EdgeError::Envelope(
                "health probe ML-DSA-65 public key does not match pinned fingerprint".into(),
            ));
        }
    }
    Ok(())
}

/// Verify a Tier-1 edge health probe ML-DSA-65 co-signature.
pub fn verify_health_challenge_pq(
    pubkey_hex: &str,
    pq_pubkey_hex: &str,
    pq_sig_hex: &str,
    nonce: &str,
    edge_port: u16,
    ts_unix: i64,
    now_unix: i64,
) -> Result<()> {
    verify_health_challenge_pq_pinned(
        pubkey_hex,
        pq_pubkey_hex,
        pq_sig_hex,
        nonce,
        edge_port,
        ts_unix,
        now_unix,
        None,
    )
}

/// Verify a Tier-1 edge health probe response against expected `node_pubkey` and `nonce`.
pub fn verify_health_challenge(
    pubkey_hex: &str,
    nonce: &str,
    edge_port: u16,
    ts_unix: i64,
    sig_hex: &str,
    now_unix: i64,
) -> Result<()> {
    if now_unix.abs_diff(ts_unix) > 60 {
        return Err(EdgeError::Envelope("health probe timestamp stale".into()));
    }
    let pk_norm = pubkey_hex.trim().to_ascii_lowercase();
    let msg = format!("{HEALTH_DOMAIN}{pk_norm}\n{nonce}\n{edge_port}\n{ts_unix}");
    verify_ed25519_strict(&pk_norm, sig_hex, msg.as_bytes())
}

pub fn verify_ed25519_strict(pubkey_hex: &str, sig_hex: &str, msg: &[u8]) -> Result<()> {
    let pk_bytes: [u8; 32] = hex::decode(pubkey_hex.trim())
        .map_err(|_| EdgeError::Envelope("invalid Ed25519 public key hex".into()))?
        .try_into()
        .map_err(|_| EdgeError::Envelope("Ed25519 public key must be 32 bytes".into()))?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex.trim())
        .map_err(|_| EdgeError::Envelope("invalid Ed25519 signature hex".into()))?
        .try_into()
        .map_err(|_| EdgeError::Envelope("Ed25519 signature must be 64 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| EdgeError::Envelope("malformed Ed25519 public key".into()))?;
    vk.verify_strict(msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| EdgeError::Envelope("Ed25519 signature verification failed".into()))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(pipe_pq::sha256(data))
}

/// Strictly validate an HTTP/gRPC path against dot-segment, backslash, control-character,
/// duplicate-slash, and percent-encoded (`%2e`, `%2f`, `%5c`, `%00`–`%1f`, `%7f`) prefix bypasses.
pub fn is_safe_edge_http_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.len() > 2048
        || path.contains("..")
        || path.contains('\\')
        || path.contains("//")
        || path.contains("/./")
        || path.ends_with("/.")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(h), Some(l)) = (hi, lo) else {
                return false;
            };
            let decoded = ((h << 4) | l) as u8;
            if decoded < 0x20
                || decoded == 0x7f
                || decoded == b'.'
                || decoded == b'/'
                || decoded == b'\\'
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// Canonicalize a REST query string using a stable key-only sort (preserving relative order of
/// duplicate query keys) so cache keys and upstream forwarded queries are 100% consistent.
pub fn canonicalize_rest_query(query: Option<&str>) -> String {
    let mut pairs: Vec<&str> = query
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
        .collect();
    pairs.sort_by(|a, b| {
        let ka = a.split('=').next().unwrap_or("");
        let kb = b.split('=').next().unwrap_or("");
        ka.cmp(kb)
    });
    pairs.join("&")
}

/// Deterministic REST cache key with stable canonicalized query pairs and path-traversal rejection.
pub fn rest_cache_key(
    route_id: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
) -> Result<String> {
    if !is_safe_edge_http_path(path) {
        return Err(EdgeError::Rejected(format!(
            "invalid REST cache path '{path}'"
        )));
    }
    let canonical_q = canonicalize_rest_query(query);
    let mut h = pipe_pq::Sha256Hasher::new();
    h.update(b"rest\n");
    h.update(route_id.as_bytes());
    h.update(b"\n");
    h.update(method.to_ascii_uppercase().as_bytes());
    h.update(b"\n");
    h.update(path.as_bytes());
    h.update(b"\n");
    h.update(canonical_q.as_bytes());
    Ok(hex::encode(h.finalize()))
}

/// Normalize a JSON number to match standard `serde_json` (without `arbitrary_precision`, as
/// compiled in `lattice` / `edge-origin-signer`) so equivalent numeric spellings (`1E3`, `2.50`,
/// `-0`, `1.0e-7`, `100000000000000000000`) always yield identical canonical bytes and cache keys.
fn canonicalize_json_number(n: &serde_json::Number) -> Option<serde_json::Number> {
    let raw = n.to_string();
    if raw == "-0" {
        return serde_json::to_string(&-0.0_f64)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Number>(&s).ok());
    }
    if !raw.contains('.') && !raw.contains('e') && !raw.contains('E') {
        if let Some(u) = n.as_u64() {
            return Some(serde_json::Number::from(u));
        }
        if let Some(i) = n.as_i64() {
            return Some(serde_json::Number::from(i));
        }
    }
    let f = n.as_f64()?;
    if !f.is_finite() {
        return None;
    }
    serde_json::to_string(&f)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Number>(&s).ok())
}

fn canonicalize_json_strict(val: &Value) -> Option<Value> {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), canonicalize_json_strict(&map[k])?);
            }
            Some(Value::Object(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(canonicalize_json_strict(item)?);
            }
            Some(Value::Array(out))
        }
        Value::Number(n) => Some(Value::Number(canonicalize_json_number(n)?)),
        other => Some(other.clone()),
    }
}

/// Canonical JSON serialization with recursively sorted object keys and normalized numbers so
/// equivalent JSON-RPC params objects produce the exact same cache key regardless of key order or
/// numeric spelling (`serde_json/arbitrary_precision` vs standard `serde_json`).
pub fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        Value::Number(n) => canonicalize_json_number(n)
            .map(Value::Number)
            .unwrap_or_else(|| Value::Number(n.clone())),
        other => other.clone(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolanaRpcClassification {
    Cacheable {
        cache_key: String,
        method: String,
        ttl_ms: u64,
        immutable: bool,
        caller_id: Value,
        /// Canonical JSON-RPC request bytes with `"id": 0` for shared origin-signed caching.
        canonical_upstream_body: Vec<u8>,
    },
    Bypass {
        reason: String,
    },
}

/// Inspect a Solana JSON-RPC request body, classify it, and compute a canonical cache key.
/// Batch arrays, malformed JSON, writes (`sendTransaction`/`simulateTransaction`), and unknown
/// methods always classify as `Bypass`.
pub fn classify_and_key_solana_rpc(
    route: &EdgeOriginRoute,
    body: &[u8],
) -> SolanaRpcClassification {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return SolanaRpcClassification::Bypass {
            reason: "invalid JSON-RPC payload".into(),
        };
    };
    let Some(obj) = val.as_object() else {
        return SolanaRpcClassification::Bypass {
            reason: "JSON-RPC batch or non-object request bypasses edge cache".into(),
        };
    };
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return SolanaRpcClassification::Bypass {
            reason: "missing JSON-RPC method".into(),
        };
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Array(vec![]));
    let commitment = extract_solana_commitment(&params);
    let rule = classify_solana_rpc_method(method, commitment.as_deref(), &route.method_rules);
    let (ttl_ms, immutable) = match rule {
        MethodCacheRule::Immutable(ms) => (ms, true),
        MethodCacheRule::ShortMs(ms) => (ms, false),
        MethodCacheRule::Bypass => {
            return SolanaRpcClassification::Bypass {
                reason: format!("method '{method}' is configured to bypass edge cache"),
            };
        }
    };
    // JSON-RPC 2.0 §4 restricts `id` to String | Number | Null; reject arbitrary objects/arrays,
    // oversized strings, and arbitrary-precision / non-64-bit numbers (enabled via workspace
    // `serde_json/arbitrary_precision`) so untrusted callers cannot reflect large unverified
    // payloads inside edge-signed responses.
    let caller_id = match obj.get("id") {
        None | Some(Value::Null) => Value::Null,
        Some(Value::Number(n)) if (n.is_i64() || n.is_u64()) && n.to_string().len() <= 32 => {
            Value::Number(n.clone())
        }
        Some(Value::String(s)) if s.len() <= 128 => Value::String(s.clone()),
        Some(_) => {
            return SolanaRpcClassification::Bypass {
                reason: "invalid or oversized JSON-RPC id".into(),
            };
        }
    };
    let Some(canonical_params) = canonicalize_json_strict(&params) else {
        return SolanaRpcClassification::Bypass {
            reason: "JSON-RPC params contain out-of-range non-finite number".into(),
        };
    };
    let canonical_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": method,
        "params": canonical_params,
    });
    let Ok(canonical_upstream_body) = serde_json::to_vec(&canonical_req) else {
        return SolanaRpcClassification::Bypass {
            reason: "failed to canonicalize JSON-RPC request".into(),
        };
    };
    let mut h = pipe_pq::Sha256Hasher::new();
    h.update(b"solana-rpc\n");
    h.update(route.route_id.as_bytes());
    h.update(b"\n");
    h.update(&canonical_upstream_body);
    SolanaRpcClassification::Cacheable {
        cache_key: hex::encode(h.finalize()),
        method: method.to_owned(),
        ttl_ms,
        immutable,
        caller_id,
        canonical_upstream_body,
    }
}

fn extract_solana_commitment(params: &Value) -> Option<String> {
    match params {
        Value::Array(items) => {
            for item in items.iter().rev() {
                if let Some(c) = item
                    .as_object()
                    .and_then(|o| o.get("commitment"))
                    .and_then(Value::as_str)
                {
                    return Some(c.to_owned());
                }
            }
            None
        }
        Value::Object(map) => map
            .get("commitment")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        _ => None,
    }
}

fn skip_json_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Scan a JSON string starting at opening `"` (`b[pos] == b'"'`).
/// Returns `(end_after_closing_quote, contains_backslash)`.
fn scan_json_string(b: &[u8], pos: usize) -> Option<(usize, bool)> {
    if b.get(pos) != Some(&b'"') {
        return None;
    }
    let mut i = pos + 1;
    let mut has_escape = false;
    while i < b.len() {
        match b[i] {
            b'"' => return Some((i + 1, has_escape)),
            b'\\' => {
                has_escape = true;
                i += 2;
            }
            _ => i += 1,
        }
    }
    None
}

/// Skip a single complete JSON value starting at `pos` (after leading whitespace).
fn skip_json_value(b: &[u8], pos: usize) -> Option<usize> {
    let &first = b.get(pos)?;
    match first {
        b'"' => scan_json_string(b, pos).map(|(end, _)| end),
        b'{' | b'[' => {
            let mut depth: usize = 1;
            let mut i = pos + 1;
            while i < b.len() && depth > 0 {
                match b[i] {
                    b'"' => {
                        let (end, _) = scan_json_string(b, i)?;
                        i = end;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if depth == 0 {
                Some(i)
            } else {
                None
            }
        }
        _ => {
            let mut i = pos;
            while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                i += 1;
            }
            (i > pos).then_some(i)
        }
    }
}

/// Locate the byte span `(val_start, val_end)` of the top-level `"id"` member's value inside a
/// JSON object without constructing a `serde_json::Value` DOM for multi-MiB `"result"` payloads.
/// Returns `None` when `"id"` is absent, escaped (e.g. `\u0069d`), or malformed so the caller
/// falls back cleanly to `serde_json`.
pub fn find_top_level_json_id_value_span(b: &[u8]) -> Option<(usize, usize)> {
    let mut i = skip_json_ws(b, 0);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i = skip_json_ws(b, i + 1);
    if b.get(i) == Some(&b'}') {
        return None;
    }
    let mut found: Option<(usize, usize)> = None;
    loop {
        let key_start = i;
        let (key_end, has_escape) = scan_json_string(b, key_start)?;
        let key_raw = &b[key_start + 1..key_end - 1];
        if has_escape && key_raw.len() <= 16 {
            return None;
        }
        i = skip_json_ws(b, key_end);
        if b.get(i) != Some(&b':') {
            return None;
        }
        let val_start = skip_json_ws(b, i + 1);
        let val_end = skip_json_value(b, val_start)?;
        if !has_escape && key_raw == b"id" {
            // Reject duplicate top-level `"id"` keys by falling back to `serde_json`.
            if found.is_some() {
                return None;
            }
            found = Some((val_start, val_end));
        }
        i = skip_json_ws(b, val_end);
        match b.get(i) {
            Some(&b',') => {
                i = skip_json_ws(b, i + 1);
            }
            Some(&b'}') => return found,
            _ => return None,
        }
    }
}

/// Zero-copy 3-slice variant of [`rewrite_jsonrpc_id`] using an optional precomputed top-level
/// `"id"` value span (`Some(Some((s, e)))` = O(1) splice with zero body scanning, `Some(None)` =
/// known absent/escaped/duplicate, `None` = scan `canonical_body` on demand).
pub fn rewrite_jsonrpc_id_slices_with_span(
    canonical_body: &bytes::Bytes,
    caller_id: &Value,
    precomputed_span: Option<Option<(usize, usize)>>,
) -> (Vec<bytes::Bytes>, usize) {
    if caller_id.as_i64() == Some(0) {
        let len = canonical_body.len();
        return (vec![canonical_body.clone()], len);
    }
    let span = match precomputed_span {
        Some(Some((start, end))) if start <= end && end <= canonical_body.len() => {
            Some((start, end))
        }
        Some(_) => None,
        None => find_top_level_json_id_value_span(canonical_body),
    };
    if let (Some((start, end)), Ok(id_bytes)) = (span, serde_json::to_vec(caller_id)) {
        if &canonical_body[start..end] == id_bytes.as_slice() {
            let len = canonical_body.len();
            return (vec![canonical_body.clone()], len);
        }
        let id_buf = bytes::Bytes::from(id_bytes);
        let total_len = start + id_buf.len() + (canonical_body.len() - end);
        let mut slices = Vec::with_capacity(3);
        if start > 0 {
            slices.push(canonical_body.slice(..start));
        }
        slices.push(id_buf);
        if end < canonical_body.len() {
            slices.push(canonical_body.slice(end..));
        }
        return (slices, total_len);
    }
    let fallback = bytes::Bytes::from(rewrite_jsonrpc_id(canonical_body, caller_id));
    let len = fallback.len();
    (vec![fallback], len)
}

/// Zero-copy 3-slice variant of [`rewrite_jsonrpc_id`] returning `(slices, total_len)` backed by
/// refcounted slices of `canonical_body`, eliminating 16 MiB per-hit heap copies on `getBlock` /
/// `getProgramAccounts` cache hits.
pub fn rewrite_jsonrpc_id_slices(
    canonical_body: &bytes::Bytes,
    caller_id: &Value,
) -> (Vec<bytes::Bytes>, usize) {
    rewrite_jsonrpc_id_slices_with_span(canonical_body, caller_id, None)
}

/// Rewrite ONLY the outer JSON-RPC `"id"` field so callers sharing a canonical cached response
/// receive their own request `"id"`. Uses a zero-DOM byte splice on the top-level `"id"` span to
/// avoid parsing and re-serializing multi-MiB Solana `getBlock`/`getProgramAccounts` payloads on
/// every cache hit, falling back to `serde_json` only if `"id"` is absent or escaped.
pub fn rewrite_jsonrpc_id(canonical_body: &[u8], caller_id: &Value) -> Vec<u8> {
    if caller_id.as_i64() == Some(0) {
        return canonical_body.to_vec();
    }
    if let (Some((start, end)), Ok(id_bytes)) = (
        find_top_level_json_id_value_span(canonical_body),
        serde_json::to_vec(caller_id),
    ) {
        if &canonical_body[start..end] == id_bytes.as_slice() {
            return canonical_body.to_vec();
        }
        let mut out = Vec::with_capacity(canonical_body.len() - (end - start) + id_bytes.len());
        out.extend_from_slice(&canonical_body[..start]);
        out.extend_from_slice(&id_bytes);
        out.extend_from_slice(&canonical_body[end..]);
        return out;
    }
    let Ok(mut val) = serde_json::from_slice::<Value>(canonical_body) else {
        return canonical_body.to_vec();
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert("id".into(), caller_id.clone());
        if let Ok(bytes) = serde_json::to_vec(&val) {
            return bytes;
        }
    }
    canonical_body.to_vec()
}

/// Deterministic cache key for unary gRPC reads (`/{package.Service}/{Method}` + raw frame bytes).
pub fn grpc_unary_cache_key(route_id: &str, grpc_path: &str, request_bytes: &[u8]) -> String {
    let mut h = pipe_pq::Sha256Hasher::new();
    h.update(b"grpc-unary\n");
    h.update(route_id.as_bytes());
    h.update(b"\n");
    h.update(grpc_path.as_bytes());
    h.update(b"\n");
    h.update(&pipe_pq::sha256(request_bytes));
    hex::encode(h.finalize())
}

/// Deterministic fan-out hub key for server-streaming gRPC subscriptions.
pub fn grpc_stream_feed_key(route_id: &str, grpc_path: &str, subscribe_frame: &[u8]) -> String {
    let mut h = pipe_pq::Sha256Hasher::new();
    h.update(b"grpc-stream\n");
    h.update(route_id.as_bytes());
    h.update(b"\n");
    h.update(grpc_path.as_bytes());
    h.update(b"\n");
    h.update(&pipe_pq::sha256(subscribe_frame));
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::EdgeRouteKind;
    use std::collections::BTreeMap;

    #[test]
    fn edge_envelope_verifies_and_rejects_tamper_wrong_route_and_expiry() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let pk = hex::encode(key.verifying_key().to_bytes());
        let body = br#"{"jsonrpc":"2.0","result":{"slot":12345},"id":0}"#;
        let now = 1_800_000_000_000i64;
        let env = EdgeEnvelope::sign(
            "solana-rpc",
            "abc123",
            200,
            12345,
            now,
            now + 5_000,
            body,
            "w1",
            &key,
        );
        env.verify(
            body,
            "solana-rpc",
            "abc123",
            200,
            std::slice::from_ref(&pk),
            now + 100,
        )
        .unwrap();

        // Header roundtrip (including ML-DSA-65 post-quantum headers)
        assert!(env.pq_signature.is_some());
        let mut headers = HeaderMap::new();
        env.write_headers(&mut headers);
        assert!(headers.contains_key(HDR_EDGE_PQ_PUBKEY));
        assert!(headers.contains_key(HDR_EDGE_PQ_SIG));
        let parsed = EdgeEnvelope::from_headers(&headers, 200).unwrap();
        assert_eq!(parsed, env);

        // Tampered ML-DSA-65 signature fails closed even when Ed25519 is intact
        let mut bad_pq = env.clone();
        bad_pq.pq_signature.as_mut().unwrap().signature_hex = "00".repeat(3309);
        assert!(bad_pq
            .verify(
                body,
                "solana-rpc",
                "abc123",
                200,
                std::slice::from_ref(&pk),
                now + 100
            )
            .is_err());

        // CRQC Ed25519 key-substitution attack: valid Ed25519 + fresh attacker ML-DSA-65 key
        // MUST fail when trusted PQ witness SHA-256 fingerprint is pinned!
        let pq_fp = env.pq_signature.as_ref().unwrap().pubkey_sha256().unwrap();
        env.verify_with_pq_pins(
            body,
            "solana-rpc",
            "abc123",
            200,
            std::slice::from_ref(&pk),
            std::slice::from_ref(&pq_fp),
            true,
            now + 100,
        )
        .unwrap();
        let mut sub_pq = env.clone();
        let msg = envelope_signing_message(
            &sub_pq.route_id,
            &sub_pq.cache_key,
            sub_pq.status,
            sub_pq.slot,
            sub_pq.issued_ms,
            sub_pq.expires_ms,
            &sub_pq.body_sha256,
        );
        sub_pq.pq_signature = Some(
            PqDetachedSignature::sign_mldsa65_from_root(
                EDGE_RESP_MLDSA_DOMAIN,
                &[0xDDu8; 32],
                msg.as_bytes(),
            )
            .unwrap(),
        );
        assert!(
            sub_pq
                .verify_with_pq_pins(
                    body,
                    "solana-rpc",
                    "abc123",
                    200,
                    std::slice::from_ref(&pk),
                    std::slice::from_ref(&pq_fp),
                    true,
                    now + 100,
                )
                .is_err(),
            "CRQC Ed25519 key substitution with untrusted ML-DSA-65 key must fail"
        );

        // Partial PQ header fails closed
        let mut partial_headers = headers.clone();
        partial_headers.remove(HDR_EDGE_PQ_SIG);
        assert!(EdgeEnvelope::from_headers(&partial_headers, 200).is_err());

        // Tampered body fails
        assert!(env
            .verify(
                br#"{"jsonrpc":"2.0","result":{"slot":99999},"id":0}"#,
                "solana-rpc",
                "abc123",
                200,
                std::slice::from_ref(&pk),
                now + 100
            )
            .is_err());

        // Expired fails
        assert!(env
            .verify(
                body,
                "solana-rpc",
                "abc123",
                200,
                std::slice::from_ref(&pk),
                now + 6_000
            )
            .is_err());

        // Route mismatch fails
        assert!(env
            .verify(body, "other-route", "abc123", 200, &[pk], now + 100)
            .is_err());
    }

    #[test]
    fn solana_rpc_canonicalization_shares_keys_across_ids_and_bypasses_writes() {
        let route = EdgeOriginRoute {
            route_id: "solana-rpc".into(),
            kind: EdgeRouteKind::SolanaJsonRpc,
            upstream_url: "https://rpc.pipedev.network".into(),
            path_prefix: String::new(),
            default_ttl_ms: 1000,
            max_entry_bytes: 1024 * 1024,
            allow_direct_non_tls: true,
            method_rules: BTreeMap::new(),
        };
        let req_a = br#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[100,{"maxSupportedTransactionVersion":0,"commitment":"finalized"}]}"#;
        let req_b = br#"{"jsonrpc":"2.0","id":"req-99","method":"getBlock","params":[100,{"commitment":"finalized","maxSupportedTransactionVersion":0}]}"#;
        let ca = classify_and_key_solana_rpc(&route, req_a);
        let cb = classify_and_key_solana_rpc(&route, req_b);
        match (ca, cb) {
            (
                SolanaRpcClassification::Cacheable {
                    cache_key: ka,
                    immutable: ia,
                    ..
                },
                SolanaRpcClassification::Cacheable {
                    cache_key: kb,
                    immutable: ib,
                    caller_id,
                    ..
                },
            ) => {
                assert_eq!(
                    ka, kb,
                    "reordered JSON params & different ids must share cache key"
                );
                assert!(ia && ib);
                assert_eq!(caller_id, Value::from("req-99"));
            }
            other => panic!("expected Cacheable, got {other:?}"),
        }

        // Write bypass
        let send_tx = br#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AQ=="]}"#;
        assert!(matches!(
            classify_and_key_solana_rpc(&route, send_tx),
            SolanaRpcClassification::Bypass { .. }
        ));

        // Batch bypass
        let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"getSlot"}]"#;
        assert!(matches!(
            classify_and_key_solana_rpc(&route, batch),
            SolanaRpcClassification::Bypass { .. }
        ));

        // ID rewrite preserves result and nested `"id"` keys inside `"result"`
        let rewritten = rewrite_jsonrpc_id(
            br#"{"jsonrpc":"2.0","result":42,"id":0}"#,
            &Value::from("caller-7"),
        );
        let v: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(v["id"], "caller-7");
        assert_eq!(v["result"], 42);

        // Nested `"id"` keys and escaped quotes inside `"result"` MUST remain untouched
        let nested = br#"{"jsonrpc":"2.0","result":{"id":999,"note":"hello \"id\":0 \\","arr":[{"id":"inner"}]},"id": 0 }"#;
        let rewritten_nested = rewrite_jsonrpc_id(nested, &Value::from(4242));
        let vn: Value = serde_json::from_slice(&rewritten_nested).unwrap();
        assert_eq!(vn["id"], 4242);
        assert_eq!(vn["result"]["id"], 999);
        assert_eq!(vn["result"]["note"], "hello \"id\":0 \\");
        assert_eq!(vn["result"]["arr"][0]["id"], "inner");

        // Leading `"id"` fast path + missing `"id"` fallback
        let leading = br#"{"id":"old","jsonrpc":"2.0","result":{"id":7}}"#;
        let rl = rewrite_jsonrpc_id(leading, &Value::from("new\"id"));
        let vl: Value = serde_json::from_slice(&rl).unwrap();
        assert_eq!(vl["id"], "new\"id");
        assert_eq!(vl["result"]["id"], 7);

        let missing_id = br#"{"jsonrpc":"2.0","result":123}"#;
        let rm = rewrite_jsonrpc_id(missing_id, &Value::from(9));
        let vm: Value = serde_json::from_slice(&rm).unwrap();
        assert_eq!(vm["id"], 9);
        assert_eq!(vm["result"], 123);
    }

    #[test]
    fn rest_cache_key_sorts_query_and_rejects_traversal() {
        let k1 = rest_cache_key("pipe-api", "GET", "/v1/tokens", Some("b=2&a=1")).unwrap();
        let k2 = rest_cache_key("pipe-api", "get", "/v1/tokens", Some("a=1&b=2")).unwrap();
        assert_eq!(k1, k2);
        // Duplicate query keys preserve caller order while distinct keys sort deterministically
        assert_eq!(canonicalize_rest_query(Some("b=2&a=2&a=1")), "a=2&a=1&b=2");
        assert_ne!(
            rest_cache_key("pipe-api", "GET", "/v1/tokens", Some("a=1&a=2")).unwrap(),
            rest_cache_key("pipe-api", "GET", "/v1/tokens", Some("a=2&a=1")).unwrap(),
        );
        // Reject raw and percent-encoded path traversal, double slashes, and malformed escapes
        for bad in [
            "/v1/../secret",
            "/v1/%2e%2e/secret",
            "/v1/%2E%2E/secret",
            "/v1/foo%2fbar",
            "/v1/foo%5cbar",
            "/v1//secret",
            "/v1/./secret",
            "/v1/.",
            "/v1/%00null",
            "/v1/%ZZbad",
            "/v1/%2",
        ] {
            assert!(
                !is_safe_edge_http_path(bad),
                "expected unsafe edge path rejected: {bad}"
            );
            assert!(rest_cache_key("pipe-api", "GET", bad, None).is_err());
        }
        // Zero-copy slice rewriter matches full rewrite_jsonrpc_id byte-for-byte
        let raw = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","result":{"id":7},"id":0}"#);
        let (slices, total_len) = rewrite_jsonrpc_id_slices(&raw, &Value::from("req-42"));
        let joined: Vec<u8> = slices.into_iter().flat_map(|b| b.to_vec()).collect();
        assert_eq!(joined.len(), total_len);
        assert_eq!(joined, rewrite_jsonrpc_id(&raw, &Value::from("req-42")));
        // Duplicate top-level "id" fields must force full serde fallback (returning None from fast span)
        let dup_raw = br#"{"jsonrpc":"2.0","id":1,"result":42,"id":0}"#;
        assert!(find_top_level_json_id_value_span(dup_raw).is_none());
        let dup_rewritten: Value =
            serde_json::from_slice(&rewrite_jsonrpc_id(dup_raw, &Value::from("req-99"))).unwrap();
        assert_eq!(dup_rewritten["id"], "req-99");
    }

    #[test]
    fn timestamp_verification_handles_i64_min_and_max_without_overflow_panic() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        assert!(verify_health_challenge(
            &pk_hex,
            "n1",
            8080,
            i64::MIN,
            &"00".repeat(64),
            1_700_000_000
        )
        .is_err());
        assert!(
            verify_health_challenge(&pk_hex, "n1", 8080, i64::MAX, &"00".repeat(64), -10).is_err()
        );
        assert!(verify_health_challenge_pq(
            &pk_hex,
            &"00".repeat(32),
            &"00".repeat(32),
            "n1",
            8080,
            i64::MIN,
            1_700_000_000,
        )
        .is_err());
    }

    #[test]
    fn solana_rpc_rejects_oversized_arbitrary_precision_numeric_id() {
        let route = crate::policy::EdgeOriginRoute {
            route_id: "solana-rpc".into(),
            kind: crate::policy::EdgeRouteKind::SolanaJsonRpc,
            upstream_url: "https://rpc.example.com".into(),
            path_prefix: String::new(),
            default_ttl_ms: 1000,
            max_entry_bytes: 1024 * 1024,
            allow_direct_non_tls: true,
            method_rules: BTreeMap::new(),
        };
        let huge_num = "9".repeat(256);
        let body = format!(r#"{{"jsonrpc":"2.0","id":{huge_num},"method":"getSlot","params":[]}}"#);
        assert!(matches!(
            classify_and_key_solana_rpc(&route, body.as_bytes()),
            SolanaRpcClassification::Bypass { .. }
        ));
        let ok_body = br#"{"jsonrpc":"2.0","id":42,"method":"getSlot","params":[]}"#;
        assert!(matches!(
            classify_and_key_solana_rpc(&route, ok_body),
            SolanaRpcClassification::Cacheable { .. }
        ));
    }

    /// Cache keys the control plane's edge gateway (lattice `edge_gateway.rs`, test
    /// `edge_cache_keys_match_pipe_edge_golden_vectors`, which holds the same vectors) expects
    /// for the bodies, paths and frames it forwards. A node signing any other key is scored as a
    /// forger, so a change here must change the gateway in step. The JSON-RPC bodies are what
    /// the gateway forwards: its canonical form, never the client's raw request (raw numbers such
    /// as `1E3` or `2.50` canonicalize differently with the `serde_json/arbitrary_precision` the
    /// node binary builds with). Run with and without that feature.
    #[test]
    fn cache_keys_match_the_gateway_golden_vectors() {
        let route = EdgeOriginRoute {
            route_id: "solana-rpc".into(),
            kind: EdgeRouteKind::SolanaJsonRpc,
            upstream_url: "https://rpc.pipedev.network".into(),
            path_prefix: String::new(),
            default_ttl_ms: 1000,
            max_entry_bytes: 1024 * 1024,
            allow_direct_non_tls: true,
            method_rules: BTreeMap::new(),
        };
        for (gateway_body, key) in [
            (
                r#"{"id":0,"jsonrpc":"2.0","method":"getBlock","params":[100,{"commitment":"finalized","encoding":"json","maxSupportedTransactionVersion":0}]}"#,
                "4297048cd2f18136f29b83362de9648357e93489c8be0db0ebf6e1ba0ffe74f3",
            ),
            (
                r#"{"id":0,"jsonrpc":"2.0","method":"getAccountInfo","params":["Vote111111111111111111111111111111111111111",{"commitment":"confirmed","dataSlice":{"length":32,"offset":0},"encoding":"base64"}]}"#,
                "ca1313ca3e2ed4520456782f9e6db0ca5419008a22166829f0bfa5490d597831",
            ),
            (
                r#"{"id":0,"jsonrpc":"2.0","method":"getBlock","params":[100,{"commitment":"finalized","s":1e-7,"t":-9223372036854775808,"u":18446744073709551615,"v":0.1,"w":-0.0,"x":2.5,"y":1000.0,"z":1e+20}]}"#,
                "cd94c3273b94c5d58b0bdf42800ebd8c3c3074dae98f4c3c05883b6e40d74938",
            ),
            (
                r#"{"id":0,"jsonrpc":"2.0","method":"getBlock","params":[5,{"commitment":"finalized","memo":"café \"q\" \\ / \u0001 😀 ü\t"}]}"#,
                "bcf4ba343a93a35487332185967c82ba43941219929fcdfb292b08a6607d0cc3",
            ),
            (
                r#"{"id":0,"jsonrpc":"2.0","method":"getGenesisHash","params":[]}"#,
                "bf8fd306a2be66e6ebd8cdc90f99006a486032182697f25b19610975ea1f62ab",
            ),
            (
                r#"{"id":0,"jsonrpc":"2.0","method":"getVersion","params":{"a":[4,{"e":null,"f":true}],"b":1}}"#,
                "b0bfaa142570d38ad574452226c40845603e5682ad3e04a62c4ff3cb56ec6fe4",
            ),
        ] {
            match classify_and_key_solana_rpc(&route, gateway_body.as_bytes()) {
                SolanaRpcClassification::Cacheable {
                    cache_key,
                    canonical_upstream_body,
                    ..
                } => {
                    assert_eq!(cache_key, key, "{gateway_body}");
                    assert_eq!(
                        canonical_upstream_body,
                        gateway_body.as_bytes(),
                        "the gateway's canonical body is already canonical here"
                    );
                }
                other => panic!("{gateway_body}: expected Cacheable, got {other:?}"),
            }
        }
        assert_eq!(
            rest_cache_key(
                "pipe-api",
                "GET",
                "/v1/tokens/So11111111111111111111111111111111111111112",
                Some("b=2&a=1&a=0&c&&z=%20"),
            )
            .unwrap(),
            "e5491c996f195ca99f78e4337dcbad5e084dcd359d9a56fd488c327ef7873eec"
        );
        assert_eq!(
            rest_cache_key("pipe-api", "GET", "/v1/x%20y", None).unwrap(),
            "32efbd2108272e04078be8201c43be03870e03cbf152e13c88bcf0ee761982df"
        );
        assert_eq!(
            grpc_unary_cache_key(
                "solana-grpc-unary",
                "/geyser.Geyser/GetSlot",
                &[0, 0, 0, 0, 2, 8, 1]
            ),
            "7976196830bedc85d3098f602d55f4d99c47b6ae3597446cc2614ca71937d8c8"
        );

        // Raw non-minimal numeric spellings (`2.50`, `1E3`, `100000000000000000000`, `-0`,
        // `1.0e-7`) must canonicalize identically to `lattice` (without `arbitrary_precision`)
        // and hit the exact same cross-repo golden vector hash.
        let non_minimal_raw = r#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[100,{"commitment":"finalized","x":2.50,"y":1E3,"z":100000000000000000000,"w":-0,"v":0.1,"u":18446744073709551615,"t":-9223372036854775808,"s":1.0e-7}]}"#;
        match classify_and_key_solana_rpc(&route, non_minimal_raw.as_bytes()) {
            SolanaRpcClassification::Cacheable {
                cache_key,
                canonical_upstream_body,
                ..
            } => {
                assert_eq!(
                    cache_key,
                    "cd94c3273b94c5d58b0bdf42800ebd8c3c3074dae98f4c3c05883b6e40d74938"
                );
                assert_eq!(
                    String::from_utf8(canonical_upstream_body).unwrap(),
                    r#"{"id":0,"jsonrpc":"2.0","method":"getBlock","params":[100,{"commitment":"finalized","s":1e-7,"t":-9223372036854775808,"u":18446744073709551615,"v":0.1,"w":-0.0,"x":2.5,"y":1000.0,"z":1e+20}]}"#
                );
            }
            other => panic!("expected Cacheable for non-minimal numeric spellings, got {other:?}"),
        }

        // Out-of-range float (`1e999`) cannot parse in standard `serde_json` on `lattice` -> Bypass.
        let overflow_raw = r#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[1e999,{"commitment":"finalized"}]}"#;
        assert!(matches!(
            classify_and_key_solana_rpc(&route, overflow_raw.as_bytes()),
            SolanaRpcClassification::Bypass { .. }
        ));

        // IEEE-754 boundary floats that drift by 1 ULP without `serde_json/float_roundtrip` must
        // round-trip idempotently across multiple canonicalization passes (`pipe-edge` <-> `lattice`).
        for raw_num in [
            "1.0000000000000002e23",
            "3.0000000000000002e23",
            "3e23",
            "18446744073709553665",
            "1.2345678901234567e100",
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[100,{{"commitment":"finalized","x":{raw_num}}}]}}"#
            );
            let (key1, canon1) = match classify_and_key_solana_rpc(&route, body.as_bytes()) {
                SolanaRpcClassification::Cacheable {
                    cache_key,
                    canonical_upstream_body,
                    ..
                } => (cache_key, canonical_upstream_body),
                other => panic!("{raw_num}: expected Cacheable, got {other:?}"),
            };
            let (key2, canon2) = match classify_and_key_solana_rpc(&route, &canon1) {
                SolanaRpcClassification::Cacheable {
                    cache_key,
                    canonical_upstream_body,
                    ..
                } => (cache_key, canonical_upstream_body),
                other => panic!("{raw_num} pass 2: expected Cacheable, got {other:?}"),
            };
            assert_eq!(
                canon1, canon2,
                "{raw_num} canonical form must be idempotent"
            );
            assert_eq!(key1, key2, "{raw_num} cache key must be idempotent");
        }
    }
}
