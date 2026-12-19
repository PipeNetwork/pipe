//! Gateway authentication for Pipe Edge nodes.
//!
//! Customer traffic reaches an edge node through a Pipe gateway, so every customer of a gateway
//! shares the gateway's IP address. An edge node that only knows per-IP limits must either starve
//! the gateway (its whole customer base fits in one anonymous client's budget) or leave those
//! limits so loose that any anonymous client can drain the node's origin quota.
//!
//! The control plane therefore issues each gateway a short-lived, witness-signed
//! [`GatewayCredential`] for a session key the gateway generated. The gateway presents it to a
//! node once (`POST /_pipe/edge/gateway/hello`) and then proves possession of the session key on
//! every request with a small [`HDR_GATEWAY_AUTH`] header bound to *that node's* public key, so a
//! node cannot replay it against another node. Authenticated gateways get their own, larger
//! budgets; everything else stays on the anonymous per-IP limits.

use crate::error::{EdgeError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pipe_pq::mldsa::{PqDetachedSignature, EDGE_POLICY_MLDSA_DOMAIN, ML_DSA_65_ALG};
use serde::{Deserialize, Serialize};

/// Request header carrying `v1.<gateway_pubkey_hex>.<ts_ms>.<signature_hex>`.
pub const HDR_GATEWAY_AUTH: &str = "x-pipe-gateway-auth";
/// Response header a node sets on [`HDR_GATEWAY_AUTH`] requests it could not authenticate
/// (`unknown`: no live session for that key, the gateway should present its credential again).
pub const HDR_GATEWAY_AUTH_STATUS: &str = "x-pipe-gateway-auth-status";
/// Response header marking a rejection as the node protecting itself (rate or concurrency limit),
/// as opposed to a failure. Gateways back off briefly instead of scoring it against the node.
pub const HDR_EDGE_OVERLOAD: &str = "x-pipe-edge-overload";
/// Path a gateway POSTs its credential JSON to.
pub const GATEWAY_HELLO_PATH: &str = "/_pipe/edge/gateway/hello";

const GATEWAY_CRED_DOMAIN: &str = "pipe-edge-gateway-cred-v1\n";
const GATEWAY_REQ_DOMAIN: &str = "pipe-edge-gateway-req-v1\n";
/// Longest credential lifetime a node accepts, so a leaked session key ages out quickly.
pub const MAX_GATEWAY_CREDENTIAL_TTL_MS: i64 = 6 * 60 * 60 * 1000;
/// Clock-skew allowance for credential validity and request timestamps.
pub const GATEWAY_REQ_MAX_SKEW_MS: i64 = 90_000;
/// Upper bound on a credential JSON body.
pub const MAX_GATEWAY_CREDENTIAL_BYTES: usize = 32 * 1024;

/// Witness-signed statement "this Ed25519 key is a Pipe gateway until `expires_at_ms`".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayCredential {
    /// The gateway's session public key (64 lowercase hex chars).
    pub gateway_pubkey: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqDetachedSignature>,
}

fn parse_hex_array<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let raw = raw.trim();
    if raw.len() != N * 2 {
        return None;
    }
    hex::decode(raw).ok()?.try_into().ok()
}

impl GatewayCredential {
    /// Bytes the witness signs. `gateway_pubkey` must be lowercase hex.
    pub fn signing_message(gateway_pubkey: &str, issued_at_ms: i64, expires_at_ms: i64) -> String {
        format!("{GATEWAY_CRED_DOMAIN}{gateway_pubkey}\n{issued_at_ms}\n{expires_at_ms}")
    }

    /// Issue a credential (control-plane side; used here by tests and tooling).
    pub fn sign(
        gateway_pubkey: &[u8; 32],
        issued_at_ms: i64,
        expires_at_ms: i64,
        witness_id: impl Into<String>,
        witness_key: &SigningKey,
    ) -> Result<Self> {
        let gateway_pubkey = hex::encode(gateway_pubkey);
        let msg = Self::signing_message(&gateway_pubkey, issued_at_ms, expires_at_ms);
        let pq_signature = PqDetachedSignature::sign_mldsa65_from_root(
            EDGE_POLICY_MLDSA_DOMAIN,
            &witness_key.to_bytes(),
            msg.as_bytes(),
        )
        .map_err(|e| EdgeError::Policy(e.to_string()))?;
        Ok(Self {
            gateway_pubkey,
            issued_at_ms,
            expires_at_ms,
            witness_id: witness_id.into(),
            public_key_hex: hex::encode(witness_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(witness_key.sign(msg.as_bytes()).to_bytes()),
            pq_signature: Some(pq_signature),
        })
    }

    /// Verify the witness signature(s) and validity window; returns the gateway session key.
    ///
    /// Mirrors edge-policy verification: the Ed25519 key must be a trusted, non-revoked witness
    /// key, and when ML-DSA-65 pins exist (or `require_pq`) a pinned ML-DSA-65 co-signature is
    /// mandatory.
    pub fn verify_with_pq_pins(
        &self,
        trusted_pubkeys: &[String],
        trusted_pq_sha256: &[String],
        require_pq: bool,
        now_ms: i64,
    ) -> Result<[u8; 32]> {
        let bad = |msg: &str| EdgeError::Policy(format!("gateway credential: {msg}"));
        let gateway_pubkey = self.gateway_pubkey.trim();
        if gateway_pubkey.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(bad("gateway_pubkey must be lowercase hex"));
        }
        let gateway_key: [u8; 32] =
            parse_hex_array(gateway_pubkey).ok_or_else(|| bad("malformed gateway_pubkey"))?;
        VerifyingKey::from_bytes(&gateway_key).map_err(|_| bad("malformed gateway_pubkey"))?;
        if self.expires_at_ms <= now_ms {
            return Err(bad("expired"));
        }
        if self.issued_at_ms > now_ms.saturating_add(GATEWAY_REQ_MAX_SKEW_MS) {
            return Err(bad("issued in the future"));
        }
        if self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms.saturating_sub(self.issued_at_ms) > MAX_GATEWAY_CREDENTIAL_TTL_MS
        {
            return Err(bad("validity window out of bounds"));
        }
        let revoked = pipe_bittorrent::manifest::revoked_witness_keys();
        let pk_norm = self.public_key_hex.trim().to_ascii_lowercase();
        if revoked.contains(&pk_norm)
            || !trusted_pubkeys
                .iter()
                .any(|k| k.trim().eq_ignore_ascii_case(&pk_norm))
        {
            return Err(bad("not signed by a trusted witness key"));
        }
        let pk_bytes: [u8; 32] =
            parse_hex_array(&pk_norm).ok_or_else(|| bad("malformed witness key"))?;
        let sig_bytes: [u8; 64] =
            parse_hex_array(&self.signature_hex).ok_or_else(|| bad("malformed signature"))?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| bad("malformed witness key"))?;
        let msg = Self::signing_message(gateway_pubkey, self.issued_at_ms, self.expires_at_ms);
        vk.verify_strict(msg.as_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| bad("Ed25519 signature invalid"))?;
        let pq_pins: Vec<String> = pipe_bittorrent::manifest::filter_revoked_witness_keys(
            trusted_pq_sha256
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect(),
            &revoked,
        );
        if (require_pq && pq_pins.is_empty())
            || (!trusted_pq_sha256.is_empty() && pq_pins.is_empty())
        {
            return Err(bad("no usable ML-DSA-65 witness pin"));
        }
        match &self.pq_signature {
            Some(pq) => {
                if pq.algorithm != ML_DSA_65_ALG || pq.verify(msg.as_bytes()).is_err() {
                    return Err(bad("ML-DSA-65 signature invalid"));
                }
                let fp = pq
                    .pubkey_sha256()
                    .map_err(|_| bad("ML-DSA-65 public key malformed"))?;
                if revoked.contains(&fp) || (!pq_pins.is_empty() && !pq_pins.contains(&fp)) {
                    return Err(bad("ML-DSA-65 key is not a trusted witness pin"));
                }
            }
            None if require_pq || !pq_pins.is_empty() => {
                return Err(bad("missing required ML-DSA-65 signature"));
            }
            None => {}
        }
        Ok(gateway_key)
    }
}

/// Bytes a gateway signs for requests to the node identified by `node_pubkey_hex` (lowercase).
pub fn gateway_request_message(node_pubkey_hex: &str, ts_ms: i64) -> String {
    format!("{GATEWAY_REQ_DOMAIN}{node_pubkey_hex}\n{ts_ms}")
}

/// Build the [`HDR_GATEWAY_AUTH`] value for requests to `node_pubkey_hex`.
///
/// The signature covers the target node and a timestamp only, so a gateway may reuse one value
/// for every request to that node for a few seconds instead of signing per request.
pub fn sign_gateway_request(session_key: &SigningKey, node_pubkey_hex: &str, ts_ms: i64) -> String {
    let node = node_pubkey_hex.trim().to_ascii_lowercase();
    let sig = session_key.sign(gateway_request_message(&node, ts_ms).as_bytes());
    format!(
        "v1.{}.{ts_ms}.{}",
        hex::encode(session_key.verifying_key().to_bytes()),
        hex::encode(sig.to_bytes())
    )
}

/// Parsed [`HDR_GATEWAY_AUTH`] value (signature not yet verified).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayRequestAuth {
    pub gateway_pubkey: [u8; 32],
    pub ts_ms: i64,
    pub signature: [u8; 64],
}

impl GatewayRequestAuth {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('.');
        if parts.next()? != "v1" {
            return None;
        }
        let gateway_pubkey = parse_hex_array(parts.next()?)?;
        let ts_raw = parts.next()?;
        if ts_raw.is_empty() || ts_raw.len() > 15 || !ts_raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ts_ms = ts_raw.parse().ok()?;
        let signature = parse_hex_array(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            gateway_pubkey,
            ts_ms,
            signature,
        })
    }

    /// Check the timestamp window and the session-key signature for this node.
    pub fn verify(&self, node_pubkey_hex: &str, now_ms: i64) -> bool {
        if now_ms.abs_diff(self.ts_ms) > GATEWAY_REQ_MAX_SKEW_MS as u64 {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(&self.gateway_pubkey) else {
            return false;
        };
        let node = node_pubkey_hex.trim().to_ascii_lowercase();
        vk.verify_strict(
            gateway_request_message(&node, self.ts_ms).as_bytes(),
            &Signature::from_bytes(&self.signature),
        )
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn witness() -> (SigningKey, Vec<String>, Vec<String>) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let seed = pipe_pq::mldsa::derive_mldsa_seed(EDGE_POLICY_MLDSA_DOMAIN, &key.to_bytes());
        (
            key.clone(),
            vec![hex::encode(key.verifying_key().to_bytes())],
            vec![pipe_pq::mldsa::mldsa65_pubkey_sha256(&seed).unwrap()],
        )
    }

    #[test]
    fn credential_roundtrip_and_rejections() {
        let (wkey, ed, pq) = witness();
        let session = SigningKey::from_bytes(&[9u8; 32]);
        let gw_pk = session.verifying_key().to_bytes();
        let now = 1_800_000_000_000i64;
        let cred = GatewayCredential::sign(&gw_pk, now, now + 3_600_000, "w1", &wkey).unwrap();
        assert_eq!(
            cred.verify_with_pq_pins(&ed, &pq, true, now + 1).unwrap(),
            gw_pk
        );
        // Survives JSON transport unchanged.
        let json = serde_json::to_vec(&cred).unwrap();
        assert!(json.len() < MAX_GATEWAY_CREDENTIAL_BYTES);
        let back: GatewayCredential = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, cred);

        // Expired, not-yet-valid, over-long, untrusted witness, stripped PQ, tampered key.
        assert!(cred
            .verify_with_pq_pins(&ed, &pq, true, now + 3_600_000)
            .is_err());
        assert!(cred
            .verify_with_pq_pins(&ed, &pq, true, now - GATEWAY_REQ_MAX_SKEW_MS - 1)
            .is_err());
        let long = GatewayCredential::sign(
            &gw_pk,
            now,
            now + MAX_GATEWAY_CREDENTIAL_TTL_MS + 1,
            "w1",
            &wkey,
        )
        .unwrap();
        assert!(long.verify_with_pq_pins(&ed, &pq, true, now + 1).is_err());
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let rogue = GatewayCredential::sign(&gw_pk, now, now + 1000, "w1", &other).unwrap();
        assert!(rogue.verify_with_pq_pins(&ed, &pq, true, now + 1).is_err());
        let mut no_pq = cred.clone();
        no_pq.pq_signature = None;
        assert!(no_pq.verify_with_pq_pins(&ed, &pq, false, now + 1).is_err());
        assert!(no_pq.verify_with_pq_pins(&ed, &[], false, now + 1).is_ok());
        let mut swapped = cred.clone();
        swapped.gateway_pubkey = hex::encode(other.verifying_key().to_bytes());
        assert!(swapped
            .verify_with_pq_pins(&ed, &pq, true, now + 1)
            .is_err());
    }

    #[test]
    fn request_auth_is_bound_to_the_target_node_and_time() {
        let session = SigningKey::from_bytes(&[9u8; 32]);
        let node_a = "aa".repeat(32);
        let node_b = "bb".repeat(32);
        let now = 1_800_000_000_000i64;
        let header = sign_gateway_request(&session, &node_a.to_ascii_uppercase(), now);
        let auth = GatewayRequestAuth::parse(&header).unwrap();
        assert_eq!(auth.gateway_pubkey, session.verifying_key().to_bytes());
        assert!(auth.verify(&node_a, now + 5_000));
        // A node cannot replay what it received against another node, nor after the window.
        assert!(!auth.verify(&node_b, now));
        assert!(!auth.verify(&node_a, now + GATEWAY_REQ_MAX_SKEW_MS + 1));
        assert!(!auth.verify(&node_a, now - GATEWAY_REQ_MAX_SKEW_MS - 1));

        for bad in [
            "",
            "v2.aa.1.bb",
            "v1..1.",
            &header.replace("v1.", "v1.."),
            &format!("{header}.extra"),
            &header.replace(&now.to_string(), "-1"),
        ] {
            assert!(GatewayRequestAuth::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn signing_messages_are_stable() {
        assert_eq!(
            GatewayCredential::signing_message(&"ab".repeat(32), 1, 2),
            format!("pipe-edge-gateway-cred-v1\n{}\n1\n2", "ab".repeat(32))
        );
        assert_eq!(
            gateway_request_message(&"cd".repeat(32), 42),
            format!("pipe-edge-gateway-req-v1\n{}\n42", "cd".repeat(32))
        );
    }
}
