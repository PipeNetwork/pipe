//! Hybrid post-quantum cryptography helpers for `pipe-inference/2`.
//!
//! Every node identity pairs its Ed25519 key with a FIPS 204 ML-DSA-65 key
//! derived deterministically using [`wire::PIPE_NODE_MLDSA_DOMAIN`], matching
//! `lattice-api` byte-for-byte.

use crate::wire;
use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pipe_pq::mldsa;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// PKCS#8 v1 prefix of an Ed25519 private key (RFC 8410).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct NodeIdentity {
    pub key: SigningKey,
    pub pubkey_hex: String,
    pub pq_seed: [u8; 32],
    pub pq_pubkey_hex: String,
    pub pq_pubkey_sha256: String,
}

impl NodeIdentity {
    pub fn from_signing_key(key: SigningKey) -> Result<Self> {
        let pubkey_hex = wire::hex_encode(&key.verifying_key().to_bytes());
        let pq_seed = mldsa::derive_mldsa_seed(wire::PIPE_NODE_MLDSA_DOMAIN, &key.to_bytes());
        let pq_pubkey_hex = mldsa::mldsa65_pubkey_hex(&pq_seed)
            .map_err(|e| anyhow!("derive ML-DSA-65 pubkey: {e}"))?;
        let pq_pubkey_sha256 = mldsa::mldsa65_pubkey_sha256(&pq_seed)
            .map_err(|e| anyhow!("derive ML-DSA-65 fingerprint: {e}"))?;
        Ok(Self {
            key,
            pubkey_hex,
            pq_seed,
            pq_pubkey_hex,
            pq_pubkey_sha256,
        })
    }

    pub fn sign_ed25519(&self, message: &[u8]) -> String {
        wire::hex_encode(&self.key.sign(message).to_bytes())
    }

    pub fn sign_mldsa65(&self, message: &[u8]) -> Result<String> {
        let (_pk, sig) = mldsa::sign_mldsa65_hex(&self.pq_seed, message)
            .map_err(|e| anyhow!("ML-DSA-65 sign: {e}"))?;
        Ok(sig)
    }

    pub fn sign_node_call_headers(
        &self,
        method: &str,
        path: &str,
        timestamp: u64,
        body: &[u8],
    ) -> Result<Vec<(&'static str, String)>> {
        let msg = wire::node_call_signing_bytes(method, path, timestamp, body);
        let sig = self.sign_ed25519(&msg);
        let pq_sig = self.sign_mldsa65(&msg)?;
        let pq_hdr = wire::pq_sig_header_encode_hex(&pq_sig)
            .ok_or_else(|| anyhow!("failed to base64url-encode ML-DSA-65 signature"))?;
        Ok(vec![
            (wire::NODE_HEADER, self.pubkey_hex.clone()),
            (wire::TIMESTAMP_HEADER, timestamp.to_string()),
            (wire::SIGNATURE_HEADER, sig),
            (wire::PQ_SIGNATURE_HEADER, pq_hdr),
        ])
    }

    pub fn sign_enroll(
        &self,
        invite: Option<String>,
        endpoint: String,
        label: String,
        payout_wallet: Option<String>,
        signed_at: u64,
    ) -> Result<wire::EnrollRequest> {
        let mut req = wire::EnrollRequest {
            protocol: wire::PROTOCOL.to_owned(),
            invite,
            node_pubkey: self.pubkey_hex.clone(),
            node_pq_pubkey: self.pq_pubkey_hex.clone(),
            endpoint,
            label,
            payout_wallet,
            signed_at,
            signature: String::new(),
            pq_signature: String::new(),
        };
        let msg = wire::enroll_signing_bytes(&req.claims());
        req.signature = self.sign_ed25519(&msg);
        req.pq_signature = self.sign_mldsa65(&msg)?;
        Ok(req)
    }

    pub fn sign_receipt(&self, receipt: wire::Receipt) -> Result<wire::SignedReceipt> {
        let msg = wire::receipt_signing_bytes(&receipt);
        let signature = self.sign_ed25519(&msg);
        let pq_signature = self.sign_mldsa65(&msg)?;
        Ok(wire::SignedReceipt {
            receipt,
            signature,
            pq_signature,
        })
    }

    pub fn sign_link_node(
        &self,
        account_id: String,
        timestamp: u64,
    ) -> Result<wire::LinkNodeRequest> {
        let msg = wire::link_node_signing_bytes(
            &self.pubkey_hex,
            &self.pq_pubkey_hex,
            &account_id,
            timestamp,
        );
        let signature = self.sign_ed25519(&msg);
        let pq_signature = self.sign_mldsa65(&msg)?;
        Ok(wire::LinkNodeRequest {
            protocol: wire::PROTOCOL.to_owned(),
            node_pubkey: self.pubkey_hex.clone(),
            node_pq_pubkey: self.pq_pubkey_hex.clone(),
            account_id,
            timestamp,
            signature,
            pq_signature,
        })
    }

    /// Encode this node's Ed25519 identity as a TLS 1.3 RFC 7250 raw public key.
    pub fn certified_key(
        &self,
        provider: &rustls::crypto::CryptoProvider,
    ) -> Result<Arc<rustls::sign::CertifiedKey>> {
        let mut pkcs8 = ED25519_PKCS8_PREFIX.to_vec();
        pkcs8.extend_from_slice(self.key.as_bytes());
        let signer = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8.into()))
            .map_err(|e| anyhow!("load Ed25519 raw public key signer: {e}"))?;
        let spki = wire::tunnel_spki(&self.key.verifying_key().to_bytes());
        Ok(Arc::new(rustls::sign::CertifiedKey::new(
            vec![rustls::pki_types::CertificateDer::from(spki)],
            signer,
        )))
    }
}

pub fn verify_ed25519_hex(pubkey_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let (Some(key), Some(sig)) = (
        wire::hex_decode(pubkey_hex),
        wire::hex_decode(signature_hex),
    ) else {
        return false;
    };
    let (Ok(key), Ok(sig)) = (
        <[u8; 32]>::try_from(key.as_slice()),
        <[u8; 64]>::try_from(sig.as_slice()),
    ) else {
        return false;
    };
    VerifyingKey::from_bytes(&key)
        .map(|k| {
            k.verify_strict(message, &Signature::from_bytes(&sig))
                .is_ok()
        })
        .unwrap_or(false)
}

pub fn verify_mldsa65_hex(pq_pubkey_hex: &str, message: &[u8], pq_signature_hex: &str) -> bool {
    if !wire::pq_pubkey_ok(pq_pubkey_hex) || !wire::pq_signature_ok(pq_signature_hex) {
        return false;
    }
    mldsa::verify_mldsa65_hex(pq_pubkey_hex, pq_signature_hex, message).is_ok()
}

pub fn verify_signed_authority(
    signed: &wire::SignedAuthority,
    node_pubkey: &str,
    expected_control_pubkey: &str,
    expected_control_pq_pubkey: &str,
    now: u64,
) -> Result<()> {
    if signed.signer != expected_control_pubkey {
        bail!("authority signer Ed25519 key does not match enrolled control plane");
    }
    if signed.signer_pq_pubkey != expected_control_pq_pubkey {
        bail!("authority signer ML-DSA-65 key does not match enrolled control plane");
    }
    signed
        .authority
        .check(node_pubkey, now)
        .map_err(|e| anyhow!("invalid authority: {e}"))?;
    let msg = wire::authority_signing_bytes(&signed.authority);
    if !verify_ed25519_hex(expected_control_pubkey, &msg, &signed.signature) {
        bail!("authority Ed25519 signature invalid");
    }
    if !verify_mldsa65_hex(expected_control_pq_pubkey, &msg, &signed.pq_signature) {
        bail!("authority ML-DSA-65 signature invalid");
    }
    Ok(())
}

/// Verified gateway request identity extracted from request headers.
#[derive(Clone, Debug)]
pub struct VerifiedGatewayRequest {
    pub gateway_pubkey: String,
    pub request_id: String,
    pub expires: u64,
}

/// Rejects any customer credentials, checks gateway membership in `gateways`,
/// checks timestamp freshness, and verifies BOTH Ed25519 and ML-DSA-65 signatures.
pub fn verify_gateway_request<'a>(
    method: &str,
    path: &str,
    node_pubkey: &str,
    gateways: &[wire::GatewayInfo],
    header_get: impl Fn(&str) -> Option<&'a str>,
    body: &[u8],
    now: u64,
) -> Result<VerifiedGatewayRequest> {
    if header_get("authorization").is_some() || header_get("x-api-key").is_some() {
        bail!("customer credentials are not accepted on inference node endpoints");
    }
    let gateway_pubkey = header_get(wire::GATEWAY_HEADER)
        .filter(|v| wire::pubkey_ok(v))
        .ok_or_else(|| anyhow!("missing or invalid gateway header"))?;
    let gw = gateways
        .iter()
        .find(|g| g.pubkey == gateway_pubkey)
        .ok_or_else(|| anyhow!("gateway is not authorized by current authority"))?;
    let request_id =
        header_get(wire::REQUEST_ID_HEADER).ok_or_else(|| anyhow!("missing request id header"))?;
    let expires: u64 = header_get(wire::EXPIRES_HEADER)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| anyhow!("missing or invalid expires header"))?;
    wire::gateway_request_fresh(request_id, expires, now)
        .map_err(|e| anyhow!("gateway request rejected: {e}"))?;
    let ed_sig = header_get(wire::SIGNATURE_HEADER)
        .filter(|v| wire::signature_ok(v))
        .ok_or_else(|| anyhow!("missing or invalid Ed25519 signature header"))?;
    let pq_hdr = header_get(wire::PQ_SIGNATURE_HEADER)
        .ok_or_else(|| anyhow!("missing ML-DSA-65 signature header"))?;
    let pq_sig = wire::pq_sig_header_decode_hex(pq_hdr)
        .ok_or_else(|| anyhow!("malformed ML-DSA-65 signature header"))?;
    let msg = wire::gateway_request_signing_bytes(
        method,
        path,
        request_id,
        gateway_pubkey,
        node_pubkey,
        expires,
        body,
    );
    if !verify_ed25519_hex(&gw.pubkey, &msg, ed_sig) {
        bail!("gateway Ed25519 signature invalid");
    }
    if !verify_mldsa65_hex(&gw.pq_pubkey, &msg, &pq_sig) {
        bail!("gateway ML-DSA-65 signature invalid");
    }
    Ok(VerifiedGatewayRequest {
        gateway_pubkey: gw.pubkey.clone(),
        request_id: request_id.to_owned(),
        expires,
    })
}

/// RFC 9001 §5.2 QUIC v1 Initial packet suite (`TLS13_AES_128_GCM_SHA256`),
/// supplied separately via `QuicClientConfig::with_initial` so QUIC 1-RTT
/// application traffic stays strictly 256-bit-only (`AES-256-GCM` /
/// `ChaCha20-Poly1305`) with `X25519MLKEM768` preferred.
pub fn quic_initial_suite() -> rustls::quic::Suite {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        unreachable!("TLS13_AES_128_GCM_SHA256 is always a TLS 1.3 suite");
    };
    suite
        .quic_suite()
        .expect("aws-lc-rs TLS13_AES_128_GCM_SHA256 provides a QUIC initial suite")
}

/// Build the `rustls::crypto::CryptoProvider` used for QUIC reverse tunnels:
/// backed by `aws-lc-rs`, preferring `X25519MLKEM768` and 256-bit AEAD suites.
///
/// `rustls 0.23.49+` checks `cipher_suites` for RFC 9001 §5.2's mandatory QUIC v1
/// Initial packet suite (`TLS13_AES_128_GCM_SHA256`); append it last solely for
/// Initial packet header/key derivation so 1-RTT traffic negotiates 256-bit AEAD
/// (`TLS13_AES_256_GCM_SHA384` / `TLS13_CHACHA20_POLY1305_SHA256`).
pub fn quic_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = pipe_pq::tls::provider();
    let aes128 = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
    if !provider
        .cipher_suites
        .iter()
        .any(|s| s.suite() == aes128.suite())
    {
        provider.cipher_suites.push(aes128);
    }
    Arc::new(provider)
}
