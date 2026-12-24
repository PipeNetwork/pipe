//! NIST FIPS 204 post-quantum digital signatures (`ML-DSA-65` and `ML-DSA-87`)
//! backed by `aws-lc-rs`.
//!
//! Deterministic seed derivation (`SHA-256(domain || root_seed)`) and wire
//! serialization (`PqDetachedSignature`) match Lattice's
//! `lattice-control-plane-api::pq_sig` byte-for-byte.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock, RwLock};

const MAX_CACHED_MLDSA_KEYS: usize = 16;

struct CachedPqKey {
    kp: PqdsaKeyPair,
    pubkey_hex: String,
    pubkey_sha256: String,
}

fn seed_cache_tag(domain: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(seed);
    h.finalize().into()
}

type PqKeyCache = RwLock<Vec<([u8; 32], Arc<CachedPqKey>)>>;

fn cached_mldsa65_key(seed: &[u8; 32]) -> Result<Arc<CachedPqKey>, PqError> {
    static CACHE: OnceLock<PqKeyCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(Vec::new()));
    let tag = seed_cache_tag(b"pipe-pq-mldsa65-cache-v1\n", seed);
    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some((_, entry)) = guard.iter().find(|(t, _)| *t == tag) {
            return Ok(Arc::clone(entry));
        }
    }
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-65 key derivation failed".into()))?;
    let pk_bytes = kp.public_key().as_ref();
    let entry = Arc::new(CachedPqKey {
        pubkey_hex: hex::encode(pk_bytes),
        pubkey_sha256: hex::encode(Sha256::digest(pk_bytes)),
        kp,
    });
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if let Some((_, existing)) = guard.iter().find(|(t, _)| *t == tag) {
        return Ok(Arc::clone(existing));
    }
    if guard.len() >= MAX_CACHED_MLDSA_KEYS {
        guard.remove(0);
    }
    guard.push((tag, Arc::clone(&entry)));
    Ok(entry)
}

fn cached_mldsa87_key(seed: &[u8; 32]) -> Result<Arc<CachedPqKey>, PqError> {
    static CACHE: OnceLock<PqKeyCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(Vec::new()));
    let tag = seed_cache_tag(b"pipe-pq-mldsa87-cache-v1\n", seed);
    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some((_, entry)) = guard.iter().find(|(t, _)| *t == tag) {
            return Ok(Arc::clone(entry));
        }
    }
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-87 key derivation failed".into()))?;
    let pk_bytes = kp.public_key().as_ref();
    let entry = Arc::new(CachedPqKey {
        pubkey_hex: hex::encode(pk_bytes),
        pubkey_sha256: hex::encode(Sha256::digest(pk_bytes)),
        kp,
    });
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if let Some((_, existing)) = guard.iter().find(|(t, _)| *t == tag) {
        return Ok(Arc::clone(existing));
    }
    if guard.len() >= MAX_CACHED_MLDSA_KEYS {
        guard.remove(0);
    }
    guard.push((tag, Arc::clone(&entry)));
    Ok(entry)
}

pub const ML_DSA_65_ALG: &str = "ML-DSA-65";
pub const ML_DSA_87_ALG: &str = "ML-DSA-87";

pub const ML_DSA_65_PUBKEY_LEN: usize = 1_952;
pub const ML_DSA_65_SIG_LEN: usize = 3_309;
pub const ML_DSA_87_PUBKEY_LEN: usize = 2_592;
pub const ML_DSA_87_SIG_LEN: usize = 4_627;

// Unified cross-repo ML-DSA-65 key-derivation domains (Pipe <-> Lattice).
// Each identity (witness, node, wallet) derives ONE canonical FIPS 204 ML-DSA-65 keypair
// from its 32-byte seed so a single SHA-256 fingerprint pins all operations for that identity,
// while every signed message carries its own strict protocol domain prefix.
pub const PIPE_WITNESS_MLDSA_DOMAIN: &str = "pipe-witness-mldsa65-v1\n";
pub const PIPE_NODE_MLDSA_DOMAIN: &str = "pipe-node-mldsa65-v1\n";
pub const PIPE_WALLET_MLDSA_DOMAIN: &str = "pipe-wallet-mldsa65-v1\n";

pub const BT_WITNESS_MLDSA_DOMAIN: &str = PIPE_WITNESS_MLDSA_DOMAIN;
pub const BT_HEARTBEAT_MLDSA_DOMAIN: &str = PIPE_NODE_MLDSA_DOMAIN;
pub const BT_LINK_MLDSA_DOMAIN: &str = PIPE_NODE_MLDSA_DOMAIN;
pub const BT_BOOST_MLDSA_DOMAIN: &str = PIPE_WALLET_MLDSA_DOMAIN;
pub const EDGE_POLICY_MLDSA_DOMAIN: &str = PIPE_WITNESS_MLDSA_DOMAIN;
pub const EDGE_RESP_MLDSA_DOMAIN: &str = PIPE_WITNESS_MLDSA_DOMAIN;
pub const EDGE_ORIGIN_MLDSA_DOMAIN: &str = PIPE_NODE_MLDSA_DOMAIN;
pub const EDGE_HEALTH_MLDSA_DOMAIN: &str = PIPE_NODE_MLDSA_DOMAIN;

#[derive(Debug, thiserror::Error)]
pub enum PqError {
    #[error("invalid post-quantum signature or key material: {0}")]
    InvalidSignature(String),
}

/// Detached FIPS 204 post-quantum signature attached alongside classical Ed25519
/// signatures for backwards-compatible hybrid envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqDetachedSignature {
    pub algorithm: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

/// Domain-separated 32-byte FIPS 204 ML-DSA seed derivation from a 32-byte root
/// or Ed25519 signing seed (`SHA-256(domain || root_seed)`).
pub fn derive_mldsa_seed(domain: &str, root_seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(root_seed);
    h.finalize().into()
}

/// Derive the raw hex-encoded 1,952-byte FIPS 204 `ML-DSA-65` public key from a 32-byte seed.
pub fn mldsa65_pubkey_hex(seed: &[u8; 32]) -> Result<String, PqError> {
    Ok(cached_mldsa65_key(seed)?.pubkey_hex.clone())
}

/// Derive the SHA-256 fingerprint (64 lowercase hex chars) of the raw `ML-DSA-65` public key.
pub fn mldsa65_pubkey_sha256(seed: &[u8; 32]) -> Result<String, PqError> {
    Ok(cached_mldsa65_key(seed)?.pubkey_sha256.clone())
}

/// Derive the raw hex-encoded 2,592-byte FIPS 204 `ML-DSA-87` public key from a 32-byte seed.
pub fn mldsa87_pubkey_hex(seed: &[u8; 32]) -> Result<String, PqError> {
    Ok(cached_mldsa87_key(seed)?.pubkey_hex.clone())
}

/// Derive the SHA-256 fingerprint (64 lowercase hex chars) of the raw `ML-DSA-87` public key.
pub fn mldsa87_pubkey_sha256(seed: &[u8; 32]) -> Result<String, PqError> {
    Ok(cached_mldsa87_key(seed)?.pubkey_sha256.clone())
}

/// Compute the SHA-256 fingerprint (64 lowercase hex chars) of a raw hex-encoded ML-DSA public key.
pub fn pubkey_hex_sha256(pubkey_hex: &str) -> Result<String, PqError> {
    let trimmed = pubkey_hex.trim();
    if trimmed.len() == ML_DSA_65_PUBKEY_LEN * 2 {
        let mut raw = [0u8; ML_DSA_65_PUBKEY_LEN];
        hex::decode_to_slice(trimmed, &mut raw)
            .map_err(|_| PqError::InvalidSignature("invalid hex in ML-DSA public key".into()))?;
        return Ok(hex::encode(Sha256::digest(raw)));
    }
    if trimmed.len() == ML_DSA_87_PUBKEY_LEN * 2 {
        let mut raw = [0u8; ML_DSA_87_PUBKEY_LEN];
        hex::decode_to_slice(trimmed, &mut raw)
            .map_err(|_| PqError::InvalidSignature("invalid hex in ML-DSA public key".into()))?;
        return Ok(hex::encode(Sha256::digest(raw)));
    }
    Err(PqError::InvalidSignature(
        "unexpected ML-DSA public key length".into(),
    ))
}

/// Sign `message` with NIST FIPS 204 `ML-DSA-65` from a 32-byte seed.
/// Returns `(raw_pubkey_hex, raw_signature_hex)`.
pub fn sign_mldsa65_hex(seed: &[u8; 32], message: &[u8]) -> Result<(String, String), PqError> {
    let entry = cached_mldsa65_key(seed)?;
    let mut sig = [0u8; ML_DSA_65_SIG_LEN];
    let len = entry
        .kp
        .sign(message, &mut sig)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-65 signing failed".into()))?;
    Ok((entry.pubkey_hex.clone(), hex::encode(&sig[..len])))
}

/// Derive the raw hex-encoded 1,952-byte FIPS 204 `ML-DSA-65` public key from a 32-byte seed
/// WITHOUT inserting into the process-global key cache (used for one-shot ceremony keys).
pub fn mldsa65_pubkey_ephemeral_hex(seed: &[u8; 32]) -> Result<String, PqError> {
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-65 ephemeral keygen failed".into()))?;
    Ok(hex::encode(kp.public_key().as_ref()))
}

/// Sign `message` with an ephemeral one-shot `ML-DSA-65` keypair derived from `seed`
/// WITHOUT inserting into the process-global key cache (prevents lock contention and
/// lingering ephemeral key retention on onion mix packets).
pub fn sign_mldsa65_ephemeral_hex(
    seed: &[u8; 32],
    message: &[u8],
) -> Result<(String, String), PqError> {
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-65 ephemeral keygen failed".into()))?;
    let pk_hex = hex::encode(kp.public_key().as_ref());
    let mut sig = [0u8; ML_DSA_65_SIG_LEN];
    let len = kp
        .sign(message, &mut sig)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-65 ephemeral signing failed".into()))?;
    Ok((pk_hex, hex::encode(&sig[..len])))
}

/// Verify a raw hex-encoded `ML-DSA-65` signature against a raw hex-encoded 1,952-byte public key.
pub fn verify_mldsa65_hex(
    pubkey_hex: &str,
    signature_hex: &str,
    message: &[u8],
) -> Result<(), PqError> {
    let pk_trim = pubkey_hex.trim();
    let sig_trim = signature_hex.trim();
    if pk_trim.len() != ML_DSA_65_PUBKEY_LEN * 2 || sig_trim.len() != ML_DSA_65_SIG_LEN * 2 {
        return Err(PqError::InvalidSignature(
            "invalid ML-DSA-65 key or signature length".into(),
        ));
    }
    let mut pk = [0u8; ML_DSA_65_PUBKEY_LEN];
    let mut sig = [0u8; ML_DSA_65_SIG_LEN];
    hex::decode_to_slice(pk_trim, &mut pk)
        .map_err(|_| PqError::InvalidSignature("invalid hex in ML-DSA-65 public key".into()))?;
    hex::decode_to_slice(sig_trim, &mut sig)
        .map_err(|_| PqError::InvalidSignature("invalid hex in ML-DSA-65 signature".into()))?;
    UnparsedPublicKey::new(&ML_DSA_65, &pk)
        .verify(message, &sig)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-65 signature verification failed".into()))
}

/// Sign `message` with NIST FIPS 204 `ML-DSA-87` from a 32-byte seed.
pub fn sign_mldsa87_hex(seed: &[u8; 32], message: &[u8]) -> Result<(String, String), PqError> {
    let entry = cached_mldsa87_key(seed)?;
    let mut sig = [0u8; ML_DSA_87_SIG_LEN];
    let len = entry
        .kp
        .sign(message, &mut sig)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-87 signing failed".into()))?;
    Ok((entry.pubkey_hex.clone(), hex::encode(&sig[..len])))
}

/// Verify a raw hex-encoded `ML-DSA-87` signature against a raw hex-encoded 2,592-byte public key.
pub fn verify_mldsa87_hex(
    pubkey_hex: &str,
    signature_hex: &str,
    message: &[u8],
) -> Result<(), PqError> {
    let pk_trim = pubkey_hex.trim();
    let sig_trim = signature_hex.trim();
    if pk_trim.len() != ML_DSA_87_PUBKEY_LEN * 2 || sig_trim.len() != ML_DSA_87_SIG_LEN * 2 {
        return Err(PqError::InvalidSignature(
            "invalid ML-DSA-87 key or signature length".into(),
        ));
    }
    let mut pk = [0u8; ML_DSA_87_PUBKEY_LEN];
    let mut sig = [0u8; ML_DSA_87_SIG_LEN];
    hex::decode_to_slice(pk_trim, &mut pk)
        .map_err(|_| PqError::InvalidSignature("invalid hex in ML-DSA-87 public key".into()))?;
    hex::decode_to_slice(sig_trim, &mut sig)
        .map_err(|_| PqError::InvalidSignature("invalid hex in ML-DSA-87 signature".into()))?;
    UnparsedPublicKey::new(&ML_DSA_87, &pk)
        .verify(message, &sig)
        .map_err(|_| PqError::InvalidSignature("ML-DSA-87 signature verification failed".into()))
}

impl PqDetachedSignature {
    pub fn sign_mldsa65(seed: &[u8; 32], message: &[u8]) -> Result<Self, PqError> {
        let (pubkey_hex, signature_hex) = sign_mldsa65_hex(seed, message)?;
        Ok(Self {
            algorithm: ML_DSA_65_ALG.into(),
            pubkey_hex,
            signature_hex,
        })
    }

    pub fn sign_mldsa65_from_root(
        domain: &str,
        root_seed: &[u8; 32],
        message: &[u8],
    ) -> Result<Self, PqError> {
        let seed = derive_mldsa_seed(domain, root_seed);
        Self::sign_mldsa65(&seed, message)
    }

    pub fn sign_mldsa87(seed: &[u8; 32], message: &[u8]) -> Result<Self, PqError> {
        let (pubkey_hex, signature_hex) = sign_mldsa87_hex(seed, message)?;
        Ok(Self {
            algorithm: ML_DSA_87_ALG.into(),
            pubkey_hex,
            signature_hex,
        })
    }

    pub fn verify(&self, message: &[u8]) -> Result<(), PqError> {
        match self.algorithm.as_str() {
            ML_DSA_65_ALG => verify_mldsa65_hex(&self.pubkey_hex, &self.signature_hex, message),
            ML_DSA_87_ALG => verify_mldsa87_hex(&self.pubkey_hex, &self.signature_hex, message),
            other => Err(PqError::InvalidSignature(format!(
                "unsupported PQ signature algorithm '{other}'"
            ))),
        }
    }

    pub fn pubkey_sha256(&self) -> Result<String, PqError> {
        let expected_hex_len = match self.algorithm.as_str() {
            ML_DSA_65_ALG => ML_DSA_65_PUBKEY_LEN * 2,
            ML_DSA_87_ALG => ML_DSA_87_PUBKEY_LEN * 2,
            other => {
                return Err(PqError::InvalidSignature(format!(
                    "unsupported PQ signature algorithm '{other}'"
                )));
            }
        };
        if self.pubkey_hex.trim().len() != expected_hex_len {
            return Err(PqError::InvalidSignature(format!(
                "{} public key hex must be {} chars, got {}",
                self.algorithm,
                expected_hex_len,
                self.pubkey_hex.trim().len()
            )));
        }
        pubkey_hex_sha256(&self.pubkey_hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa65_and_mldsa87_roundtrip_and_tamper_rejection() {
        let root = [0x42u8; 32];
        let seed65 = derive_mldsa_seed(BT_WITNESS_MLDSA_DOMAIN, &root);
        let msg = b"pipe-bt-witness-v1\ncanonical-manifest";

        let sig65 = PqDetachedSignature::sign_mldsa65(&seed65, msg).unwrap();
        assert_eq!(sig65.algorithm, ML_DSA_65_ALG);
        assert_eq!(sig65.pubkey_hex.len(), ML_DSA_65_PUBKEY_LEN * 2);
        assert_eq!(sig65.signature_hex.len(), ML_DSA_65_SIG_LEN * 2);
        assert_eq!(sig65.pubkey_hex, mldsa65_pubkey_hex(&seed65).unwrap());
        assert_eq!(
            sig65.pubkey_sha256().unwrap(),
            mldsa65_pubkey_sha256(&seed65).unwrap()
        );
        sig65.verify(msg).unwrap();
        assert!(sig65.verify(b"tampered").is_err());

        let seed87 = derive_mldsa_seed("pipe-root-mldsa87-v1\n", &root);
        let sig87 = PqDetachedSignature::sign_mldsa87(&seed87, msg).unwrap();
        assert_eq!(sig87.algorithm, ML_DSA_87_ALG);
        assert_eq!(sig87.pubkey_hex.len(), ML_DSA_87_PUBKEY_LEN * 2);
        assert_eq!(sig87.signature_hex.len(), ML_DSA_87_SIG_LEN * 2);
        sig87.verify(msg).unwrap();
        assert!(sig87.verify(b"tampered").is_err());
    }

    #[test]
    fn domain_separation_produces_distinct_keys() {
        let root = [0x11u8; 32];
        let a =
            mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_WITNESS_MLDSA_DOMAIN, &root)).unwrap();
        let b = mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_NODE_MLDSA_DOMAIN, &root)).unwrap();
        let c = mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_WALLET_MLDSA_DOMAIN, &root)).unwrap();
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    #[test]
    fn cross_repo_mldsa65_golden_vector() {
        // Must stay byte-for-byte identical to Lattice `lattice-control-plane-api::pq_sig`
        // and `lattice-control-plane::models::edge` golden-vector tests.
        let root = [0x42u8; 32];
        assert_eq!(
            mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_WITNESS_MLDSA_DOMAIN, &root)).unwrap(),
            "2d23ab2ac431ca04bdc9f8c849cc47c7728d4014a543a3002f8cc61c6d39b343"
        );
        assert_eq!(
            mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_NODE_MLDSA_DOMAIN, &root)).unwrap(),
            "14f9d59a0bcdd5f1ebd602f0a6b0524d5773e559678dc1e4cca46d08cb6c4e12"
        );
        assert_eq!(
            mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_WALLET_MLDSA_DOMAIN, &root)).unwrap(),
            "ccb7fdf6ada3dc2b9805e483fa1443d9fb52321ed3d89902be5803108b8d303e"
        );
    }
}
