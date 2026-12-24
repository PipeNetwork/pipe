//! Multi-Hop P1 Onion Encryption (`X25519MLKEM768 + ChaCha20-Poly1305`) and
//! ephemeral hybrid envelope signatures (`Ed25519 + FIPS 204 ML-DSA-65`) with
//! fixed-byte padding (`16384` B) and randomized-jitter batching.

use crate::prover::{
    PaddedProofEnvelope, PaddedProofEnvelopeV2, PADDED_ENVELOPE_BYTES, PADDED_ENVELOPE_V2_BYTES,
};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pipe_pq::mldsa::{
    derive_mldsa_seed, mldsa65_pubkey_sha256, sign_mldsa65_ephemeral_hex, verify_mldsa65_hex,
    ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SIG_LEN,
};
use rand::{CryptoRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroize;

pub const ONION_MAGIC: [u8; 4] = *b"PON1";
pub const ONION_VERSION: u32 = 1;
pub const MIN_MIX_HOPS: usize = 2;
pub const MAX_MIX_HOPS: usize = 3;

pub const MLKEM768_PK_LEN: usize = 1_184;
pub const MLKEM768_CT_LEN: usize = 1_088;
pub const ONION_NONCE_LEN: usize = 12;
pub const ONION_TAG_LEN: usize = 16;
pub const ONION_PACKET_BYTES: usize = 16_384;
/// Header: magic(4) + ver(4) + hop_id(4) + eph_x25519(32) + mlkem_ct(1088) + nonce(12)
///         + ed25519_pk(32) + ed25519_sig(64) + mldsa65_pk(1952) + mldsa65_sig(3309) = 6501 bytes.
pub const ONION_HEADER_BYTES: usize = 4
    + 4
    + 4
    + 32
    + MLKEM768_CT_LEN
    + ONION_NONCE_LEN
    + 32
    + 64
    + ML_DSA_65_PUBKEY_LEN
    + ML_DSA_65_SIG_LEN;
pub const ONION_CIPHERTEXT_BYTES: usize = ONION_PACKET_BYTES - ONION_HEADER_BYTES; // 9883 bytes
pub const ONION_PLAINTEXT_BYTES: usize = ONION_CIPHERTEXT_BYTES - ONION_TAG_LEN; // 9867 bytes

const ONION_KEM_DOMAIN: &[u8] = b"pipe-privacy-x25519mlkem768-v1\n";
const ONION_SIG_DOMAIN: &[u8] = b"pipe-privacy-onion-sig-v1\n";
const ONION_AAD_DOMAIN: &[u8] = b"pipe-privacy-onion-aad-v1\n";
const MIX_MLDSA_DOMAIN: &str = "pipe-privacy-mix-mldsa65-v1\n";

const LAYER_KIND_FORWARD: u8 = 1;
const LAYER_KIND_EXIT: u8 = 2;
const LAYER_KIND_COVER: u8 = 3;
const LAYER_KIND_EXIT_V2: u8 = 4;
const LAYER_KIND_COVER_V2: u8 = 5;
const HOP_CAPSULE_LEN: usize = 32 + MLKEM768_CT_LEN + ONION_NONCE_LEN + 4 + 4; // 1140 bytes (eph_x, ml_ct, nonce, hop_tag, masked_len)

#[derive(Debug, thiserror::Error)]
pub enum OnionError {
    #[error("invalid hop count {0}: must be in 2..=3")]
    InvalidHopCount(usize),
    #[error("insufficient mix route diversity: {0}")]
    InsufficientRouteDiversity(&'static str),
    #[error("invalid onion packet encoding: {0}")]
    InvalidPacket(&'static str),
    #[error("hybrid X25519MLKEM768 operation failed: {0}")]
    Kem(&'static str),
    #[error("ChaCha20-Poly1305 authentication failed")]
    DecryptFailed,
    #[error("envelope signature verification failed: {0}")]
    SignatureFailed(&'static str),
    #[error("exit refused: only {0} hops traversed (minimum 2 required)")]
    InsufficientHops(u8),
}

/// Multi-operator diversity enforcement policy for onion mix routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteDiversityPolicy {
    /// Production default: HTTPS only, non-loopback, distinct hostnames, operators, and keys.
    StrictMultiOperator,
    /// Local loopback testing: allows `http://127.0.0.1:<port>` while STILL requiring distinct
    /// `operator_id` and distinct cryptographic keys across every hop.
    AllowLocalTest,
}

/// Public descriptor advertised by a Privacy Ring mix node (Edge PoP).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixNodeDescriptor {
    pub endpoint_url: String,
    pub x25519_pubkey_hex: String,
    pub mlkem768_pubkey_hex: String,
    pub mldsa65_pubkey_sha256: String,
    #[serde(default)]
    pub operator_id: String,
    #[serde(default)]
    pub vk_sha256: String,
    #[serde(default)]
    pub l1_relayer_pubkey_hex: String,
}

impl MixNodeDescriptor {
    pub fn x25519_pubkey(&self) -> Result<[u8; 32], OnionError> {
        let b = hex::decode(&self.x25519_pubkey_hex)
            .map_err(|_| OnionError::InvalidPacket("bad x25519 pubkey hex"))?;
        b.try_into()
            .map_err(|_| OnionError::InvalidPacket("bad x25519 pubkey len"))
    }

    pub fn mlkem768_pubkey(&self) -> Result<Vec<u8>, OnionError> {
        let b = hex::decode(&self.mlkem768_pubkey_hex)
            .map_err(|_| OnionError::InvalidPacket("bad mlkem768 pubkey hex"))?;
        if b.len() != MLKEM768_PK_LEN {
            return Err(OnionError::InvalidPacket("bad mlkem768 pubkey len"));
        }
        Ok(b)
    }
}

/// Secret mix identity held by a Pipe Edge PoP (isolated from Pipe customer tokens).
pub struct MixNodeIdentity {
    pub endpoint_url: String,
    x25519_sk: [u8; 32],
    pub x25519_pk: [u8; 32],
    mlkem_dk: DecapsulationKey,
    pub mlkem_pk_bytes: Vec<u8>,
    pub ed25519_sk: SigningKey,
    pub mldsa_seed: [u8; 32],
    pub mldsa_pubkey_sha256: String,
}

impl Drop for MixNodeIdentity {
    fn drop(&mut self) {
        self.x25519_sk.zeroize();
        self.mldsa_seed.zeroize();
    }
}

impl MixNodeIdentity {
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R, endpoint_url: String) -> Self {
        let mut x25519_sk = [0u8; 32];
        rng.fill_bytes(&mut x25519_sk);
        let x25519_pk = x25519(x25519_sk, X25519_BASEPOINT_BYTES);

        let mlkem_dk =
            DecapsulationKey::generate(&ML_KEM_768).expect("aws-lc-rs ML-KEM-768 keygen succeeds");
        let mlkem_pk = mlkem_dk.encapsulation_key().expect("mlkem ek");
        let mlkem_pk_bytes = mlkem_pk
            .key_bytes()
            .expect("mlkem ek bytes")
            .as_ref()
            .to_vec();

        let mut ed_bytes = [0u8; 32];
        rng.fill_bytes(&mut ed_bytes);
        let ed25519_sk = SigningKey::from_bytes(&ed_bytes);
        ed_bytes.zeroize();

        let mut mldsa_root = [0u8; 32];
        rng.fill_bytes(&mut mldsa_root);
        let mldsa_seed = derive_mldsa_seed(MIX_MLDSA_DOMAIN, &mldsa_root);
        mldsa_root.zeroize();
        let mldsa_pubkey_sha256 = mldsa65_pubkey_sha256(&mldsa_seed).expect("mldsa65 pk sha256");

        Self {
            endpoint_url,
            x25519_sk,
            x25519_pk,
            mlkem_dk,
            mlkem_pk_bytes,
            ed25519_sk,
            mldsa_seed,
            mldsa_pubkey_sha256,
        }
    }

    pub fn descriptor(&self) -> MixNodeDescriptor {
        let mut h = Sha256::new();
        h.update(b"pipe-privacy-operator-v1\n");
        h.update(self.ed25519_sk.verifying_key().to_bytes());
        let op_id = hex::encode(&h.finalize()[0..8]);
        MixNodeDescriptor {
            endpoint_url: self.endpoint_url.clone(),
            x25519_pubkey_hex: hex::encode(self.x25519_pk),
            mlkem768_pubkey_hex: hex::encode(&self.mlkem_pk_bytes),
            mldsa65_pubkey_sha256: self.mldsa_pubkey_sha256.clone(),
            operator_id: op_id,
            vk_sha256: String::new(),
            l1_relayer_pubkey_hex: String::new(),
        }
    }

    pub fn hybrid_decapsulate(
        &self,
        eph_x25519_pk: &[u8; 32],
        mlkem_ct: &[u8; MLKEM768_CT_LEN],
    ) -> Result<[u8; 32], OnionError> {
        let mut x_ss = x25519(self.x25519_sk, *eph_x25519_pk);
        if bool::from(x_ss.ct_eq(&[0u8; 32])) {
            return Err(OnionError::Kem("low-order X25519 public key"));
        }
        let ml_ss_obj = self
            .mlkem_dk
            .decapsulate(Ciphertext::from(&mlkem_ct[..]))
            .map_err(|_| OnionError::Kem("ML-KEM-768 decapsulation failed"))?;
        let mut ml_ss = ml_ss_obj.as_ref().to_vec();
        let key = combine_hybrid_secret(
            &x_ss,
            &ml_ss,
            eph_x25519_pk,
            mlkem_ct,
            &self.x25519_pk,
            &self.mlkem_pk_bytes,
        );
        x_ss.zeroize();
        ml_ss.zeroize();
        Ok(key)
    }
}

fn combine_hybrid_secret(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8],
    eph_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    hop_x25519_pk: &[u8; 32],
    hop_mlkem768_pk: &[u8],
) -> [u8; 32] {
    let mlkem_pk_hash: [u8; 32] = Sha256::digest(hop_mlkem768_pk).into();
    let mut h = Sha256::new();
    h.update(ONION_KEM_DOMAIN);
    h.update(x25519_ss);
    h.update(mlkem_ss);
    h.update(eph_x25519_pk);
    h.update(mlkem_ct);
    h.update(hop_x25519_pk);
    h.update(mlkem_pk_hash);
    h.finalize().into()
}

type HybridEncapResult = ([u8; 32], [u8; MLKEM768_CT_LEN], [u8; 32]);

fn hybrid_encapsulate<R: CryptoRng + RngCore>(
    rng: &mut R,
    hop: &MixNodeDescriptor,
) -> Result<HybridEncapResult, OnionError> {
    let hop_x_pk = hop.x25519_pubkey()?;
    let hop_ml_pk_bytes = hop.mlkem768_pubkey()?;
    let mut eph_sk = [0u8; 32];
    rng.fill_bytes(&mut eph_sk);
    let eph_pk = x25519(eph_sk, X25519_BASEPOINT_BYTES);
    let mut x_ss = x25519(eph_sk, hop_x_pk);
    eph_sk.zeroize();
    if bool::from(x_ss.ct_eq(&[0u8; 32])) {
        x_ss.zeroize();
        return Err(OnionError::Kem("low-order hop X25519 public key"));
    }

    let ek = EncapsulationKey::new(&ML_KEM_768, &hop_ml_pk_bytes)
        .map_err(|_| OnionError::Kem("invalid ML-KEM-768 encapsulation key"))?;
    let (ct_obj, ss_obj) = ek
        .encapsulate()
        .map_err(|_| OnionError::Kem("ML-KEM-768 encapsulation failed"))?;
    let mut mlkem_ct = [0u8; MLKEM768_CT_LEN];
    mlkem_ct.copy_from_slice(ct_obj.as_ref());
    let mut ml_ss = ss_obj.as_ref().to_vec();

    let key = combine_hybrid_secret(
        &x_ss,
        &ml_ss,
        &eph_pk,
        &mlkem_ct,
        &hop_x_pk,
        &hop_ml_pk_bytes,
    );
    x_ss.zeroize();
    ml_ss.zeroize();
    Ok((eph_pk, mlkem_ct, key))
}

fn onion_len_mask(sym_key: &[u8; 32], nonce: &[u8; ONION_NONCE_LEN]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-onion-len-mask-v1\n");
    h.update(sym_key);
    h.update(nonce);
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn mask_u32_len(len: usize, sym_key: &[u8; 32], nonce: &[u8; ONION_NONCE_LEN]) -> [u8; 4] {
    let mask = onion_len_mask(sym_key, nonce);
    let raw = (len as u32).to_le_bytes();
    core::array::from_fn(|i| raw[i] ^ mask[i])
}

fn unmask_u32_len(masked: &[u8; 4], sym_key: &[u8; 32], nonce: &[u8; ONION_NONCE_LEN]) -> usize {
    let mask = onion_len_mask(sym_key, nonce);
    let raw: [u8; 4] = core::array::from_fn(|i| masked[i] ^ mask[i]);
    u32::from_le_bytes(raw) as usize
}

/// Deterministic replay-detection tag for an onion packet (`SHA-256(domain || eph_x || mlkem_ct)`).
pub fn onion_replay_tag(packet: &OnionMixPacket) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-onion-replay-v1\n");
    h.update(&packet.bytes[12..44]);
    h.update(&packet.bytes[44..44 + MLKEM768_CT_LEN]);
    h.finalize().into()
}

fn onion_aad(
    hop_id: u32,
    eph_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    hop_x25519_pk: &[u8; 32],
    hop_mlkem768_pk: &[u8],
) -> Vec<u8> {
    let mlkem_pk_hash: [u8; 32] = Sha256::digest(hop_mlkem768_pk).into();
    let mut aad = Vec::with_capacity(ONION_AAD_DOMAIN.len() + 4 + 32 + MLKEM768_CT_LEN + 64);
    aad.extend_from_slice(ONION_AAD_DOMAIN);
    aad.extend_from_slice(&hop_id.to_be_bytes());
    aad.extend_from_slice(eph_x25519_pk);
    aad.extend_from_slice(mlkem_ct);
    aad.extend_from_slice(hop_x25519_pk);
    aad.extend_from_slice(&mlkem_pk_hash);
    aad
}

fn onion_sig_message(
    hop_id: u32,
    eph_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    nonce: &[u8; ONION_NONCE_LEN],
    ct: &[u8; ONION_CIPHERTEXT_BYTES],
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(ONION_SIG_DOMAIN);
    h.update(hop_id.to_be_bytes());
    h.update(eph_x25519_pk);
    h.update(mlkem_ct);
    h.update(nonce);
    h.update(ct);
    let digest = h.finalize();
    let mut msg = Vec::with_capacity(ONION_SIG_DOMAIN.len() + 32);
    msg.extend_from_slice(ONION_SIG_DOMAIN);
    msg.extend_from_slice(&digest);
    msg
}

fn sign_and_frame_packet<R: CryptoRng + RngCore>(
    rng: &mut R,
    hop_id: u32,
    eph_x: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    nonce: &[u8; ONION_NONCE_LEN],
    ct: &[u8; ONION_CIPHERTEXT_BYTES],
) -> Result<OnionMixPacket, OnionError> {
    let mut eph_ed_bytes = [0u8; 32];
    rng.fill_bytes(&mut eph_ed_bytes);
    let eph_ed = SigningKey::from_bytes(&eph_ed_bytes);
    eph_ed_bytes.zeroize();
    let mut eph_mldsa_root = [0u8; 32];
    rng.fill_bytes(&mut eph_mldsa_root);
    let mut eph_mldsa_seed = derive_mldsa_seed(MIX_MLDSA_DOMAIN, &eph_mldsa_root);
    eph_mldsa_root.zeroize();

    let sig_msg = onion_sig_message(hop_id, eph_x, mlkem_ct, nonce, ct);
    let ed_sig = eph_ed.sign(&sig_msg).to_bytes();
    let ed_pk = eph_ed.verifying_key().to_bytes();
    let (mldsa_pk_hex, mldsa_sig_hex) = sign_mldsa65_ephemeral_hex(&eph_mldsa_seed, &sig_msg)
        .map_err(|_| OnionError::SignatureFailed("ML-DSA-65 signing failed"))?;
    let mldsa_pk_bytes = hex::decode(&mldsa_pk_hex)
        .map_err(|_| OnionError::SignatureFailed("ML-DSA-65 pubkey hex failed"))?;
    let mldsa_sig_bytes = hex::decode(&mldsa_sig_hex)
        .map_err(|_| OnionError::SignatureFailed("ML-DSA-65 sig hex failed"))?;
    eph_mldsa_seed.zeroize();

    if mldsa_pk_bytes.len() != ML_DSA_65_PUBKEY_LEN || mldsa_sig_bytes.len() != ML_DSA_65_SIG_LEN {
        return Err(OnionError::SignatureFailed("ML-DSA-65 length mismatch"));
    }

    let mut bytes = [0u8; ONION_PACKET_BYTES];
    let mut off = 0;
    bytes[off..off + 4].copy_from_slice(&ONION_MAGIC);
    off += 4;
    bytes[off..off + 4].copy_from_slice(&ONION_VERSION.to_le_bytes());
    off += 4;
    bytes[off..off + 4].copy_from_slice(&hop_id.to_le_bytes());
    off += 4;
    bytes[off..off + 32].copy_from_slice(eph_x);
    off += 32;
    bytes[off..off + MLKEM768_CT_LEN].copy_from_slice(mlkem_ct);
    off += MLKEM768_CT_LEN;
    bytes[off..off + ONION_NONCE_LEN].copy_from_slice(nonce);
    off += ONION_NONCE_LEN;
    bytes[off..off + 32].copy_from_slice(&ed_pk);
    off += 32;
    bytes[off..off + 64].copy_from_slice(&ed_sig);
    off += 64;
    bytes[off..off + ML_DSA_65_PUBKEY_LEN].copy_from_slice(&mldsa_pk_bytes);
    off += ML_DSA_65_PUBKEY_LEN;
    bytes[off..off + ML_DSA_65_SIG_LEN].copy_from_slice(&mldsa_sig_bytes);
    off += ML_DSA_65_SIG_LEN;
    debug_assert_eq!(off, ONION_HEADER_BYTES);
    bytes[off..off + ONION_CIPHERTEXT_BYTES].copy_from_slice(ct);
    Ok(OnionMixPacket { bytes })
}

/// Fixed-size `16384`-byte onion mix packet carrying hybrid KEM + ChaCha20-Poly1305 + dual PQ sig.
#[derive(Clone, PartialEq, Eq)]
pub struct OnionMixPacket {
    pub bytes: [u8; ONION_PACKET_BYTES],
}

impl std::fmt::Debug for OnionMixPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionMixPacket")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl OnionMixPacket {
    pub fn as_bytes(&self) -> &[u8; ONION_PACKET_BYTES] {
        &self.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OnionError> {
        if bytes.len() != ONION_PACKET_BYTES {
            return Err(OnionError::InvalidPacket(
                "onion packet must be exactly 16384 bytes",
            ));
        }
        if bytes[0..4] != ONION_MAGIC {
            return Err(OnionError::InvalidPacket("invalid onion magic"));
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != ONION_VERSION {
            return Err(OnionError::InvalidPacket("unsupported onion version"));
        }
        let mut arr = [0u8; ONION_PACKET_BYTES];
        arr.copy_from_slice(bytes);
        Ok(Self { bytes: arr })
    }
}

fn is_loopback_url(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("https://[::1]")
}

fn extract_host(raw: &str) -> &str {
    let rest = raw.split_once("://").map(|(_, r)| r).unwrap_or(raw);
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or(authority)
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

/// Return true if a single mix node descriptor satisfies `policy`'s transport/host constraints.
pub(crate) fn is_node_allowed_by_policy(
    node: &MixNodeDescriptor,
    policy: RouteDiversityPolicy,
) -> bool {
    if node.endpoint_url.trim().is_empty() || node.operator_id.trim().is_empty() {
        return false;
    }
    match policy {
        RouteDiversityPolicy::StrictMultiOperator => {
            node.endpoint_url.starts_with("https://")
                && !is_loopback_url(&node.endpoint_url)
                && !extract_host(&node.endpoint_url).is_empty()
        }
        RouteDiversityPolicy::AllowLocalTest => true,
    }
}

/// Enforce real-world multi-operator diversity across 2–3 onion mix hops.
pub fn validate_route_diversity(
    hops: &[MixNodeDescriptor],
    policy: RouteDiversityPolicy,
) -> Result<(), OnionError> {
    if !(MIN_MIX_HOPS..=MAX_MIX_HOPS).contains(&hops.len()) {
        return Err(OnionError::InvalidHopCount(hops.len()));
    }
    let mut seen_x = std::collections::HashSet::new();
    let mut seen_ml = std::collections::HashSet::new();
    let mut seen_dsa = std::collections::HashSet::new();
    let mut seen_ops = std::collections::HashSet::new();
    let mut seen_hosts = std::collections::HashSet::new();
    let mut seen_endpoints = std::collections::HashSet::new();
    let mut pinned_vk: Option<&str> = None;

    for hop in hops {
        if !seen_x.insert(hop.x25519_pubkey_hex.as_str()) {
            return Err(OnionError::InsufficientRouteDiversity(
                "duplicate X25519 key across hops",
            ));
        }
        if !seen_ml.insert(hop.mlkem768_pubkey_hex.as_str()) {
            return Err(OnionError::InsufficientRouteDiversity(
                "duplicate ML-KEM-768 key across hops",
            ));
        }
        if !seen_dsa.insert(hop.mldsa65_pubkey_sha256.as_str()) {
            return Err(OnionError::InsufficientRouteDiversity(
                "duplicate ML-DSA-65 identity across hops",
            ));
        }
        if hop.operator_id.trim().is_empty() {
            return Err(OnionError::InsufficientRouteDiversity(
                "missing operator_id on mix hop descriptor",
            ));
        }
        if !seen_ops.insert(hop.operator_id.trim()) {
            return Err(OnionError::InsufficientRouteDiversity(
                "duplicate operator_id across mix hops (independent operators required)",
            ));
        }
        if !seen_endpoints.insert(hop.endpoint_url.trim_end_matches('/')) {
            return Err(OnionError::InsufficientRouteDiversity(
                "duplicate endpoint_url across mix hops",
            ));
        }
        if !hop.vk_sha256.is_empty() {
            if let Some(prev) = pinned_vk {
                if prev != hop.vk_sha256 {
                    return Err(OnionError::InsufficientRouteDiversity(
                        "mismatched vk_sha256 across mix hops",
                    ));
                }
            } else {
                pinned_vk = Some(&hop.vk_sha256);
            }
        }
        if policy == RouteDiversityPolicy::StrictMultiOperator {
            if !hop.endpoint_url.starts_with("https://") {
                return Err(OnionError::InsufficientRouteDiversity(
                    "strict multi-operator routes require https:// endpoints",
                ));
            }
            if is_loopback_url(&hop.endpoint_url) {
                return Err(OnionError::InsufficientRouteDiversity(
                    "strict multi-operator routes forbid loopback endpoints",
                ));
            }
            let host = extract_host(&hop.endpoint_url).to_ascii_lowercase();
            if host.is_empty() || !seen_hosts.insert(host) {
                return Err(OnionError::InsufficientRouteDiversity(
                    "strict multi-operator routes require distinct hostnames",
                ));
            }
        }
    }
    Ok(())
}

/// Build a 2- or 3-hop `X25519MLKEM768 + ChaCha20-Poly1305` onion packet with explicit
/// route-diversity policy enforcement.
pub fn build_onion_packet_with_policy<R: CryptoRng + RngCore>(
    rng: &mut R,
    hops: &[MixNodeDescriptor],
    inner_envelope: &PaddedProofEnvelope,
    policy: RouteDiversityPolicy,
) -> Result<OnionMixPacket, OnionError> {
    validate_route_diversity(hops, policy)?;
    build_layered_packet(rng, hops, LAYER_KIND_EXIT, inner_envelope.as_bytes())
}

/// Build a 2- or 3-hop `X25519MLKEM768 + ChaCha20-Poly1305` onion packet signed with an
/// ephemeral per-envelope `Ed25519 + ML-DSA-65` keypair (never the user's Pipe account key).
/// Automatically enforces `StrictMultiOperator` for non-loopback routes and `AllowLocalTest`
/// only when every hop is loopback (still enforcing distinct operators & keys).
pub fn build_onion_packet<R: CryptoRng + RngCore>(
    rng: &mut R,
    hops: &[MixNodeDescriptor],
    inner_envelope: &PaddedProofEnvelope,
) -> Result<OnionMixPacket, OnionError> {
    let policy = if !hops.is_empty() && hops.iter().all(|h| is_loopback_url(&h.endpoint_url)) {
        RouteDiversityPolicy::AllowLocalTest
    } else {
        RouteDiversityPolicy::StrictMultiOperator
    };
    build_onion_packet_with_policy(rng, hops, inner_envelope, policy)
}

/// Build a 2- or 3-hop `X25519MLKEM768 + ChaCha20-Poly1305` onion packet carrying a v2
/// hybrid PQ `6656`-byte `PaddedProofEnvelopeV2` inside the same `16384`-byte wire frame.
pub fn build_onion_packet_v2_with_policy<R: CryptoRng + RngCore>(
    rng: &mut R,
    hops: &[MixNodeDescriptor],
    inner_envelope: &PaddedProofEnvelopeV2,
    policy: RouteDiversityPolicy,
) -> Result<OnionMixPacket, OnionError> {
    validate_route_diversity(hops, policy)?;
    build_layered_packet(rng, hops, LAYER_KIND_EXIT_V2, inner_envelope.as_bytes())
}

/// Build an indistinguishable `16,384`-byte v2 cover-traffic onion packet padded to
/// `PADDED_ENVELOPE_V2_BYTES` (`6656 B`).
pub fn build_cover_onion_packet_v2<R: CryptoRng + RngCore>(
    rng: &mut R,
    hops: &[MixNodeDescriptor],
    policy: RouteDiversityPolicy,
) -> Result<OnionMixPacket, OnionError> {
    validate_route_diversity(hops, policy)?;
    let mut cover_payload = vec![0u8; PADDED_ENVELOPE_V2_BYTES];
    rng.fill_bytes(&mut cover_payload);
    build_layered_packet(rng, hops, LAYER_KIND_COVER_V2, &cover_payload)
}

/// Build an indistinguishable `16,384`-byte cover-traffic onion packet (`LAYER_KIND_COVER`).
/// Exit hops verify and absorb it without touching the L1 exit batcher or spending gas.
pub fn build_cover_onion_packet<R: CryptoRng + RngCore>(
    rng: &mut R,
    hops: &[MixNodeDescriptor],
    policy: RouteDiversityPolicy,
) -> Result<OnionMixPacket, OnionError> {
    validate_route_diversity(hops, policy)?;
    let mut cover_payload = vec![0u8; PADDED_ENVELOPE_BYTES];
    rng.fill_bytes(&mut cover_payload);
    build_layered_packet(rng, hops, LAYER_KIND_COVER, &cover_payload)
}

fn build_layered_packet<R: CryptoRng + RngCore>(
    rng: &mut R,
    hops: &[MixNodeDescriptor],
    exit_kind: u8,
    inner_bytes: &[u8],
) -> Result<OnionMixPacket, OnionError> {
    let total_hops = hops.len() as u8;
    let last_idx = hops.len() - 1;
    let mut core_ct = inner_bytes.to_vec();
    let mut next_capsule: Vec<u8> = Vec::new();
    let mut outer_packet: Option<OnionMixPacket> = None;

    for idx in (0..hops.len()).rev() {
        let hop = &hops[idx];
        let (eph_x, ml_ct, mut sym_key) = hybrid_encapsulate(rng, hop)?;
        let mut nonce = [0u8; ONION_NONCE_LEN];
        rng.fill_bytes(&mut nonce);

        let is_exit = idx == last_idx;
        let next_url_bytes = if is_exit {
            &[][..]
        } else {
            hops[idx + 1].endpoint_url.as_bytes()
        };
        if next_url_bytes.len() > 255 {
            return Err(OnionError::InvalidPacket("hop URL exceeds 255 bytes"));
        }

        let mut layer_pt =
            Vec::with_capacity(64 + next_url_bytes.len() + next_capsule.len() + core_ct.len());
        if is_exit {
            layer_pt.push(exit_kind);
            layer_pt.push(total_hops);
            layer_pt.extend_from_slice(&0u16.to_le_bytes());
        } else {
            layer_pt.push(LAYER_KIND_FORWARD);
            layer_pt.push(total_hops);
            layer_pt.extend_from_slice(&(next_url_bytes.len() as u16).to_le_bytes());
            layer_pt.extend_from_slice(next_url_bytes);
            layer_pt.extend_from_slice(&(next_capsule.len() as u32).to_le_bytes());
            layer_pt.extend_from_slice(&next_capsule);
        }
        layer_pt.extend_from_slice(&(core_ct.len() as u32).to_le_bytes());
        layer_pt.extend_from_slice(&core_ct);

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &sym_key)
            .map_err(|_| OnionError::Kem("invalid ChaCha20 key"))?;
        let aead = LessSafeKey::new(unbound);
        let hop_x_pk = hop.x25519_pubkey()?;
        let hop_ml_pk = hop.mlkem768_pubkey()?;
        // Use a random per-hop tag instead of cleartext `idx` (0, 1, 2) so passive observers
        // cannot learn hop position from the outer packet header.
        let hop_tag: u32 = rng.next_u32();
        let aad = onion_aad(hop_tag, &eph_x, &ml_ct, &hop_x_pk, &hop_ml_pk);
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut layer_pt,
        )
        .map_err(|_| OnionError::DecryptFailed)?;
        // Mask inner ciphertext length under `(sym_key, nonce)` so passive observers cannot
        // distinguish hop position, route length, or PRV1 vs PRV2 from `ct_padded[0..4]`.
        let masked_len = mask_u32_len(layer_pt.len(), &sym_key, &nonce);
        sym_key.zeroize();

        if idx == 0 {
            if 4 + layer_pt.len() > ONION_CIPHERTEXT_BYTES {
                return Err(OnionError::InvalidPacket(
                    "onion layers exceed 16384-byte frame",
                ));
            }
            let mut ct_padded = [0u8; ONION_CIPHERTEXT_BYTES];
            rng.fill_bytes(&mut ct_padded);
            ct_padded[0..4].copy_from_slice(&masked_len);
            ct_padded[4..4 + layer_pt.len()].copy_from_slice(&layer_pt);
            outer_packet = Some(sign_and_frame_packet(
                rng, hop_tag, &eph_x, &ml_ct, &nonce, &ct_padded,
            )?);
        } else {
            let mut capsule = Vec::with_capacity(HOP_CAPSULE_LEN);
            capsule.extend_from_slice(&eph_x);
            capsule.extend_from_slice(&ml_ct);
            capsule.extend_from_slice(&nonce);
            capsule.extend_from_slice(&hop_tag.to_le_bytes());
            capsule.extend_from_slice(&masked_len);
            next_capsule = capsule;
            core_ct = layer_pt;
        }
    }

    outer_packet.ok_or(OnionError::InvalidPacket(
        "failed to construct outer packet",
    ))
}

/// Result of peeling one `X25519MLKEM768 + ChaCha20-Poly1305` onion layer.
#[derive(Clone, Debug)]
pub enum OnionAction {
    /// Forward the re-padded fixed `16384`-byte packet to `next_hop_url`.
    Forward {
        next_hop_url: String,
        next_packet: Box<OnionMixPacket>,
    },
    /// Exit hop: submit the inner `4096`-byte shielded envelope via batch jitter relayer.
    ExitSubmit {
        envelope: Box<PaddedProofEnvelope>,
        total_hops: u8,
    },
    /// Exit hop: submit the inner `6656`-byte v2 hybrid PQ envelope (`PRV2`).
    ExitSubmitV2 {
        envelope: Box<PaddedProofEnvelopeV2>,
        total_hops: u8,
    },
    /// Exit hop: indistinguishable cover-traffic packet; absorb cleanly without L1 submission.
    DropCover { total_hops: u8 },
}

/// Verify the ephemeral `Ed25519 + ML-DSA-65` envelope signature and peel one hybrid KEM layer.
pub fn peel_onion_layer<R: CryptoRng + RngCore>(
    rng: &mut R,
    node: &MixNodeIdentity,
    packet: &OnionMixPacket,
) -> Result<OnionAction, OnionError> {
    let b = &packet.bytes;
    if b[0..4] != ONION_MAGIC {
        return Err(OnionError::InvalidPacket("bad magic"));
    }
    let version = u32::from_le_bytes(b[4..8].try_into().unwrap());
    if version != ONION_VERSION {
        return Err(OnionError::InvalidPacket("unsupported onion version"));
    }
    let hop_id = u32::from_le_bytes(b[8..12].try_into().unwrap());
    let mut off = 12;
    let mut eph_x = [0u8; 32];
    eph_x.copy_from_slice(&b[off..off + 32]);
    off += 32;
    let mut mlkem_ct = [0u8; MLKEM768_CT_LEN];
    mlkem_ct.copy_from_slice(&b[off..off + MLKEM768_CT_LEN]);
    off += MLKEM768_CT_LEN;
    let mut nonce = [0u8; ONION_NONCE_LEN];
    nonce.copy_from_slice(&b[off..off + ONION_NONCE_LEN]);
    off += ONION_NONCE_LEN;
    let mut ed_pk_bytes = [0u8; 32];
    ed_pk_bytes.copy_from_slice(&b[off..off + 32]);
    off += 32;
    let mut ed_sig_bytes = [0u8; 64];
    ed_sig_bytes.copy_from_slice(&b[off..off + 64]);
    off += 64;
    let mldsa_pk = &b[off..off + ML_DSA_65_PUBKEY_LEN];
    off += ML_DSA_65_PUBKEY_LEN;
    let mldsa_sig = &b[off..off + ML_DSA_65_SIG_LEN];
    off += ML_DSA_65_SIG_LEN;
    let mut ct_padded = [0u8; ONION_CIPHERTEXT_BYTES];
    ct_padded.copy_from_slice(&b[off..off + ONION_CIPHERTEXT_BYTES]);

    // 1. Verify BOTH Ed25519 and FIPS 204 ML-DSA-65 ephemeral signatures BEFORE decapsulating.
    let sig_msg = onion_sig_message(hop_id, &eph_x, &mlkem_ct, &nonce, &ct_padded);
    let vk = VerifyingKey::from_bytes(&ed_pk_bytes)
        .map_err(|_| OnionError::SignatureFailed("invalid Ed25519 pubkey"))?;
    vk.verify(&sig_msg, &Signature::from_bytes(&ed_sig_bytes))
        .map_err(|_| OnionError::SignatureFailed("Ed25519 verification failed"))?;
    verify_mldsa65_hex(&hex::encode(mldsa_pk), &hex::encode(mldsa_sig), &sig_msg)
        .map_err(|_| OnionError::SignatureFailed("ML-DSA-65 verification failed"))?;

    // 2. Hybrid X25519MLKEM768 decapsulation + unmask inner length + ChaCha20-Poly1305 decryption.
    let mut sym_key = node.hybrid_decapsulate(&eph_x, &mlkem_ct)?;
    let masked_len: [u8; 4] = ct_padded[0..4].try_into().unwrap();
    let inner_len = unmask_u32_len(&masked_len, &sym_key, &nonce);
    if inner_len < ONION_TAG_LEN || 4 + inner_len > ONION_CIPHERTEXT_BYTES {
        sym_key.zeroize();
        return Err(OnionError::InvalidPacket("invalid layer ciphertext length"));
    }
    let mut buf = ct_padded[4..4 + inner_len].to_vec();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &sym_key)
        .map_err(|_| OnionError::Kem("invalid ChaCha20 key"))?;
    sym_key.zeroize();
    let aead = LessSafeKey::new(unbound);
    let aad = onion_aad(
        hop_id,
        &eph_x,
        &mlkem_ct,
        &node.x25519_pk,
        &node.mlkem_pk_bytes,
    );
    let pt = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut buf,
        )
        .map_err(|_| OnionError::DecryptFailed)?;

    decode_layer_plaintext(rng, pt)
}

fn decode_layer_plaintext<R: CryptoRng + RngCore>(
    rng: &mut R,
    pt: &[u8],
) -> Result<OnionAction, OnionError> {
    if pt.len() < 4 {
        return Err(OnionError::InvalidPacket("truncated layer plaintext"));
    }
    let kind = pt[0];
    let total_hops = pt[1];
    let url_len = u16::from_le_bytes(pt[2..4].try_into().unwrap()) as usize;
    match kind {
        LAYER_KIND_EXIT => {
            if total_hops < MIN_MIX_HOPS as u8 {
                return Err(OnionError::InsufficientHops(total_hops));
            }
            if pt.len() < 8 {
                return Err(OnionError::InvalidPacket("truncated exit envelope len"));
            }
            let env_len = u32::from_le_bytes(pt[4..8].try_into().unwrap()) as usize;
            if env_len != PADDED_ENVELOPE_BYTES || pt.len() != 8 + env_len {
                return Err(OnionError::InvalidPacket("invalid exit envelope length"));
            }
            let env = PaddedProofEnvelope::from_bytes(&pt[8..8 + env_len])
                .ok_or(OnionError::InvalidPacket("corrupt inner proof envelope"))?;
            Ok(OnionAction::ExitSubmit {
                envelope: Box::new(env),
                total_hops,
            })
        }
        LAYER_KIND_EXIT_V2 => {
            if total_hops < MIN_MIX_HOPS as u8 {
                return Err(OnionError::InsufficientHops(total_hops));
            }
            if pt.len() < 8 {
                return Err(OnionError::InvalidPacket("truncated v2 exit envelope len"));
            }
            let env_len = u32::from_le_bytes(pt[4..8].try_into().unwrap()) as usize;
            if env_len != PADDED_ENVELOPE_V2_BYTES || pt.len() != 8 + env_len {
                return Err(OnionError::InvalidPacket("invalid v2 exit envelope length"));
            }
            let env = PaddedProofEnvelopeV2::from_bytes(&pt[8..8 + env_len])
                .ok_or(OnionError::InvalidPacket("corrupt v2 proof envelope"))?;
            Ok(OnionAction::ExitSubmitV2 {
                envelope: Box::new(env),
                total_hops,
            })
        }
        LAYER_KIND_COVER => {
            if total_hops < MIN_MIX_HOPS as u8 {
                return Err(OnionError::InsufficientHops(total_hops));
            }
            if pt.len() < 8 {
                return Err(OnionError::InvalidPacket("truncated cover envelope len"));
            }
            let env_len = u32::from_le_bytes(pt[4..8].try_into().unwrap()) as usize;
            if env_len != PADDED_ENVELOPE_BYTES || pt.len() != 8 + env_len {
                return Err(OnionError::InvalidPacket("invalid cover envelope length"));
            }
            Ok(OnionAction::DropCover { total_hops })
        }
        LAYER_KIND_COVER_V2 => {
            if total_hops < MIN_MIX_HOPS as u8 {
                return Err(OnionError::InsufficientHops(total_hops));
            }
            if pt.len() < 8 {
                return Err(OnionError::InvalidPacket("truncated v2 cover envelope len"));
            }
            let env_len = u32::from_le_bytes(pt[4..8].try_into().unwrap()) as usize;
            if env_len != PADDED_ENVELOPE_V2_BYTES || pt.len() != 8 + env_len {
                return Err(OnionError::InvalidPacket(
                    "invalid v2 cover envelope length",
                ));
            }
            Ok(OnionAction::DropCover { total_hops })
        }
        LAYER_KIND_FORWARD => {
            let mut pos = 4;
            if pt.len() < pos + url_len + 8 {
                return Err(OnionError::InvalidPacket("truncated forward hop"));
            }
            let next_hop_url = std::str::from_utf8(&pt[pos..pos + url_len])
                .map_err(|_| OnionError::InvalidPacket("non-UTF8 hop URL"))?
                .to_string();
            pos += url_len;
            let cap_len = u32::from_le_bytes(pt[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if cap_len != HOP_CAPSULE_LEN || pt.len() < pos + cap_len + 4 {
                return Err(OnionError::InvalidPacket("invalid downstream capsule"));
            }
            let cap = &pt[pos..pos + cap_len];
            pos += cap_len;
            let body_len = u32::from_le_bytes(pt[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if body_len == 0 || 4 + body_len > ONION_CIPHERTEXT_BYTES || pt.len() != pos + body_len
            {
                return Err(OnionError::InvalidPacket(
                    "invalid downstream ciphertext len",
                ));
            }
            let body = &pt[pos..pos + body_len];

            let mut next_x = [0u8; 32];
            next_x.copy_from_slice(&cap[0..32]);
            let mut next_ml = [0u8; MLKEM768_CT_LEN];
            next_ml.copy_from_slice(&cap[32..32 + MLKEM768_CT_LEN]);
            let mut next_nonce = [0u8; ONION_NONCE_LEN];
            next_nonce.copy_from_slice(
                &cap[32 + MLKEM768_CT_LEN..32 + MLKEM768_CT_LEN + ONION_NONCE_LEN],
            );
            let tag_off = 32 + MLKEM768_CT_LEN + ONION_NONCE_LEN;
            let next_hop_tag = u32::from_le_bytes(cap[tag_off..tag_off + 4].try_into().unwrap());
            let next_masked_len: [u8; 4] = cap[tag_off + 4..tag_off + 8].try_into().unwrap();

            let mut ct_padded = [0u8; ONION_CIPHERTEXT_BYTES];
            rng.fill_bytes(&mut ct_padded);
            ct_padded[0..4].copy_from_slice(&next_masked_len);
            ct_padded[4..4 + body_len].copy_from_slice(body);

            let next_packet = sign_and_frame_packet(
                rng,
                next_hop_tag,
                &next_x,
                &next_ml,
                &next_nonce,
                &ct_padded,
            )?;

            Ok(OnionAction::Forward {
                next_hop_url,
                next_packet: Box::new(next_packet),
            })
        }
        _ => Err(OnionError::InvalidPacket("unknown onion layer kind")),
    }
}

/// Fixed-cadence / randomized-jitter batch relayer preventing slot-timing correlation.
#[derive(Clone, Debug)]
pub struct MixJitterConfig {
    pub min_jitter_ms: u64,
    pub max_jitter_ms: u64,
    pub target_batch_size: usize,
}

impl Default for MixJitterConfig {
    fn default() -> Self {
        Self {
            min_jitter_ms: 250,
            max_jitter_ms: 1_500,
            target_batch_size: 8,
        }
    }
}

pub struct MixJitterBatcher {
    cfg: MixJitterConfig,
    pending: Vec<(u64, PaddedProofEnvelope)>,
}

impl MixJitterBatcher {
    pub fn new(cfg: MixJitterConfig) -> Self {
        Self {
            cfg,
            pending: Vec::new(),
        }
    }

    /// Queue a pre-verified envelope with a randomized release delay window (ms).
    pub fn enqueue<R: RngCore>(
        &mut self,
        rng: &mut R,
        now_ms: u64,
        env: PaddedProofEnvelope,
    ) -> u64 {
        let span = self
            .cfg
            .max_jitter_ms
            .saturating_sub(self.cfg.min_jitter_ms);
        let jitter = if span == 0 {
            self.cfg.min_jitter_ms
        } else {
            self.cfg.min_jitter_ms + rng.gen_range(0..=span)
        };
        let release_at = now_ms.saturating_add(jitter);
        self.pending.push((release_at, env));
        ((jitter / 250) + 1) * 250
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Re-queue unsent envelopes (e.g. after a transient Solana L1 RPC failure) so they
    /// are retried on the next flush instead of being dropped.
    pub fn requeue_front(&mut self, release_at_ms: u64, envelopes: Vec<PaddedProofEnvelope>) {
        let mut restored: Vec<(u64, PaddedProofEnvelope)> =
            envelopes.into_iter().map(|e| (release_at_ms, e)).collect();
        restored.append(&mut self.pending);
        self.pending = restored;
    }

    /// Drain ready envelopes, shuffling order and padding up to `target_batch_size` with
    /// uniform random cover envelopes when `pad_cover` is enabled.
    pub fn flush_ready<R: RngCore>(
        &mut self,
        rng: &mut R,
        now_ms: u64,
        pad_cover: bool,
    ) -> Vec<PaddedProofEnvelope> {
        let mut ready = Vec::new();
        let mut keep = Vec::new();
        for item in self.pending.drain(..) {
            if item.0 <= now_ms {
                ready.push(item.1);
            } else {
                keep.push(item);
            }
        }
        self.pending = keep;
        if ready.is_empty() {
            return ready;
        }
        if pad_cover {
            while ready.len() < self.cfg.target_batch_size {
                let mut cover = [0u8; PADDED_ENVELOPE_BYTES];
                rng.fill_bytes(&mut cover);
                cover[0..4].copy_from_slice(&crate::prover::ENVELOPE_MAGIC);
                cover[4..8].copy_from_slice(&crate::prover::ENVELOPE_VERSION.to_le_bytes());
                ready.push(PaddedProofEnvelope { bytes: cover });
            }
        }
        for i in (1..ready.len()).rev() {
            let j = rng.gen_range(0..=i);
            ready.swap(i, j);
        }
        ready
    }
}
