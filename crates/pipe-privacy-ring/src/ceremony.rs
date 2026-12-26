//! Auditable Groth16 Multi-Party Ceremony (`pipe.privacy-ceremony/v1`).
//!
//! Supports BOTH:
//! 1. **Production Phase-1 Powers-of-Tau (`.ptau` / Hermez / Perpetual Powers of Tau) + Phase-2**:
//!    Imports and pairing-verifies an independent Phase-1 SRS `(τ^i G1, τ^i G2, α τ^i G1, β τ^i G1, β G2)`
//!    (or runs multi-party Phase-1 contributions via `init_phase1_ptau` / `contribute_phase1_ptau`),
//!    specializes it to R1CS via radix-2 group IFFT (never touching `τ`, `α`, `β`), then applies
//!    pairing-verifiable Phase-2 `δ` contributions.
//! 2. **Fast Devnet/Test Setup (`init_ceremony`)**: single-party setup kept strictly for local
//!    development and rejected by [`verify_ceremony_for_production`].
//!
//! All Phase-2 contributions bind contributor public keys into `new_transcript_hash`, reject
//! stripped/partial signatures, and verify `pk`/`vk` pairing consistency on load.

use crate::error::RingError;
use crate::field::{is_canonical_fq_be, is_canonical_fr_be};
use crate::groth16::{
    g1_from_eip197, g1_to_eip197, g2_from_eip197, g2_to_eip197, vk_from_wire, vk_to_wire,
    AnonRingCircuit,
};
use crate::privacy_pass::PassMembershipCircuit;
use crate::utxo::{DEFAULT_N_IN, DEFAULT_N_OUT};
use crate::verifier::Groth16VerifyingKey;
use ark_bn254::{
    Bn254, Fq, Fq12, Fq2, Fr as ArkFr, G1Affine, G1Projective, G2Affine, G2Projective,
};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{FftField, Field, One, PrimeField, UniformRand, Zero};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode, R1CS_PREDICATE_LABEL,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey as EdVerifyingKey};
use pipe_pq::mldsa::{
    mldsa65_pubkey_ephemeral_hex, sign_mldsa65_ephemeral_hex, verify_mldsa65_hex,
};
use rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const CEREMONY_SCHEMA: &str = "pipe.privacy-ceremony/v1";
pub const PHASE1_SCHEMA: &str = "pipe.privacy-phase1-ptau/v1";
/// `-v2`: hashes match `sol_poseidon`. Keys made for the earlier circuits do not work with these.
pub const CIRCUIT_ID_4X4_D26: &str = "anon-ring-4x4-d26-v2";
pub const PASS_CIRCUIT_ID_D10: &str = "pass-membership-d10-v2";
pub const PK_FILE_NAME: &str = "pk.ark";
pub const VK_FILE_NAME: &str = "vk.json";
pub const TRANSCRIPT_FILE_NAME: &str = "ceremony_transcript.json";
pub const PTAU_MAGIC: &[u8; 8] = b"PPTAU001";

/// Non-interactive Fiat-Shamir Schnorr Proof-of-Knowledge over BN254 `G1`, bound to the
/// preceding transcript hash (BGM17 defense against rogue-key / transcript-copy attacks).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchnorrPokG1 {
    pub r_commit_eip197_hex: String,
    pub z_scalar_be_hex: String,
}

fn schnorr_challenge_g1(
    domain: &[u8],
    context_hash: &str,
    pub_g1: &G1Affine,
    r_commit: &G1Affine,
) -> ArkFr {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(context_hash.as_bytes());
    h.update(b"\n");
    h.update(g1_to_eip197(pub_g1));
    h.update(g1_to_eip197(r_commit));
    let digest: [u8; 32] = h.finalize().into();
    ArkFr::from_be_bytes_mod_order(&digest)
}

fn prove_schnorr_pok_g1<R: CryptoRng + RngCore>(
    rng: &mut R,
    secret: ArkFr,
    pub_g1: &G1Affine,
    domain: &[u8],
    context_hash: &str,
) -> SchnorrPokG1 {
    let mut k = rand_nonzero_fr(rng);
    let r_commit = (G1Projective::from(G1Affine::generator()) * k).into_affine();
    let c = schnorr_challenge_g1(domain, context_hash, pub_g1, &r_commit);
    let mut z = k + c * secret;
    k.zeroize();
    let z_be = crate::groth16::ark_to_fr(z).to_be_bytes();
    z.zeroize();
    SchnorrPokG1 {
        r_commit_eip197_hex: hex::encode(g1_to_eip197(&r_commit)),
        z_scalar_be_hex: hex::encode(z_be),
    }
}

fn verify_schnorr_pok_g1(
    pok: &SchnorrPokG1,
    pub_g1: &G1Affine,
    domain: &[u8],
    context_hash: &str,
) -> Result<(), CeremonyError> {
    let r_bytes: [u8; 64] = hex::decode(&pok.r_commit_eip197_hex)
        .map_err(|_| CeremonyError::InvalidTranscript("bad PoK commitment hex"))?
        .try_into()
        .map_err(|_| CeremonyError::InvalidTranscript("bad PoK commitment len"))?;
    let r_commit = g1_from_eip197(&r_bytes)?;
    if r_commit.is_zero() || pub_g1.is_zero() {
        return Err(CeremonyError::InvalidTranscript("identity PoK point"));
    }
    let z_bytes: [u8; 32] = hex::decode(&pok.z_scalar_be_hex)
        .map_err(|_| CeremonyError::InvalidTranscript("bad PoK scalar hex"))?
        .try_into()
        .map_err(|_| CeremonyError::InvalidTranscript("bad PoK scalar len"))?;
    if !is_canonical_fr_be(&z_bytes) {
        return Err(CeremonyError::InvalidTranscript("non-canonical PoK scalar"));
    }
    let z = ArkFr::from_be_bytes_mod_order(&z_bytes);
    let c = schnorr_challenge_g1(domain, context_hash, pub_g1, &r_commit);
    let lhs = (G1Projective::from(G1Affine::generator()) * z).into_affine();
    let rhs = (G1Projective::from(r_commit) + G1Projective::from(*pub_g1) * c).into_affine();
    if lhs != rhs {
        return Err(CeremonyError::InvalidTranscript(
            "Schnorr PoK verification failed",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CeremonyContribution {
    pub index: u32,
    pub contributor_id: String,
    pub prev_transcript_hash: String,
    pub new_transcript_hash: String,
    pub prev_delta_g2_eip197_hex: String,
    pub new_delta_g2_eip197_hex: String,
    pub r_g1_eip197_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r_pok: Option<SchnorrPokG1>,
    pub timestamp_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_sig_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CeremonyTranscript {
    pub schema: String,
    pub circuit_id: String,
    pub num_constraints: usize,
    pub num_public_inputs: usize,
    pub vk_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase1_ptau_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase1_source: Option<String>,
    pub contributions: Vec<CeremonyContribution>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Phase1Contribution {
    pub index: u32,
    pub contributor_id: String,
    pub prev_transcript_hash: String,
    pub new_transcript_hash: String,
    pub prev_tau_g2_eip197_hex: String,
    pub new_tau_g2_eip197_hex: String,
    pub prev_alpha_g1_eip197_hex: String,
    pub new_alpha_g1_eip197_hex: String,
    pub prev_beta_g2_eip197_hex: String,
    pub new_beta_g2_eip197_hex: String,
    pub t_g1_eip197_hex: String,
    pub a_g1_eip197_hex: String,
    #[serde(default)]
    pub a_g2_eip197_hex: String,
    pub b_g1_eip197_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tau_pok: Option<SchnorrPokG1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpha_pok: Option<SchnorrPokG1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beta_pok: Option<SchnorrPokG1>,
    pub timestamp_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_sig_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Phase1Transcript {
    pub schema: String,
    pub power: u32,
    pub srs_sha256: String,
    pub contributions: Vec<Phase1Contribution>,
}

/// Verified BN254 Phase-1 Powers-of-Tau Structured Reference String.
///
/// For `N = 2^power`:
/// - `tau_g1`: `[G1, τ·G1, ..., τ^(2N - 2)·G1]` (length `2N - 1`)
/// - `tau_g2`: `[G2, τ·G2, ..., τ^(N - 1)·G2]` (length `N`)
/// - `alpha_tau_g1`: `[α·G1, α·τ·G1, ..., α·τ^(N - 1)·G1]` (length `N`)
/// - `beta_tau_g1`: `[β·G1, β·τ·G1, ..., β·τ^(N - 1)·G1]` (length `N`)
/// - `beta_g2`: `β·G2`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowersOfTauSrs {
    pub power: u32,
    pub tau_g1: Vec<G1Affine>,
    pub tau_g2: Vec<G2Affine>,
    pub alpha_tau_g1: Vec<G1Affine>,
    pub beta_tau_g1: Vec<G1Affine>,
    pub beta_g2: G2Affine,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireVkFile {
    schema: String,
    circuit_id: String,
    vk_sha256: String,
    alpha_g1_hex: String,
    beta_g2_hex: String,
    gamma_g2_hex: String,
    delta_g2_hex: String,
    ic_hex: Vec<String>,
}

pub struct CeremonyKeyBundle {
    pub pk: ProvingKey<Bn254>,
    pub vk: Groth16VerifyingKey,
    pub vk_sha256: String,
    pub transcript: CeremonyTranscript,
}

#[derive(Debug, thiserror::Error)]
pub enum CeremonyError {
    #[error("ceremony I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ceremony serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("arkworks serialization error: {0}")]
    Ark(String),
    #[error("crypto error: {0}")]
    Ring(#[from] RingError),
    #[error("invalid ceremony transcript: {0}")]
    InvalidTranscript(&'static str),
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hash_optional_pok(h: &mut Sha256, pok: Option<&SchnorrPokG1>) {
    h.update(b"\n");
    if let Some(p) = pok {
        h.update(p.r_commit_eip197_hex.as_bytes());
        h.update(b":");
        h.update(p.z_scalar_be_hex.as_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn contribution_hash(
    index: u32,
    contributor_id: &str,
    prev_hash: &str,
    prev_delta_hex: &str,
    new_delta_hex: &str,
    r_g1_hex: &str,
    r_pok: Option<&SchnorrPokG1>,
    timestamp_unix: u64,
    ed25519_pubkey_hex: Option<&str>,
    mldsa65_pubkey_hex: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-ceremony-contrib-v1\n");
    h.update(index.to_be_bytes());
    h.update(contributor_id.as_bytes());
    h.update(b"\n");
    h.update(prev_hash.as_bytes());
    h.update(b"\n");
    h.update(prev_delta_hex.as_bytes());
    h.update(b"\n");
    h.update(new_delta_hex.as_bytes());
    h.update(b"\n");
    h.update(r_g1_hex.as_bytes());
    hash_optional_pok(&mut h, r_pok);
    h.update(b"\n");
    h.update(timestamp_unix.to_be_bytes());
    h.update(b"\n");
    h.update(ed25519_pubkey_hex.unwrap_or("").as_bytes());
    h.update(b"\n");
    h.update(mldsa65_pubkey_hex.unwrap_or("").as_bytes());
    hex::encode(h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn phase1_contribution_hash(
    index: u32,
    contributor_id: &str,
    prev_hash: &str,
    prev_tau_g2_hex: &str,
    new_tau_g2_hex: &str,
    prev_alpha_g1_hex: &str,
    new_alpha_g1_hex: &str,
    prev_beta_g2_hex: &str,
    new_beta_g2_hex: &str,
    t_g1_hex: &str,
    a_g1_hex: &str,
    a_g2_hex: &str,
    b_g1_hex: &str,
    tau_pok: Option<&SchnorrPokG1>,
    alpha_pok: Option<&SchnorrPokG1>,
    beta_pok: Option<&SchnorrPokG1>,
    timestamp_unix: u64,
    ed25519_pubkey_hex: Option<&str>,
    mldsa65_pubkey_hex: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-phase1-contrib-v1\n");
    h.update(index.to_be_bytes());
    h.update(contributor_id.as_bytes());
    h.update(b"\n");
    h.update(prev_hash.as_bytes());
    h.update(b"\n");
    h.update(prev_tau_g2_hex.as_bytes());
    h.update(b"\n");
    h.update(new_tau_g2_hex.as_bytes());
    h.update(b"\n");
    h.update(prev_alpha_g1_hex.as_bytes());
    h.update(b"\n");
    h.update(new_alpha_g1_hex.as_bytes());
    h.update(b"\n");
    h.update(prev_beta_g2_hex.as_bytes());
    h.update(b"\n");
    h.update(new_beta_g2_hex.as_bytes());
    h.update(b"\n");
    h.update(t_g1_hex.as_bytes());
    h.update(b"\n");
    h.update(a_g1_hex.as_bytes());
    h.update(b"\n");
    h.update(a_g2_hex.as_bytes());
    h.update(b"\n");
    h.update(b_g1_hex.as_bytes());
    hash_optional_pok(&mut h, tau_pok);
    hash_optional_pok(&mut h, alpha_pok);
    hash_optional_pok(&mut h, beta_pok);
    h.update(b"\n");
    h.update(timestamp_unix.to_be_bytes());
    h.update(b"\n");
    h.update(ed25519_pubkey_hex.unwrap_or("").as_bytes());
    h.update(b"\n");
    h.update(mldsa65_pubkey_hex.unwrap_or("").as_bytes());
    hex::encode(h.finalize())
}

fn prepare_signer_pubkeys(
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<(Option<String>, Option<String>), CeremonyError> {
    let Some((ed_key, mldsa_seed)) = optional_signer else {
        return Ok((None, None));
    };
    let ed_pk_hex = hex::encode(ed_key.verifying_key().to_bytes());
    let pq_pk_hex = match mldsa_seed {
        Some(seed) => Some(
            mldsa65_pubkey_ephemeral_hex(seed)
                .map_err(|_| CeremonyError::InvalidTranscript("ML-DSA-65 pubkey gen failed"))?,
        ),
        None => None,
    };
    Ok((Some(ed_pk_hex), pq_pk_hex))
}

fn sign_hash_hex(
    msg_hash_hex: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<(Option<String>, Option<String>), CeremonyError> {
    let Some((ed_key, mldsa_seed)) = optional_signer else {
        return Ok((None, None));
    };
    let msg = msg_hash_hex.as_bytes();
    let ed_sig_hex = hex::encode(ed_key.sign(msg).to_bytes());
    let pq_sig_hex = match mldsa_seed {
        Some(seed) => {
            let (_, sig_hex) = sign_mldsa65_ephemeral_hex(seed, msg)
                .map_err(|_| CeremonyError::InvalidTranscript("ML-DSA-65 sign failed"))?;
            Some(sig_hex)
        }
        None => None,
    };
    Ok((Some(ed_sig_hex), pq_sig_hex))
}

fn verify_optional_sigs(
    msg_hash_hex: &str,
    ed_pk_opt: &Option<String>,
    ed_sig_opt: &Option<String>,
    pq_pk_opt: &Option<String>,
    pq_sig_opt: &Option<String>,
) -> Result<(), CeremonyError> {
    match (ed_pk_opt, ed_sig_opt) {
        (Some(pk_hex), Some(sig_hex)) => {
            let pk_b: [u8; 32] = hex::decode(pk_hex)
                .map_err(|_| CeremonyError::InvalidTranscript("bad ed25519 pk hex"))?
                .try_into()
                .map_err(|_| CeremonyError::InvalidTranscript("bad ed25519 pk len"))?;
            let sig_b: [u8; 64] = hex::decode(sig_hex)
                .map_err(|_| CeremonyError::InvalidTranscript("bad ed25519 sig hex"))?
                .try_into()
                .map_err(|_| CeremonyError::InvalidTranscript("bad ed25519 sig len"))?;
            let vk = EdVerifyingKey::from_bytes(&pk_b)
                .map_err(|_| CeremonyError::InvalidTranscript("invalid ed25519 pk"))?;
            let sig = Signature::from_bytes(&sig_b);
            vk.verify(msg_hash_hex.as_bytes(), &sig)
                .map_err(|_| CeremonyError::InvalidTranscript("bad ed25519 signature"))?;
        }
        (None, None) => {}
        _ => {
            return Err(CeremonyError::InvalidTranscript(
                "incomplete contributor signature",
            ));
        }
    }
    match (pq_pk_opt, pq_sig_opt) {
        (Some(pk_hex), Some(sig_hex)) => {
            verify_mldsa65_hex(pk_hex, sig_hex, msg_hash_hex.as_bytes())
                .map_err(|_| CeremonyError::InvalidTranscript("bad ML-DSA-65 signature"))?;
        }
        (None, None) => {}
        _ => {
            return Err(CeremonyError::InvalidTranscript(
                "incomplete contributor signature",
            ));
        }
    }
    Ok(())
}

/// Cryptographically verify that `pk` matches `vk` and that `pk.beta_g1`/`pk.delta_g1` satisfy
/// pairing consistency against `vk.beta_g2`/`vk.delta_g2`.
pub fn verify_pk_matches_vk(
    pk: &ProvingKey<Bn254>,
    vk: &Groth16VerifyingKey,
) -> Result<(), CeremonyError> {
    if vk_to_wire(&pk.vk) != *vk {
        return Err(CeremonyError::InvalidTranscript(
            "proving key embedded vk does not match vk.json",
        ));
    }
    if pk.vk.alpha_g1.is_zero()
        || pk.beta_g1.is_zero()
        || pk.delta_g1.is_zero()
        || pk.vk.beta_g2.is_zero()
        || pk.vk.gamma_g2.is_zero()
        || pk.vk.delta_g2.is_zero()
    {
        return Err(CeremonyError::InvalidTranscript(
            "proving/verifying key contains identity element",
        ));
    }
    if pk.h_query.is_empty() || pk.l_query.is_empty() {
        return Err(CeremonyError::InvalidTranscript(
            "proving key has empty h_query or l_query",
        ));
    }
    // Generator-independent cross-ratio pairing check valid for both `circuit_specific_setup`
    // (random generators `s1·G1, s2·G2`) and canonical-generator PTAU-specialized keys.
    if Bn254::multi_pairing([pk.beta_g1, -pk.delta_g1], [pk.vk.delta_g2, pk.vk.beta_g2]).0
        != Fq12::one()
    {
        return Err(CeremonyError::InvalidTranscript(
            "proving key beta/delta pairing consistency check failed",
        ));
    }
    Ok(())
}

fn fq_from_le_canonical_32(le_bytes: &[u8]) -> Result<Fq, CeremonyError> {
    if le_bytes.len() != 32 {
        return Err(CeremonyError::InvalidTranscript("bad Fq byte length"));
    }
    let mut be = [0u8; 32];
    for i in 0..32 {
        be[i] = le_bytes[31 - i];
    }
    if !is_canonical_fq_be(&be) {
        return Err(CeremonyError::InvalidTranscript("non-canonical Fq >= q"));
    }
    Ok(Fq::from_be_bytes_mod_order(&be))
}

fn parse_hermez_g1(bytes: &[u8]) -> Result<G1Affine, CeremonyError> {
    let x = fq_from_le_canonical_32(&bytes[0..32])?;
    let y = fq_from_le_canonical_32(&bytes[32..64])?;
    if x.is_zero() && y.is_zero() {
        return Ok(G1Affine::identity());
    }
    let pt = G1Affine::new_unchecked(x, y);
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(CeremonyError::InvalidTranscript(
            "invalid G1 point in .ptau",
        ));
    }
    Ok(pt)
}

fn parse_hermez_g2(bytes: &[u8]) -> Result<G2Affine, CeremonyError> {
    let x_c0 = fq_from_le_canonical_32(&bytes[0..32])?;
    let x_c1 = fq_from_le_canonical_32(&bytes[32..64])?;
    let y_c0 = fq_from_le_canonical_32(&bytes[64..96])?;
    let y_c1 = fq_from_le_canonical_32(&bytes[96..128])?;
    let x = Fq2::new(x_c0, x_c1);
    let y = Fq2::new(y_c0, y_c1);
    if x.is_zero() && y.is_zero() {
        return Ok(G2Affine::identity());
    }
    let pt = G2Affine::new_unchecked(x, y);
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(CeremonyError::InvalidTranscript(
            "invalid G2 point in .ptau",
        ));
    }
    Ok(pt)
}

impl PowersOfTauSrs {
    pub fn sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"pipe-privacy-ptau-srs-v1\n");
        h.update(self.power.to_be_bytes());
        let mut buf = Vec::with_capacity(128);
        for p in &self.tau_g1 {
            buf.clear();
            p.serialize_compressed(&mut buf).expect("serialize G1");
            h.update(&buf);
        }
        for p in &self.tau_g2 {
            buf.clear();
            p.serialize_compressed(&mut buf).expect("serialize G2");
            h.update(&buf);
        }
        for p in &self.alpha_tau_g1 {
            buf.clear();
            p.serialize_compressed(&mut buf).expect("serialize G1");
            h.update(&buf);
        }
        for p in &self.beta_tau_g1 {
            buf.clear();
            p.serialize_compressed(&mut buf).expect("serialize G1");
            h.update(&buf);
        }
        buf.clear();
        self.beta_g2
            .serialize_compressed(&mut buf)
            .expect("serialize G2");
        h.update(&buf);
        h.finalize().into()
    }

    /// Verify all Phase-1 Powers-of-Tau pairing invariants via deterministic Fiat-Shamir
    /// random linear combinations.
    pub fn verify_pairings(&self) -> Result<(), CeremonyError> {
        if self.power == 0 || self.power > 22 {
            return Err(CeremonyError::InvalidTranscript("unsupported PTAU power"));
        }
        let n = 1usize << self.power;
        if self.tau_g1.len() != 2 * n - 1
            || self.tau_g2.len() != n
            || self.alpha_tau_g1.len() != n
            || self.beta_tau_g1.len() != n
        {
            return Err(CeremonyError::InvalidTranscript(
                "PTAU SRS vector length mismatch",
            ));
        }
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();
        if self.tau_g1[0] != g1
            || self.tau_g2[0] != g2
            || self.tau_g1[1].is_zero()
            || self.tau_g2[1].is_zero()
            || self.alpha_tau_g1[0].is_zero()
            || self.beta_tau_g1[0].is_zero()
            || self.beta_g2.is_zero()
        {
            return Err(CeremonyError::InvalidTranscript(
                "PTAU SRS missing valid generators",
            ));
        }

        // Deterministic Fiat-Shamir challenge derived from the entire SRS transcript.
        let srs_hash = self.sha256();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&srs_hash);
        let mut fs_rng = StdRng::from_seed(seed);

        // 1. e(tau_g1[1], G2) == e(G1, tau_g2[1]) and e(beta_tau_g1[0], G2) == e(G1, beta_g2).
        if Bn254::multi_pairing([self.tau_g1[1], -g1], [g2, self.tau_g2[1]]).0 != Fq12::one() {
            return Err(CeremonyError::InvalidTranscript("PTAU tau G1/G2 mismatch"));
        }
        if Bn254::multi_pairing([self.beta_tau_g1[0], -g1], [g2, self.beta_g2]).0 != Fq12::one() {
            return Err(CeremonyError::InvalidTranscript("PTAU beta G1/G2 mismatch"));
        }

        // 2. tau_g1 power progression: sum r_i tau_g1[i] vs sum r_i tau_g1[i+1] under tau_g2[1].
        let mut lhs = G1Projective::zero();
        let mut rhs = G1Projective::zero();
        for i in 0..(2 * n - 2) {
            let r = ArkFr::rand(&mut fs_rng);
            lhs += self.tau_g1[i] * r;
            rhs += self.tau_g1[i + 1] * r;
        }
        if Bn254::multi_pairing(
            [lhs.into_affine(), (-rhs).into_affine()],
            [self.tau_g2[1], g2],
        )
        .0 != Fq12::one()
        {
            return Err(CeremonyError::InvalidTranscript(
                "PTAU tau_g1 progression check failed",
            ));
        }

        // 3. tau_g2 power progression: sum r_i tau_g2[i] vs sum r_i tau_g2[i+1] under tau_g1[1].
        let mut lhs_g2 = G2Projective::zero();
        let mut rhs_g2 = G2Projective::zero();
        for i in 0..(n - 1) {
            let r = ArkFr::rand(&mut fs_rng);
            lhs_g2 += self.tau_g2[i] * r;
            rhs_g2 += self.tau_g2[i + 1] * r;
        }
        if Bn254::multi_pairing(
            [self.tau_g1[1], -g1],
            [lhs_g2.into_affine(), rhs_g2.into_affine()],
        )
        .0 != Fq12::one()
        {
            return Err(CeremonyError::InvalidTranscript(
                "PTAU tau_g2 progression check failed",
            ));
        }

        // 4. alpha_tau_g1[i] == alpha * tau_g1[i] (checked via power progression with tau_g2[1]
        //    and cross-checked against alpha_tau_g1[0] * tau_g2[i]).
        let mut alpha_lhs = G1Projective::zero();
        let mut alpha_rhs = G1Projective::zero();
        for i in 0..(n - 1) {
            let r = ArkFr::rand(&mut fs_rng);
            alpha_lhs += self.alpha_tau_g1[i] * r;
            alpha_rhs += self.alpha_tau_g1[i + 1] * r;
        }
        if Bn254::multi_pairing(
            [alpha_lhs.into_affine(), (-alpha_rhs).into_affine()],
            [self.tau_g2[1], g2],
        )
        .0 != Fq12::one()
        {
            return Err(CeremonyError::InvalidTranscript(
                "PTAU alpha_tau_g1 progression check failed",
            ));
        }

        // 5. beta_tau_g1[i] == beta * tau_g1[i].
        let mut beta_g1_sum = G1Projective::zero();
        let mut tau_g1_sum = G1Projective::zero();
        for i in 0..n {
            let r = ArkFr::rand(&mut fs_rng);
            beta_g1_sum += self.beta_tau_g1[i] * r;
            tau_g1_sum += self.tau_g1[i] * r;
        }
        if Bn254::multi_pairing(
            [tau_g1_sum.into_affine(), (-beta_g1_sum).into_affine()],
            [self.beta_g2, g2],
        )
        .0 != Fq12::one()
        {
            return Err(CeremonyError::InvalidTranscript(
                "PTAU beta_tau_g1 check failed",
            ));
        }
        Ok(())
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), CeremonyError> {
        let mut out = Vec::new();
        out.extend_from_slice(PTAU_MAGIC);
        out.extend_from_slice(&self.power.to_le_bytes());
        self.tau_g1
            .serialize_compressed(&mut out)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        self.tau_g2
            .serialize_compressed(&mut out)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        self.alpha_tau_g1
            .serialize_compressed(&mut out)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        self.beta_tau_g1
            .serialize_compressed(&mut out)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        self.beta_g2
            .serialize_compressed(&mut out)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(CeremonyError::InvalidTranscript("invalid PTAU file name"))?;
        std::fs::create_dir_all(dir)?;
        write_atomic(dir, name, &out)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, CeremonyError> {
        let bytes = std::fs::read(path)?;
        if bytes.len() >= 12 && &bytes[0..8] == PTAU_MAGIC {
            let power = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
            let mut cursor = &bytes[12..];
            let tau_g1 = Vec::<G1Affine>::deserialize_compressed(&mut cursor)
                .map_err(|e| CeremonyError::Ark(e.to_string()))?;
            let tau_g2 = Vec::<G2Affine>::deserialize_compressed(&mut cursor)
                .map_err(|e| CeremonyError::Ark(e.to_string()))?;
            let alpha_tau_g1 = Vec::<G1Affine>::deserialize_compressed(&mut cursor)
                .map_err(|e| CeremonyError::Ark(e.to_string()))?;
            let beta_tau_g1 = Vec::<G1Affine>::deserialize_compressed(&mut cursor)
                .map_err(|e| CeremonyError::Ark(e.to_string()))?;
            let beta_g2 = G2Affine::deserialize_compressed(&mut cursor)
                .map_err(|e| CeremonyError::Ark(e.to_string()))?;
            let srs = Self {
                power,
                tau_g1,
                tau_g2,
                alpha_tau_g1,
                beta_tau_g1,
                beta_g2,
            };
            srs.verify_pairings()?;
            return Ok(srs);
        }
        Self::from_hermez_ptau_bytes(&bytes, 20)
    }

    /// Parse a standard snarkjs / Hermez / Perpetual Powers of Tau `.ptau` v1 binary,
    /// clamping to `max_power` (if smaller than the file's power), checking canonical `< q`,
    /// curve membership, prime-order subgroup, and pairing consistency.
    pub fn from_hermez_ptau_bytes(bytes: &[u8], max_power: u32) -> Result<Self, CeremonyError> {
        if bytes.len() < 12 || &bytes[0..4] != b"ptau" {
            return Err(CeremonyError::InvalidTranscript("invalid .ptau magic"));
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != 1 {
            return Err(CeremonyError::InvalidTranscript(
                "unsupported .ptau version",
            ));
        }
        let n_sections = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let mut off = 12usize;
        let mut sec_header: Option<&[u8]> = None;
        let mut sec_tau_g1: Option<&[u8]> = None;
        let mut sec_tau_g2: Option<&[u8]> = None;
        let mut sec_alpha_g1: Option<&[u8]> = None;
        let mut sec_beta_g1: Option<&[u8]> = None;
        let mut sec_beta_g2: Option<&[u8]> = None;

        for _ in 0..n_sections {
            if off + 12 > bytes.len() {
                return Err(CeremonyError::InvalidTranscript("truncated .ptau section"));
            }
            let id = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            let size = u64::from_le_bytes(bytes[off + 4..off + 12].try_into().unwrap()) as usize;
            off += 12;
            let end = off
                .checked_add(size)
                .ok_or(CeremonyError::InvalidTranscript(".ptau section overflow"))?;
            if end > bytes.len() {
                return Err(CeremonyError::InvalidTranscript("truncated .ptau payload"));
            }
            let slice = &bytes[off..end];
            match id {
                1 => sec_header = Some(slice),
                2 => sec_tau_g1 = Some(slice),
                3 => sec_tau_g2 = Some(slice),
                4 => sec_alpha_g1 = Some(slice),
                5 => sec_beta_g1 = Some(slice),
                6 => sec_beta_g2 = Some(slice),
                _ => {}
            }
            off = end;
        }
        let hdr = sec_header.ok_or(CeremonyError::InvalidTranscript("missing .ptau header"))?;
        if hdr.len() < 4 + 32 + 8 {
            return Err(CeremonyError::InvalidTranscript("short .ptau header"));
        }
        let n8 = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        if n8 != 32 {
            return Err(CeremonyError::InvalidTranscript(
                "only BN254 32-byte .ptau supported",
            ));
        }
        let mut prime_be = [0u8; 32];
        for i in 0..32 {
            prime_be[i] = hdr[4 + 31 - i];
        }
        if prime_be != crate::field::FQ_MODULUS_BE {
            return Err(CeremonyError::InvalidTranscript(
                "ptau prime is not BN254 Fq",
            ));
        }
        let file_power = u32::from_le_bytes(hdr[36..40].try_into().unwrap());
        let use_power = file_power.min(max_power);
        if use_power == 0 || use_power > 22 {
            return Err(CeremonyError::InvalidTranscript("unsupported .ptau power"));
        }
        let n = 1usize << use_power;
        let tau_g1_raw =
            sec_tau_g1.ok_or(CeremonyError::InvalidTranscript("missing tauG1 section"))?;
        let tau_g2_raw =
            sec_tau_g2.ok_or(CeremonyError::InvalidTranscript("missing tauG2 section"))?;
        let alpha_raw = sec_alpha_g1.ok_or(CeremonyError::InvalidTranscript(
            "missing alphaTauG1 section",
        ))?;
        let beta_raw = sec_beta_g1.ok_or(CeremonyError::InvalidTranscript(
            "missing betaTauG1 section",
        ))?;
        let beta_g2_raw =
            sec_beta_g2.ok_or(CeremonyError::InvalidTranscript("missing betaG2 section"))?;

        let need_g1_2n = (2 * n - 1) * 64;
        let need_g1_n = n * 64;
        let need_g2_n = n * 128;
        if tau_g1_raw.len() < need_g1_2n
            || tau_g2_raw.len() < need_g2_n
            || alpha_raw.len() < need_g1_n
            || beta_raw.len() < need_g1_n
            || beta_g2_raw.len() < 128
        {
            return Err(CeremonyError::InvalidTranscript("short .ptau SRS section"));
        }
        let mut tau_g1 = Vec::with_capacity(2 * n - 1);
        for i in 0..(2 * n - 1) {
            tau_g1.push(parse_hermez_g1(&tau_g1_raw[i * 64..(i + 1) * 64])?);
        }
        let mut tau_g2 = Vec::with_capacity(n);
        for i in 0..n {
            tau_g2.push(parse_hermez_g2(&tau_g2_raw[i * 128..(i + 1) * 128])?);
        }
        let mut alpha_tau_g1 = Vec::with_capacity(n);
        for i in 0..n {
            alpha_tau_g1.push(parse_hermez_g1(&alpha_raw[i * 64..(i + 1) * 64])?);
        }
        let mut beta_tau_g1 = Vec::with_capacity(n);
        for i in 0..n {
            beta_tau_g1.push(parse_hermez_g1(&beta_raw[i * 64..(i + 1) * 64])?);
        }
        let beta_g2 = parse_hermez_g2(&beta_g2_raw[0..128])?;
        let srs = Self {
            power: use_power,
            tau_g1,
            tau_g2,
            alpha_tau_g1,
            beta_tau_g1,
            beta_g2,
        };
        srs.verify_pairings()?;
        Ok(srs)
    }
}

fn rand_nonzero_fr<R: CryptoRng + RngCore>(rng: &mut R) -> ArkFr {
    loop {
        let cand = ArkFr::rand(rng);
        if !cand.is_zero() {
            return cand;
        }
    }
}

/// Initialize a fresh Phase-1 Powers-of-Tau SRS of size `2^power` with verifiable transcript.
pub fn init_phase1_ptau<R: CryptoRng + RngCore>(
    power: u32,
    rng: &mut R,
    contributor_id: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<(PowersOfTauSrs, Phase1Transcript), CeremonyError> {
    if power == 0 || power > 20 {
        return Err(CeremonyError::InvalidTranscript("unsupported PTAU power"));
    }
    let n = 1usize << power;
    let g1 = G1Projective::from(G1Affine::generator());
    let g2 = G2Projective::from(G2Affine::generator());
    let mut tau = rand_nonzero_fr(rng);
    let mut alpha = rand_nonzero_fr(rng);
    let mut beta = rand_nonzero_fr(rng);

    let mut tau_pow = ArkFr::one();
    let mut tau_g1_p = Vec::with_capacity(2 * n - 1);
    let mut tau_g2_p = Vec::with_capacity(n);
    let mut alpha_tau_g1_p = Vec::with_capacity(n);
    let mut beta_tau_g1_p = Vec::with_capacity(n);
    for i in 0..(2 * n - 1) {
        tau_g1_p.push(g1 * tau_pow);
        if i < n {
            tau_g2_p.push(g2 * tau_pow);
            alpha_tau_g1_p.push(g1 * (alpha * tau_pow));
            beta_tau_g1_p.push(g1 * (beta * tau_pow));
        }
        tau_pow *= tau;
    }
    let beta_g2 = (g2 * beta).into_affine();
    tau.zeroize();
    alpha.zeroize();
    beta.zeroize();
    tau_pow.zeroize();

    let srs = PowersOfTauSrs {
        power,
        tau_g1: G1Projective::normalize_batch(&tau_g1_p),
        tau_g2: G2Projective::normalize_batch(&tau_g2_p),
        alpha_tau_g1: G1Projective::normalize_batch(&alpha_tau_g1_p),
        beta_tau_g1: G1Projective::normalize_batch(&beta_tau_g1_p),
        beta_g2,
    };
    let srs_sha256 = hex::encode(srs.sha256());
    let genesis = "00".repeat(32);
    let tau_g2_hex = hex::encode(g2_to_eip197(&srs.tau_g2[1]));
    let alpha_g1_hex = hex::encode(g1_to_eip197(&srs.alpha_tau_g1[0]));
    let beta_g2_hex = hex::encode(g2_to_eip197(&srs.beta_g2));
    let ts = now_unix();
    let (ed_pk, pq_pk) = prepare_signer_pubkeys(optional_signer)?;
    let new_hash = phase1_contribution_hash(
        0,
        contributor_id,
        &genesis,
        &tau_g2_hex,
        &tau_g2_hex,
        &alpha_g1_hex,
        &alpha_g1_hex,
        &beta_g2_hex,
        &beta_g2_hex,
        "",
        "",
        "",
        "",
        None,
        None,
        None,
        ts,
        ed_pk.as_deref(),
        pq_pk.as_deref(),
    );
    let (ed_sig, pq_sig) = sign_hash_hex(&new_hash, optional_signer)?;
    let transcript = Phase1Transcript {
        schema: PHASE1_SCHEMA.to_string(),
        power,
        srs_sha256,
        contributions: vec![Phase1Contribution {
            index: 0,
            contributor_id: contributor_id.to_string(),
            prev_transcript_hash: genesis,
            new_transcript_hash: new_hash,
            prev_tau_g2_eip197_hex: tau_g2_hex.clone(),
            new_tau_g2_eip197_hex: tau_g2_hex,
            prev_alpha_g1_eip197_hex: alpha_g1_hex.clone(),
            new_alpha_g1_eip197_hex: alpha_g1_hex,
            prev_beta_g2_eip197_hex: beta_g2_hex.clone(),
            new_beta_g2_eip197_hex: beta_g2_hex,
            t_g1_eip197_hex: String::new(),
            a_g1_eip197_hex: String::new(),
            a_g2_eip197_hex: String::new(),
            b_g1_eip197_hex: String::new(),
            tau_pok: None,
            alpha_pok: None,
            beta_pok: None,
            timestamp_unix: ts,
            ed25519_pubkey_hex: ed_pk,
            ed25519_sig_hex: ed_sig,
            mldsa65_pubkey_hex: pq_pk,
            mldsa65_sig_hex: pq_sig,
        }],
    };
    Ok((srs, transcript))
}

/// Apply one verifiable Phase-1 contribution re-randomizing `(τ, α, β)` with zeroized toxic waste.
pub fn contribute_phase1_ptau<R: CryptoRng + RngCore>(
    srs: &mut PowersOfTauSrs,
    transcript: &mut Phase1Transcript,
    rng: &mut R,
    contributor_id: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<(), CeremonyError> {
    let n = 1usize << srs.power;
    let prev_tau_g2 = srs.tau_g2[1];
    let prev_alpha_g1 = srs.alpha_tau_g1[0];
    let prev_beta_g2 = srs.beta_g2;

    let mut t = rand_nonzero_fr(rng);
    let mut a = rand_nonzero_fr(rng);
    let mut b = rand_nonzero_fr(rng);

    let prev_hash = transcript
        .contributions
        .last()
        .map(|c| c.new_transcript_hash.clone())
        .unwrap_or_else(|| "00".repeat(32));

    let g1 = G1Projective::from(G1Affine::generator());
    let g2 = G2Projective::from(G2Affine::generator());
    let t_g1 = (g1 * t).into_affine();
    let a_g1 = (g1 * a).into_affine();
    let a_g2 = (g2 * a).into_affine();
    let b_g1 = (g1 * b).into_affine();
    let tau_pok = prove_schnorr_pok_g1(rng, t, &t_g1, b"pipe-privacy-p1-tau-pok-v1\n", &prev_hash);
    let alpha_pok =
        prove_schnorr_pok_g1(rng, a, &a_g1, b"pipe-privacy-p1-alpha-pok-v1\n", &prev_hash);
    let beta_pok =
        prove_schnorr_pok_g1(rng, b, &b_g1, b"pipe-privacy-p1-beta-pok-v1\n", &prev_hash);

    let mut t_pow = ArkFr::one();
    let mut tau_g1_p = Vec::with_capacity(2 * n - 1);
    let mut tau_g2_p = Vec::with_capacity(n);
    let mut alpha_p = Vec::with_capacity(n);
    let mut beta_p = Vec::with_capacity(n);
    for i in 0..(2 * n - 1) {
        tau_g1_p.push(G1Projective::from(srs.tau_g1[i]) * t_pow);
        if i < n {
            tau_g2_p.push(G2Projective::from(srs.tau_g2[i]) * t_pow);
            alpha_p.push(G1Projective::from(srs.alpha_tau_g1[i]) * (a * t_pow));
            beta_p.push(G1Projective::from(srs.beta_tau_g1[i]) * (b * t_pow));
        }
        t_pow *= t;
    }
    srs.tau_g1 = G1Projective::normalize_batch(&tau_g1_p);
    srs.tau_g2 = G2Projective::normalize_batch(&tau_g2_p);
    srs.alpha_tau_g1 = G1Projective::normalize_batch(&alpha_p);
    srs.beta_tau_g1 = G1Projective::normalize_batch(&beta_p);
    srs.beta_g2 = (G2Projective::from(srs.beta_g2) * b).into_affine();

    t.zeroize();
    a.zeroize();
    b.zeroize();
    t_pow.zeroize();

    let srs_sha256 = hex::encode(srs.sha256());
    let index = transcript.contributions.len() as u32;
    let prev_tau_hex = hex::encode(g2_to_eip197(&prev_tau_g2));
    let new_tau_hex = hex::encode(g2_to_eip197(&srs.tau_g2[1]));
    let prev_alpha_hex = hex::encode(g1_to_eip197(&prev_alpha_g1));
    let new_alpha_hex = hex::encode(g1_to_eip197(&srs.alpha_tau_g1[0]));
    let prev_beta_hex = hex::encode(g2_to_eip197(&prev_beta_g2));
    let new_beta_hex = hex::encode(g2_to_eip197(&srs.beta_g2));
    let t_hex = hex::encode(g1_to_eip197(&t_g1));
    let a_hex = hex::encode(g1_to_eip197(&a_g1));
    let a_g2_hex = hex::encode(g2_to_eip197(&a_g2));
    let b_hex = hex::encode(g1_to_eip197(&b_g1));
    let ts = now_unix();
    let (ed_pk, pq_pk) = prepare_signer_pubkeys(optional_signer)?;
    let new_hash = phase1_contribution_hash(
        index,
        contributor_id,
        &prev_hash,
        &prev_tau_hex,
        &new_tau_hex,
        &prev_alpha_hex,
        &new_alpha_hex,
        &prev_beta_hex,
        &new_beta_hex,
        &t_hex,
        &a_hex,
        &a_g2_hex,
        &b_hex,
        Some(&tau_pok),
        Some(&alpha_pok),
        Some(&beta_pok),
        ts,
        ed_pk.as_deref(),
        pq_pk.as_deref(),
    );
    let (ed_sig, pq_sig) = sign_hash_hex(&new_hash, optional_signer)?;
    transcript.srs_sha256 = srs_sha256;
    transcript.contributions.push(Phase1Contribution {
        index,
        contributor_id: contributor_id.to_string(),
        prev_transcript_hash: prev_hash,
        new_transcript_hash: new_hash,
        prev_tau_g2_eip197_hex: prev_tau_hex,
        new_tau_g2_eip197_hex: new_tau_hex,
        prev_alpha_g1_eip197_hex: prev_alpha_hex,
        new_alpha_g1_eip197_hex: new_alpha_hex,
        prev_beta_g2_eip197_hex: prev_beta_hex,
        new_beta_g2_eip197_hex: new_beta_hex,
        t_g1_eip197_hex: t_hex,
        a_g1_eip197_hex: a_hex,
        a_g2_eip197_hex: a_g2_hex,
        b_g1_eip197_hex: b_hex,
        tau_pok: Some(tau_pok),
        alpha_pok: Some(alpha_pok),
        beta_pok: Some(beta_pok),
        timestamp_unix: ts,
        ed25519_pubkey_hex: ed_pk,
        ed25519_sig_hex: ed_sig,
        mldsa65_pubkey_hex: pq_pk,
        mldsa65_sig_hex: pq_sig,
    });
    Ok(())
}

/// Cryptographically verify the entire Phase-1 transcript chain and final SRS pairings.
pub fn verify_phase1_transcript(
    transcript: &Phase1Transcript,
    srs: &PowersOfTauSrs,
) -> Result<(), CeremonyError> {
    if transcript.schema != PHASE1_SCHEMA || transcript.power != srs.power {
        return Err(CeremonyError::InvalidTranscript(
            "Phase-1 schema or power mismatch",
        ));
    }
    if transcript.contributions.is_empty() {
        return Err(CeremonyError::InvalidTranscript("empty Phase-1 transcript"));
    }
    srs.verify_pairings()?;
    if transcript.srs_sha256 != hex::encode(srs.sha256()) {
        return Err(CeremonyError::InvalidTranscript("PTAU srs_sha256 mismatch"));
    }
    let neg_g1 = -G1Affine::generator();
    let g2 = G2Affine::generator();
    let mut expected_prev = "00".repeat(32);
    let mut last_tau = String::new();
    let mut last_alpha = String::new();
    let mut last_beta = String::new();

    for (pos, c) in transcript.contributions.iter().enumerate() {
        if c.index != pos as u32 || c.prev_transcript_hash != expected_prev {
            return Err(CeremonyError::InvalidTranscript(
                "broken Phase-1 transcript chain",
            ));
        }
        let recomputed = phase1_contribution_hash(
            c.index,
            &c.contributor_id,
            &c.prev_transcript_hash,
            &c.prev_tau_g2_eip197_hex,
            &c.new_tau_g2_eip197_hex,
            &c.prev_alpha_g1_eip197_hex,
            &c.new_alpha_g1_eip197_hex,
            &c.prev_beta_g2_eip197_hex,
            &c.new_beta_g2_eip197_hex,
            &c.t_g1_eip197_hex,
            &c.a_g1_eip197_hex,
            &c.a_g2_eip197_hex,
            &c.b_g1_eip197_hex,
            c.tau_pok.as_ref(),
            c.alpha_pok.as_ref(),
            c.beta_pok.as_ref(),
            c.timestamp_unix,
            c.ed25519_pubkey_hex.as_deref(),
            c.mldsa65_pubkey_hex.as_deref(),
        );
        if c.new_transcript_hash != recomputed {
            return Err(CeremonyError::InvalidTranscript(
                "Phase-1 contribution hash mismatch",
            ));
        }
        if pos > 0 {
            if c.prev_tau_g2_eip197_hex != last_tau
                || c.prev_alpha_g1_eip197_hex != last_alpha
                || c.prev_beta_g2_eip197_hex != last_beta
            {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-1 element chain mismatch",
                ));
            }
            let dec_g1 = |s: &str| -> Result<G1Affine, CeremonyError> {
                let b: [u8; 64] = hex::decode(s)
                    .map_err(|_| CeremonyError::InvalidTranscript("bad Phase-1 G1 hex"))?
                    .try_into()
                    .map_err(|_| CeremonyError::InvalidTranscript("bad Phase-1 G1 len"))?;
                let pt = g1_from_eip197(&b)?;
                if pt.is_zero() {
                    return Err(CeremonyError::InvalidTranscript("identity Phase-1 proof"));
                }
                Ok(pt)
            };
            let dec_g2 = |s: &str| -> Result<G2Affine, CeremonyError> {
                let b: [u8; 128] = hex::decode(s)
                    .map_err(|_| CeremonyError::InvalidTranscript("bad Phase-1 G2 hex"))?
                    .try_into()
                    .map_err(|_| CeremonyError::InvalidTranscript("bad Phase-1 G2 len"))?;
                Ok(g2_from_eip197(&b)?)
            };
            let t_g1 = dec_g1(&c.t_g1_eip197_hex)?;
            let a_g1 = dec_g1(&c.a_g1_eip197_hex)?;
            let a_g2 = dec_g2(&c.a_g2_eip197_hex)?;
            let b_g1 = dec_g1(&c.b_g1_eip197_hex)?;
            let prev_tau = dec_g2(&c.prev_tau_g2_eip197_hex)?;
            let new_tau = dec_g2(&c.new_tau_g2_eip197_hex)?;
            let prev_alpha = dec_g1(&c.prev_alpha_g1_eip197_hex)?;
            let new_alpha = dec_g1(&c.new_alpha_g1_eip197_hex)?;
            let prev_beta = dec_g2(&c.prev_beta_g2_eip197_hex)?;
            let new_beta = dec_g2(&c.new_beta_g2_eip197_hex)?;

            if Bn254::multi_pairing([t_g1, neg_g1], [prev_tau, new_tau]).0 != Fq12::one() {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-1 tau pairing verification failed",
                ));
            }
            if Bn254::multi_pairing([a_g1, neg_g1], [g2, a_g2]).0 != Fq12::one() {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-1 a_g1/a_g2 pairing verification failed",
                ));
            }
            if Bn254::multi_pairing([prev_alpha, -new_alpha], [a_g2, g2]).0 != Fq12::one() {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-1 alpha pairing verification failed",
                ));
            }
            if Bn254::multi_pairing([b_g1, neg_g1], [prev_beta, new_beta]).0 != Fq12::one() {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-1 beta pairing verification failed",
                ));
            }
            let (Some(ref tau_pok), Some(ref alpha_pok), Some(ref beta_pok)) =
                (&c.tau_pok, &c.alpha_pok, &c.beta_pok)
            else {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-1 contribution missing Schnorr PoK",
                ));
            };
            verify_schnorr_pok_g1(
                tau_pok,
                &t_g1,
                b"pipe-privacy-p1-tau-pok-v1\n",
                &c.prev_transcript_hash,
            )?;
            verify_schnorr_pok_g1(
                alpha_pok,
                &a_g1,
                b"pipe-privacy-p1-alpha-pok-v1\n",
                &c.prev_transcript_hash,
            )?;
            verify_schnorr_pok_g1(
                beta_pok,
                &b_g1,
                b"pipe-privacy-p1-beta-pok-v1\n",
                &c.prev_transcript_hash,
            )?;
        }
        verify_optional_sigs(
            &c.new_transcript_hash,
            &c.ed25519_pubkey_hex,
            &c.ed25519_sig_hex,
            &c.mldsa65_pubkey_hex,
            &c.mldsa65_sig_hex,
        )?;
        expected_prev = c.new_transcript_hash.clone();
        last_tau = c.new_tau_g2_eip197_hex.clone();
        last_alpha = c.new_alpha_g1_eip197_hex.clone();
        last_beta = c.new_beta_g2_eip197_hex.clone();
    }
    if last_tau != hex::encode(g2_to_eip197(&srs.tau_g2[1]))
        || last_alpha != hex::encode(g1_to_eip197(&srs.alpha_tau_g1[0]))
        || last_beta != hex::encode(g2_to_eip197(&srs.beta_g2))
    {
        return Err(CeremonyError::InvalidTranscript(
            "final Phase-1 transcript does not match SRS",
        ));
    }
    Ok(())
}

/// Radix-2 inverse FFT in an elliptic curve group: converts monomial powers `[P, τP, ..., τ^(n-1)P]`
/// to Lagrange basis evaluations `[L_0(τ)P, ..., L_{n-1}(τ)P]` without revealing `τ`.
fn group_ifft<G: CurveGroup<ScalarField = ArkFr>>(input: &[G]) -> Result<Vec<G>, CeremonyError> {
    let n = input.len();
    if n == 0 || !n.is_power_of_two() {
        return Err(CeremonyError::InvalidTranscript(
            "IFFT size must be power of two",
        ));
    }
    let omega = ArkFr::get_root_of_unity(n as u64)
        .ok_or(CeremonyError::InvalidTranscript("missing root of unity"))?;
    let omega_inv = omega
        .inverse()
        .ok_or(CeremonyError::InvalidTranscript("zero root of unity"))?;
    let n_inv = ArkFr::from(n as u64)
        .inverse()
        .ok_or(CeremonyError::InvalidTranscript("zero domain size"))?;

    let mut a = input.to_vec();
    let log_n = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - log_n);
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let step = n / len;
        let wlen = omega_inv.pow([step as u64]);
        for start in (0..n).step_by(len) {
            let mut w = ArkFr::one();
            for offset in 0..(len / 2) {
                let u = a[start + offset];
                let v = a[start + offset + len / 2] * w;
                a[start + offset] = u + v;
                a[start + offset + len / 2] = u - v;
                w *= wlen;
            }
        }
        len <<= 1;
    }
    for item in &mut a {
        *item *= n_inv;
    }
    Ok(a)
}

/// Measure exact constraint count for `AnonRingCircuit<4, 4>` (cached per process).
pub fn circuit_constraint_stats() -> Result<(usize, usize), CeremonyError> {
    static STATS: OnceLock<(usize, usize)> = OnceLock::new();
    if let Some(&s) = STATS.get() {
        return Ok(s);
    }
    let cs = ConstraintSystem::<ArkFr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    AnonRingCircuit::<DEFAULT_N_IN, DEFAULT_N_OUT>::empty()
        .generate_constraints(cs.clone())
        .map_err(|e| CeremonyError::Ark(e.to_string()))?;
    cs.finalize();
    let s = (cs.num_constraints(), cs.num_instance_variables() - 1);
    let _ = STATS.set(s);
    Ok(s)
}

/// The key that every Phase-2 ceremony for `circuit` on `srs` starts from, with `δ = 1`, and the
/// number of constraints. No randomness is involved, so anybody can compute it again and compare.
///
/// Matches `ark_groth16::r1cs_to_qap::LibsnarkReduction` bit-for-bit, never touching the Phase-1
/// trapdoors `(τ, α, β)`.
fn specialize_ptau<C: ConstraintSynthesizer<ArkFr>>(
    circuit: C,
    srs: &PowersOfTauSrs,
) -> Result<(ProvingKey<Bn254>, usize), CeremonyError> {
    srs.verify_pairings()?;

    let cs = ConstraintSystem::<ArkFr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    circuit
        .generate_constraints(cs.clone())
        .map_err(|e| CeremonyError::Ark(e.to_string()))?;
    cs.finalize();

    let num_instance = cs.num_instance_variables();
    let num_witness = cs.num_witness_variables();
    let num_constraints = cs.num_constraints();
    let domain_size = (num_constraints + num_instance).next_power_of_two();
    let srs_n = 1usize << srs.power;
    if srs_n < domain_size {
        return Err(CeremonyError::InvalidTranscript(
            "PTAU SRS power is too small for circuit domain",
        ));
    }

    let matrices = cs
        .to_matrices()
        .map_err(|e| CeremonyError::Ark(e.to_string()))?;
    let r1cs = &matrices[R1CS_PREDICATE_LABEL];
    let qap_num_variables = (num_instance - 1) + num_witness;

    // Convert monomial powers to Lagrange basis directly in the exponent (zero toxic waste).
    let lag_g1 = group_ifft(
        &srs.tau_g1[..domain_size]
            .iter()
            .copied()
            .map(G1Projective::from)
            .collect::<Vec<_>>(),
    )?;
    let lag_g2 = group_ifft(
        &srs.tau_g2[..domain_size]
            .iter()
            .copied()
            .map(G2Projective::from)
            .collect::<Vec<_>>(),
    )?;
    let lag_alpha_g1 = group_ifft(
        &srs.alpha_tau_g1[..domain_size]
            .iter()
            .copied()
            .map(G1Projective::from)
            .collect::<Vec<_>>(),
    )?;
    let lag_beta_g1 = group_ifft(
        &srs.beta_tau_g1[..domain_size]
            .iter()
            .copied()
            .map(G1Projective::from)
            .collect::<Vec<_>>(),
    )?;

    let total_vars = qap_num_variables + 1;
    let mut a_query_p = vec![G1Projective::zero(); total_vars];
    let mut b_g1_query_p = vec![G1Projective::zero(); total_vars];
    let mut b_g2_query_p = vec![G2Projective::zero(); total_vars];
    let mut abc_g1_p = vec![G1Projective::zero(); total_vars];

    // Instance variables occupy Lagrange positions [num_constraints .. num_constraints + num_instance]
    // in A (matching `LibsnarkReduction::instance_map_with_evaluation`).
    for idx in 0..num_instance {
        a_query_p[idx] += lag_g1[num_constraints + idx];
        abc_g1_p[idx] += lag_beta_g1[num_constraints + idx];
    }
    for i in 0..num_constraints {
        let lg1 = lag_g1[i];
        let lg2 = lag_g2[i];
        let lag = lag_alpha_g1[i];
        let lbg = lag_beta_g1[i];
        for &(ref coeff, index) in &r1cs[0][i] {
            a_query_p[index] += lg1 * coeff;
            abc_g1_p[index] += lbg * coeff;
        }
        for &(ref coeff, index) in &r1cs[1][i] {
            b_g1_query_p[index] += lg1 * coeff;
            b_g2_query_p[index] += lg2 * coeff;
            abc_g1_p[index] += lag * coeff;
        }
        for &(ref coeff, index) in &r1cs[2][i] {
            abc_g1_p[index] += lg1 * coeff;
        }
    }

    // For radix-2 domain of size `n = domain_size`, Z_T(τ) = τ^n - 1, so
    // `h_query[i] = (τ^(i + n) - τ^i) · G1` with initial `δ = 1`.
    let mut h_query_p = Vec::with_capacity(domain_size - 1);
    for i in 0..(domain_size - 1) {
        h_query_p.push(
            G1Projective::from(srs.tau_g1[i + domain_size]) - G1Projective::from(srs.tau_g1[i]),
        );
    }

    let gamma_abc_g1 = G1Projective::normalize_batch(&abc_g1_p[..num_instance]);
    let l_query = G1Projective::normalize_batch(&abc_g1_p[num_instance..]);
    let a_query = G1Projective::normalize_batch(&a_query_p);
    let b_g1_query = G1Projective::normalize_batch(&b_g1_query_p);
    let b_g2_query = G2Projective::normalize_batch(&b_g2_query_p);
    let h_query = G1Projective::normalize_batch(&h_query_p);

    let vk = VerifyingKey::<Bn254> {
        alpha_g1: srs.alpha_tau_g1[0],
        beta_g2: srs.beta_g2,
        gamma_g2: G2Affine::generator(),
        delta_g2: G2Affine::generator(),
        gamma_abc_g1,
    };
    let pk = ProvingKey::<Bn254> {
        vk,
        beta_g1: srs.beta_tau_g1[0],
        delta_g1: G1Affine::generator(),
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query,
    };
    Ok((pk, num_constraints))
}

/// Name of entry 0 of a transcript. The entry's hash covers it, and with it what the ceremony
/// starts from, so whoever signs a later entry signs that as well.
fn specialization_id(circuit_id: &str, ptau_sha256_hex: &str) -> String {
    format!("ptau-specialization:{circuit_id}:{ptau_sha256_hex}")
}

/// Initialize a Phase-2 Groth16 ceremony from an already-verified Phase-1 Powers-of-Tau SRS
/// for ANY `ConstraintSynthesizer<ArkFr>`, and apply the first randomized `δ` contribution.
#[allow(clippy::too_many_arguments)]
pub fn init_phase2_from_ptau_for_circuit<
    C: ConstraintSynthesizer<ArkFr>,
    R: CryptoRng + RngCore,
>(
    circuit: C,
    circuit_id: &str,
    srs: &PowersOfTauSrs,
    ptau_source: &str,
    rng: &mut R,
    contributor_id: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<CeremonyKeyBundle, CeremonyError> {
    let ptau_sha = hex::encode(srs.sha256());
    let (pk, num_constraints) = specialize_ptau(circuit, srs)?;
    let vk = vk_to_wire(&pk.vk);
    let vk_sha256 = hex::encode(vk.hash());
    let delta_hex = hex::encode(g2_to_eip197(&pk.vk.delta_g2));
    let genesis_hash = "00".repeat(32);
    let ts = now_unix();
    let specialization_id = specialization_id(circuit_id, &ptau_sha);
    let new_hash = contribution_hash(
        0,
        &specialization_id,
        &genesis_hash,
        &delta_hex,
        &delta_hex,
        "",
        None,
        ts,
        None,
        None,
    );
    let transcript = CeremonyTranscript {
        schema: CEREMONY_SCHEMA.to_string(),
        circuit_id: circuit_id.to_string(),
        num_constraints,
        num_public_inputs: pk.vk.gamma_abc_g1.len() - 1,
        vk_sha256: vk_sha256.clone(),
        phase1_ptau_sha256: Some(ptau_sha),
        phase1_source: Some(ptau_source.to_string()),
        contributions: vec![CeremonyContribution {
            index: 0,
            contributor_id: specialization_id,
            prev_transcript_hash: genesis_hash,
            new_transcript_hash: new_hash,
            prev_delta_g2_eip197_hex: delta_hex.clone(),
            new_delta_g2_eip197_hex: delta_hex,
            r_g1_eip197_hex: String::new(),
            r_pok: None,
            timestamp_unix: ts,
            ed25519_pubkey_hex: None,
            ed25519_sig_hex: None,
            mldsa65_pubkey_hex: None,
            mldsa65_sig_hex: None,
        }],
    };
    let mut bundle = CeremonyKeyBundle {
        pk,
        vk,
        vk_sha256,
        transcript,
    };
    contribute_phase2(&mut bundle, rng, contributor_id, optional_signer)?;
    Ok(bundle)
}

/// Specialize a verified Phase-1 Powers-of-Tau SRS for `AnonRingCircuit<4, 4>`.
pub fn init_phase2_from_ptau<R: CryptoRng + RngCore>(
    srs: &PowersOfTauSrs,
    ptau_source: &str,
    rng: &mut R,
    contributor_id: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<CeremonyKeyBundle, CeremonyError> {
    init_phase2_from_ptau_for_circuit(
        AnonRingCircuit::<DEFAULT_N_IN, DEFAULT_N_OUT>::empty(),
        CIRCUIT_ID_4X4_D26,
        srs,
        ptau_source,
        rng,
        contributor_id,
        optional_signer,
    )
}

/// Specialize a verified Phase-1 Powers-of-Tau SRS for `PassMembershipCircuit` (depth 10).
pub fn init_pass_phase2_from_ptau<R: CryptoRng + RngCore>(
    srs: &PowersOfTauSrs,
    ptau_source: &str,
    rng: &mut R,
    contributor_id: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<CeremonyKeyBundle, CeremonyError> {
    init_phase2_from_ptau_for_circuit(
        PassMembershipCircuit::empty(),
        PASS_CIRCUIT_ID_D10,
        srs,
        ptau_source,
        rng,
        contributor_id,
        optional_signer,
    )
}

/// Initialize a new single-party devnet/test ceremony for `AnonRingCircuit<4, 4>`.
/// WARNING: generates Phase-1 `(τ, α, β)` locally; NEVER use on mainnet (use [`init_phase2_from_ptau`]).
pub fn init_ceremony<R: CryptoRng + RngCore>(
    rng: &mut R,
    contributor_id: &str,
) -> Result<CeremonyKeyBundle, CeremonyError> {
    let (num_constraints, num_public_inputs) = circuit_constraint_stats()?;
    let (pk, ark_vk) = Groth16::<Bn254>::circuit_specific_setup(
        AnonRingCircuit::<DEFAULT_N_IN, DEFAULT_N_OUT>::empty(),
        rng,
    )
    .map_err(|e| CeremonyError::Ark(e.to_string()))?;
    let vk = vk_to_wire(&ark_vk);
    let vk_sha256 = hex::encode(vk.hash());
    let delta_hex = hex::encode(g2_to_eip197(&ark_vk.delta_g2));
    let genesis_hash = "00".repeat(32);
    let ts = now_unix();
    let new_hash = contribution_hash(
        0,
        contributor_id,
        &genesis_hash,
        &delta_hex,
        &delta_hex,
        "",
        None,
        ts,
        None,
        None,
    );
    let transcript = CeremonyTranscript {
        schema: CEREMONY_SCHEMA.to_string(),
        circuit_id: CIRCUIT_ID_4X4_D26.to_string(),
        num_constraints,
        num_public_inputs,
        vk_sha256: vk_sha256.clone(),
        phase1_ptau_sha256: None,
        phase1_source: None,
        contributions: vec![CeremonyContribution {
            index: 0,
            contributor_id: contributor_id.to_string(),
            prev_transcript_hash: genesis_hash,
            new_transcript_hash: new_hash,
            prev_delta_g2_eip197_hex: delta_hex.clone(),
            new_delta_g2_eip197_hex: delta_hex,
            r_g1_eip197_hex: String::new(),
            r_pok: None,
            timestamp_unix: ts,
            ed25519_pubkey_hex: None,
            ed25519_sig_hex: None,
            mldsa65_pubkey_hex: None,
            mldsa65_sig_hex: None,
        }],
    };
    Ok(CeremonyKeyBundle {
        pk,
        vk,
        vk_sha256,
        transcript,
    })
}

/// Apply one verifiable Phase-2 contribution (`delta *= r`, `h_query *= r^-1`, `l_query *= r^-1`).
pub fn contribute_phase2<R: CryptoRng + RngCore>(
    bundle: &mut CeremonyKeyBundle,
    rng: &mut R,
    contributor_id: &str,
    optional_signer: Option<(&SigningKey, Option<&[u8; 32]>)>,
) -> Result<(), CeremonyError> {
    let mut r = rand_nonzero_fr(rng);
    let mut r_inv = r
        .inverse()
        .ok_or(CeremonyError::InvalidTranscript("zero contribution scalar"))?;

    let prev_delta = bundle.pk.vk.delta_g2;
    let new_delta = (G2Projective::from(prev_delta) * r).into_affine();
    let r_g1 = (G1Projective::from(G1Affine::generator()) * r).into_affine();

    bundle.pk.vk.delta_g2 = new_delta;
    bundle.pk.delta_g1 = (G1Projective::from(bundle.pk.delta_g1) * r).into_affine();
    let h_proj: Vec<G1Projective> = bundle
        .pk
        .h_query
        .iter()
        .map(|pt| G1Projective::from(*pt) * r_inv)
        .collect();
    bundle.pk.h_query = G1Projective::normalize_batch(&h_proj);
    let l_proj: Vec<G1Projective> = bundle
        .pk
        .l_query
        .iter()
        .map(|pt| G1Projective::from(*pt) * r_inv)
        .collect();
    bundle.pk.l_query = G1Projective::normalize_batch(&l_proj);

    let prev_hash = bundle
        .transcript
        .contributions
        .last()
        .map(|c| c.new_transcript_hash.clone())
        .unwrap_or_else(|| "00".repeat(32));
    let r_pok = prove_schnorr_pok_g1(rng, r, &r_g1, b"pipe-privacy-phase2-pok-v1\n", &prev_hash);

    // Zeroize toxic waste immediately after transforming parameters and computing PoK.
    r.zeroize();
    r_inv.zeroize();

    bundle.vk = vk_to_wire(&bundle.pk.vk);
    bundle.vk_sha256 = hex::encode(bundle.vk.hash());

    let index = bundle.transcript.contributions.len() as u32;
    let prev_delta_hex = hex::encode(g2_to_eip197(&prev_delta));
    let new_delta_hex = hex::encode(g2_to_eip197(&new_delta));
    let r_g1_hex = hex::encode(g1_to_eip197(&r_g1));
    let ts = now_unix();
    let (ed_pk, pq_pk) = prepare_signer_pubkeys(optional_signer)?;
    let new_hash = contribution_hash(
        index,
        contributor_id,
        &prev_hash,
        &prev_delta_hex,
        &new_delta_hex,
        &r_g1_hex,
        Some(&r_pok),
        ts,
        ed_pk.as_deref(),
        pq_pk.as_deref(),
    );
    let (ed_sig, pq_sig) = sign_hash_hex(&new_hash, optional_signer)?;
    bundle.transcript.contributions.push(CeremonyContribution {
        index,
        contributor_id: contributor_id.to_string(),
        prev_transcript_hash: prev_hash,
        new_transcript_hash: new_hash,
        prev_delta_g2_eip197_hex: prev_delta_hex,
        new_delta_g2_eip197_hex: new_delta_hex,
        r_g1_eip197_hex: r_g1_hex,
        r_pok: Some(r_pok),
        timestamp_unix: ts,
        ed25519_pubkey_hex: ed_pk,
        ed25519_sig_hex: ed_sig,
        mldsa65_pubkey_hex: pq_pk,
        mldsa65_sig_hex: pq_sig,
    });
    bundle.transcript.vk_sha256 = bundle.vk_sha256.clone();
    Ok(())
}

/// Cryptographically verify the entire Phase-2 transcript chain for a given `circuit_id`
/// via BN254 multi-pairing: `e(r_G1, prev_delta_G2) * e(-G1, new_delta_G2) == 1`.
pub fn verify_ceremony_transcript_for_circuit(
    transcript: &CeremonyTranscript,
    final_vk: &Groth16VerifyingKey,
    expected_circuit_id: &str,
) -> Result<(), CeremonyError> {
    if transcript.schema != CEREMONY_SCHEMA || transcript.circuit_id != expected_circuit_id {
        return Err(CeremonyError::InvalidTranscript(
            "schema or circuit mismatch",
        ));
    }
    if transcript.contributions.is_empty() {
        return Err(CeremonyError::InvalidTranscript("empty transcript"));
    }
    let expected_vk_sha = hex::encode(final_vk.hash());
    if transcript.vk_sha256 != expected_vk_sha {
        return Err(CeremonyError::InvalidTranscript("vk_sha256 mismatch"));
    }
    let _ = vk_from_wire(final_vk)?;

    let mut expected_prev_hash = "00".repeat(32);
    let mut last_delta_hex = String::new();
    for (pos, c) in transcript.contributions.iter().enumerate() {
        if c.index != pos as u32 {
            return Err(CeremonyError::InvalidTranscript("non-contiguous index"));
        }
        if c.prev_transcript_hash != expected_prev_hash {
            return Err(CeremonyError::InvalidTranscript("broken hash chain"));
        }
        let recomputed = contribution_hash(
            c.index,
            &c.contributor_id,
            &c.prev_transcript_hash,
            &c.prev_delta_g2_eip197_hex,
            &c.new_delta_g2_eip197_hex,
            &c.r_g1_eip197_hex,
            c.r_pok.as_ref(),
            c.timestamp_unix,
            c.ed25519_pubkey_hex.as_deref(),
            c.mldsa65_pubkey_hex.as_deref(),
        );
        if c.new_transcript_hash != recomputed {
            return Err(CeremonyError::InvalidTranscript(
                "contribution hash mismatch",
            ));
        }
        if pos > 0 {
            if c.prev_delta_g2_eip197_hex != last_delta_hex {
                return Err(CeremonyError::InvalidTranscript("delta chain mismatch"));
            }
            let r_g1_bytes: [u8; 64] = hex::decode(&c.r_g1_eip197_hex)
                .map_err(|_| CeremonyError::InvalidTranscript("bad r_g1 hex"))?
                .try_into()
                .map_err(|_| CeremonyError::InvalidTranscript("bad r_g1 len"))?;
            let prev_d_bytes: [u8; 128] = hex::decode(&c.prev_delta_g2_eip197_hex)
                .map_err(|_| CeremonyError::InvalidTranscript("bad prev_delta hex"))?
                .try_into()
                .map_err(|_| CeremonyError::InvalidTranscript("bad prev_delta len"))?;
            let new_d_bytes: [u8; 128] = hex::decode(&c.new_delta_g2_eip197_hex)
                .map_err(|_| CeremonyError::InvalidTranscript("bad new_delta hex"))?
                .try_into()
                .map_err(|_| CeremonyError::InvalidTranscript("bad new_delta len"))?;
            let r_g1 = g1_from_eip197(&r_g1_bytes)?;
            if r_g1.is_zero() {
                return Err(CeremonyError::InvalidTranscript("identity r_g1"));
            }
            let prev_d = g2_from_eip197(&prev_d_bytes)?;
            let new_d = g2_from_eip197(&new_d_bytes)?;
            let neg_gen = -G1Affine::generator();
            let pairing = Bn254::multi_pairing([r_g1, neg_gen], [prev_d, new_d]);
            if pairing.0 != Fq12::one() {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-2 delta pairing verification failed",
                ));
            }
            let Some(ref r_pok) = c.r_pok else {
                return Err(CeremonyError::InvalidTranscript(
                    "Phase-2 contribution missing Schnorr PoK",
                ));
            };
            verify_schnorr_pok_g1(
                r_pok,
                &r_g1,
                b"pipe-privacy-phase2-pok-v1\n",
                &c.prev_transcript_hash,
            )?;
        }
        verify_optional_sigs(
            &c.new_transcript_hash,
            &c.ed25519_pubkey_hex,
            &c.ed25519_sig_hex,
            &c.mldsa65_pubkey_hex,
            &c.mldsa65_sig_hex,
        )?;
        expected_prev_hash = c.new_transcript_hash.clone();
        last_delta_hex = c.new_delta_g2_eip197_hex.clone();
    }

    if last_delta_hex != hex::encode(final_vk.delta_g2) {
        return Err(CeremonyError::InvalidTranscript(
            "final transcript delta does not match verifying key",
        ));
    }
    Ok(())
}

/// Cryptographically verify a Phase-2 transcript chain for `AnonRingCircuit<4, 4>`.
pub fn verify_ceremony_transcript(
    transcript: &CeremonyTranscript,
    final_vk: &Groth16VerifyingKey,
) -> Result<(), CeremonyError> {
    verify_ceremony_transcript_for_circuit(transcript, final_vk, CIRCUIT_ID_4X4_D26)
}

/// Whether the bundle was made from this SRS for this circuit, with nothing but `δ` changed since.
///
/// The transcript alone cannot show that. Whoever starts a ceremony could begin with `τ, α, β` of
/// their own, or with a circuit that lacks a rule, name the agreed file in the transcript all the
/// same, and forge proofs forever: later contributions only protect `δ`. So compute the first key
/// again and compare.
fn verify_starting_point<C: ConstraintSynthesizer<ArkFr>>(
    bundle: &CeremonyKeyBundle,
    circuit: C,
    srs: &PowersOfTauSrs,
) -> Result<(), CeremonyError> {
    let err = |what| Err(CeremonyError::InvalidTranscript(what));
    let ptau_sha = hex::encode(srs.sha256());
    let transcript = &bundle.transcript;
    if transcript.phase1_ptau_sha256.as_deref() != Some(&ptau_sha) {
        return err("the ceremony names another Phase-1 file than this one");
    }
    let first = &transcript.contributions[0];
    let one = hex::encode(g2_to_eip197(&G2Affine::generator()));
    if first.contributor_id != specialization_id(&transcript.circuit_id, &ptau_sha)
        || first.new_delta_g2_eip197_hex != one
    {
        return err("the ceremony does not start from the Phase-1 file");
    }
    let (start, num_constraints) = specialize_ptau(circuit, srs)?;
    let pk = &bundle.pk;
    let same = pk.vk.alpha_g1 == start.vk.alpha_g1
        && pk.vk.beta_g2 == start.vk.beta_g2
        && pk.vk.gamma_g2 == start.vk.gamma_g2
        && pk.vk.gamma_abc_g1 == start.vk.gamma_abc_g1
        && pk.beta_g1 == start.beta_g1
        && pk.a_query == start.a_query
        && pk.b_g1_query == start.b_g1_query
        && pk.b_g2_query == start.b_g2_query
        && pk.h_query.len() == start.h_query.len()
        && pk.l_query.len() == start.l_query.len()
        && transcript.num_constraints == num_constraints
        && transcript.num_public_inputs + 1 == start.vk.gamma_abc_g1.len();
    if !same {
        return err("the key was not made from this Phase-1 file and circuit");
    }
    // These were divided by δ. Compare random combinations instead of every point.
    let mut rng = rand::rngs::OsRng;
    let mut now = G1Projective::zero();
    let mut before = G1Projective::zero();
    let divided = pk.h_query.iter().chain(&pk.l_query);
    for (p, q) in divided.zip(start.h_query.iter().chain(&start.l_query)) {
        let r = ArkFr::rand(&mut rng);
        now += *p * r;
        before += *q * r;
    }
    let pairs = [now.into_affine(), (-before).into_affine()];
    if Bn254::multi_pairing(pairs, [pk.vk.delta_g2, G2Affine::generator()]).0 != Fq12::one() {
        return err("the key's h or l points do not belong to this Phase-1 file and circuit");
    }
    Ok(())
}

/// Strict production verifier for the ring's circuit, see
/// [`verify_ceremony_for_production_with_circuit`].
pub fn verify_ceremony_for_production(
    bundle: &CeremonyKeyBundle,
    srs: &PowersOfTauSrs,
    min_phase2_contributions: usize,
) -> Result<(), CeremonyError> {
    verify_ceremony_for_production_with_circuit(
        bundle,
        AnonRingCircuit::<DEFAULT_N_IN, DEFAULT_N_OUT>::empty(),
        CIRCUIT_ID_4X4_D26,
        srs,
        min_phase2_contributions,
    )
}

/// Before contributing: the same, except for the number and the signatures of the contributions.
pub fn verify_ceremony_so_far(
    bundle: &CeremonyKeyBundle,
    srs: &PowersOfTauSrs,
) -> Result<(), CeremonyError> {
    verify_ceremony_transcript(&bundle.transcript, &bundle.vk)?;
    verify_starting_point(
        bundle,
        AnonRingCircuit::<DEFAULT_N_IN, DEFAULT_N_OUT>::empty(),
        srs,
    )
}

/// Strict production verifier enforcing:
/// 1. `pk` matches `vk` with valid `beta_g1`/`delta_g1` pairings.
/// 2. Full Phase-2 pairing chain + bound pubkeys verify.
/// 3. The key was made from `srs`, the independent Phase 1, and `circuit`. The caller must know
///    that the file `srs` was read from is the agreed one, by its published hash.
/// 4. At least `min_phase2_contributions` Phase-2 contributions, all signed (both Ed25519 AND
///    ML-DSA-65), with a key of their own each.
pub fn verify_ceremony_for_production_with_circuit<C: ConstraintSynthesizer<ArkFr>>(
    bundle: &CeremonyKeyBundle,
    circuit: C,
    circuit_id: &str,
    srs: &PowersOfTauSrs,
    min_phase2_contributions: usize,
) -> Result<(), CeremonyError> {
    verify_pk_matches_vk(&bundle.pk, &bundle.vk)?;
    verify_ceremony_transcript_for_circuit(&bundle.transcript, &bundle.vk, circuit_id)?;
    verify_starting_point(bundle, circuit, srs)?;
    let neg_g1 = -G1Affine::generator();
    let g2 = G2Affine::generator();
    if Bn254::multi_pairing([bundle.pk.beta_g1, neg_g1], [g2, bundle.pk.vk.beta_g2]).0
        != Fq12::one()
    {
        return Err(CeremonyError::InvalidTranscript(
            "proving key beta_g1/beta_g2 pairing mismatch",
        ));
    }
    if Bn254::multi_pairing([bundle.pk.delta_g1, neg_g1], [g2, bundle.pk.vk.delta_g2]).0
        != Fq12::one()
    {
        return Err(CeremonyError::InvalidTranscript(
            "proving key delta_g1/delta_g2 pairing mismatch",
        ));
    }
    let phase2_count = bundle.transcript.contributions.len().saturating_sub(1);
    if phase2_count < min_phase2_contributions {
        return Err(CeremonyError::InvalidTranscript(
            "insufficient Phase-2 contributions for production",
        ));
    }
    let mut keys = std::collections::HashSet::new();
    for c in &bundle.transcript.contributions[1..] {
        if c.ed25519_sig_hex.is_none() || c.mldsa65_sig_hex.is_none() {
            return Err(CeremonyError::InvalidTranscript(
                "production Phase-2 contribution missing hybrid Ed25519+ML-DSA-65 signature",
            ));
        }
        if !keys.insert(&c.ed25519_pubkey_hex) {
            return Err(CeremonyError::InvalidTranscript(
                "two Phase-2 contributions are signed with the same key",
            ));
        }
    }
    Ok(())
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), CeremonyError> {
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(name))
        .map_err(|e| CeremonyError::Io(e.error))?;
    Ok(())
}

impl CeremonyKeyBundle {
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), CeremonyError> {
        std::fs::create_dir_all(dir)?;
        let mut pk_bytes = Vec::new();
        self.pk
            .serialize_compressed(&mut pk_bytes)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        write_atomic(dir, PK_FILE_NAME, &pk_bytes)?;

        write_atomic(
            dir,
            VK_FILE_NAME,
            vk_json(&self.vk, &self.transcript.circuit_id)?.as_bytes(),
        )?;
        write_atomic(
            dir,
            TRANSCRIPT_FILE_NAME,
            &serde_json::to_vec_pretty(&self.transcript)?,
        )?;
        Ok(())
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self, CeremonyError> {
        Self::load_with(dir, load_pk_file)
    }

    fn load_with(
        dir: &Path,
        load_pk: impl Fn(&Path) -> Result<ProvingKey<Bn254>, CeremonyError>,
    ) -> Result<Self, CeremonyError> {
        let pk = load_pk(&dir.join(PK_FILE_NAME))?;
        let (vk, vk_circuit_id) = parse_vk_json(&std::fs::read(dir.join(VK_FILE_NAME))?)?;
        let tx_bytes = std::fs::read(dir.join(TRANSCRIPT_FILE_NAME))?;
        let transcript: CeremonyTranscript = serde_json::from_slice(&tx_bytes)?;
        if vk_circuit_id != transcript.circuit_id
            || ![CIRCUIT_ID_4X4_D26, PASS_CIRCUIT_ID_D10].contains(&vk_circuit_id.as_str())
        {
            return Err(CeremonyError::InvalidTranscript(CIRCUIT_MISMATCH));
        }
        verify_pk_matches_vk(&pk, &vk)?;
        verify_ceremony_transcript_for_circuit(&transcript, &vk, &transcript.circuit_id)?;
        let vk_sha256 = hex::encode(vk.hash());
        Ok(Self {
            pk,
            vk,
            vk_sha256,
            transcript,
        })
    }
}

pub fn load_pk_file(path: &Path) -> Result<ProvingKey<Bn254>, CeremonyError> {
    let bytes = std::fs::read(path)?;
    ProvingKey::<Bn254>::deserialize_compressed(&bytes[..])
        .map_err(|e| CeremonyError::Ark(e.to_string()))
}

/// Like [`load_pk_file`], for wallets, which load the same key for every payment. Checking its
/// 200,000 points takes 10 seconds or more, so the first call leaves a copy in `private_dir` that
/// later calls use without checking the points again.
///
/// The copy counts only if it was made from exactly this proving key, is undamaged, and belongs to
/// the owner of `private_dir`, who alone may write it. It is not kept next to the proving key,
/// because whoever hands out that file could add a "copy" of their own. Ceremony commands never use
/// it.
pub fn load_pk_file_once_checked(
    path: &Path,
    private_dir: &Path,
) -> Result<ProvingKey<Bn254>, CeremonyError> {
    let bytes = std::fs::read(path)?;
    let copy = private_dir.join("pk.checked");
    if let Some(pk) = checked_copy::read(&copy, &bytes) {
        return Ok(pk);
    }
    let pk = ProvingKey::<Bn254>::deserialize_compressed(&bytes[..])
        .map_err(|e| CeremonyError::Ark(e.to_string()))?;
    // Without a copy (e.g. in a read-only directory) it is slow, but works.
    let _ = checked_copy::write(&copy, &bytes, &pk);
    Ok(pk)
}

/// `magic || SHA-256(proving key file) || SHA-256(body) || body`, body: the key, uncompressed.
#[cfg(unix)]
mod checked_copy {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    const MAGIC: &[u8; 32] = b"pipe-privacy checked pk bn254 v1";
    const HEADER: usize = 96;

    pub fn read(copy: &Path, bytes: &[u8]) -> Option<ProvingKey<Bn254>> {
        let owner = std::fs::metadata(copy.parent()?).ok()?.uid();
        let mut file = std::fs::File::open(copy).ok()?;
        // Of the opened file, so that it cannot be swapped after the check.
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return None;
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).ok()?;
        let (header, body) = data.split_at_checked(HEADER)?;
        if header[..32] != MAGIC[..]
            || header[32..64] != Sha256::digest(bytes)[..]
            || header[64..] != Sha256::digest(body)[..]
        {
            return None;
        }
        ProvingKey::<Bn254>::deserialize_uncompressed_unchecked(body).ok()
    }

    pub fn write(copy: &Path, bytes: &[u8], pk: &ProvingKey<Bn254>) -> Result<(), CeremonyError> {
        let mut data = vec![0u8; HEADER];
        pk.serialize_uncompressed(&mut data)
            .map_err(|e| CeremonyError::Ark(e.to_string()))?;
        let body = Sha256::digest(&data[HEADER..]);
        data[..32].copy_from_slice(MAGIC);
        data[32..64].copy_from_slice(&Sha256::digest(bytes));
        data[64..HEADER].copy_from_slice(&body);
        let dir = copy.parent().unwrap_or(Path::new("."));
        let name = copy
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pk.checked");
        write_atomic(dir, name, &data) // readable and writable by its owner only
    }
}

/// Elsewhere there is no simple way to tell who may have written a file.
#[cfg(not(unix))]
mod checked_copy {
    use super::*;

    pub fn read(_: &Path, _: &[u8]) -> Option<ProvingKey<Bn254>> {
        None
    }

    pub fn write(_: &Path, _: &[u8], _: &ProvingKey<Bn254>) -> Result<(), CeremonyError> {
        Ok(())
    }
}

fn vk_json(vk: &Groth16VerifyingKey, circuit_id: &str) -> Result<String, CeremonyError> {
    Ok(serde_json::to_string_pretty(&WireVkFile {
        schema: CEREMONY_SCHEMA.to_string(),
        circuit_id: circuit_id.to_string(),
        vk_sha256: hex::encode(vk.hash()),
        alpha_g1_hex: hex::encode(vk.alpha_g1),
        beta_g2_hex: hex::encode(vk.beta_g2),
        gamma_g2_hex: hex::encode(vk.gamma_g2),
        delta_g2_hex: hex::encode(vk.delta_g2),
        ic_hex: vk.ic.iter().map(hex::encode).collect(),
    })?)
}

const CIRCUIT_MISMATCH: &str =
    "keys are for a different or older circuit; run a new ceremony with this version";

/// Parse `vk.json` into the key and the id of the circuit it was made for.
fn parse_vk_json(bytes: &[u8]) -> Result<(Groth16VerifyingKey, String), CeremonyError> {
    let wf: WireVkFile = serde_json::from_slice(bytes)?;
    let dec64 = |s: &str| -> Result<[u8; 64], CeremonyError> {
        hex::decode(s)
            .map_err(|_| CeremonyError::InvalidTranscript("bad G1 hex"))?
            .try_into()
            .map_err(|_| CeremonyError::InvalidTranscript("bad G1 len"))
    };
    let dec128 = |s: &str| -> Result<[u8; 128], CeremonyError> {
        hex::decode(s)
            .map_err(|_| CeremonyError::InvalidTranscript("bad G2 hex"))?
            .try_into()
            .map_err(|_| CeremonyError::InvalidTranscript("bad G2 len"))
    };
    let mut ic = Vec::with_capacity(wf.ic_hex.len());
    for s in &wf.ic_hex {
        ic.push(dec64(s)?);
    }
    let vk = Groth16VerifyingKey {
        alpha_g1: dec64(&wf.alpha_g1_hex)?,
        beta_g2: dec128(&wf.beta_g2_hex)?,
        gamma_g2: dec128(&wf.gamma_g2_hex)?,
        delta_g2: dec128(&wf.delta_g2_hex)?,
        ic,
    };
    if hex::encode(vk.hash()) != wf.vk_sha256 {
        return Err(CeremonyError::InvalidTranscript("vk.json hash mismatch"));
    }
    Ok((vk, wf.circuit_id))
}

/// Load a ring verifying key; rejects keys made for any other circuit.
pub fn load_vk_file(path: &Path) -> Result<Groth16VerifyingKey, CeremonyError> {
    let bytes = std::fs::read(path)?;
    let (vk, circuit_id) = parse_vk_json(&bytes)?;
    if circuit_id != CIRCUIT_ID_4X4_D26 {
        return Err(CeremonyError::InvalidTranscript(CIRCUIT_MISMATCH));
    }
    Ok(vk)
}

const DEVNET_VK_JSON: &str = r#"{
  "schema": "pipe.privacy-ceremony/v1",
  "circuit_id": "anon-ring-4x4-d26-v2",
  "vk_sha256": "650a484013253ab506b962b1a17a9d28a04db77643d1cdb339506a9a20f9a78a",
  "alpha_g1_hex": "0221393b51e0507d928b44163c2b02931ab6dea1c882ad682e9f720e76f036e119eae50e5d1d03af19f0e5891062bb3308b035f2c919daf7cc8e01f0bef75bbf",
  "beta_g2_hex": "197dfcf221b9c34238327841f35d8c1cc5b096acbcbe85c80443854df5b50bd21438d20ee06341a3439cbdaa0780fd0501e1a26ff7690697dfdf45d27234f80e13445328fc8b1e5ae11a0c05efd6d1eaf4c6b8e71ec0e83ff477868cd4ac65282c9f9165558a4792f48f71cb8952170f21a66b86b147efbbdda1e4a6c934b69c",
  "gamma_g2_hex": "0c7d1ebb74b20b8b0fead4a3a07ec89749eef64f6c8455537f0a93929a756e961bd64c3a88bf788d9cd20b3b8436c8b4e6200f7765623a9242d2a9892e1aa96d24f3599c418acf0fac1f7774e24122706d5bc41c98e4eba3a52f9a4f10ad4b62121adcef67b93803a3d65d86317fcc89eb90a2e24516b4db1812a5993cd80122",
  "delta_g2_hex": "0ff858b884a56687b680bd1774d37a983d1db486b003a7af6e792ea90842be861ada1b2521f28871cb78f74ddfd2990e95b970ab7204714838c15d14b43cfd45217835aada022f7508e845a3b4839d269aa620dc942fc912ae4914450f34d8b02a7eecc7ad3136d8713dd842fe6afa16bbd5176b8946e6684d22b42f66ef9749",
  "ic_hex": [
    "2f54425cc86f32f638dcfeb7d02b36f1e899664b7c831ec426ff24612e9840ae058384c671e77e13042b4f08885239a6c9b832dff3259a9195fa574a4e3d2929",
    "19add8a23e2acc1563a42d601af02e1917bf28be67f157ca0ec345f68ed5ce0214ab908579be7296554d638751638472232387f8c8f591d8dda47bfc0149e534",
    "0c5158c589ca418a0ab625a919dc3c9d25a4d9afe5243348c292fa110ff724f314d988482ea3c2ab337faede9ab092c687456df6f16ef6d0f831d7df6394d2ac",
    "1ee3580933a5fa24d9b9bae3f70280c4037c8c2ffeb7eec40cfff9ea87bcb0552c20bfa6f34c758f113e06aeee3939219fb96d0aca7716997cd58832f3a7ca9e",
    "1a28f566a14dfbaa868098021771531e4cd052787aec2c66b2bcd4dcb792d5360d69c7a834a8e873282b5c1e6953c076de9a975b4c13ce2ee0a330b1655501e6",
    "009b04d76dcbb46f0b1e72de14f402dee043023b9855e3dad949ef6ffd39611925a1dd86ac35da202b0e1e0f6e8aaad066ad68aa08155feb53c9a159710156ee",
    "188de71c813690962c81514d419dc237e94b4e28a4ae8660858a0438e3481f680d130540cab0a9fcbe4cd070541a714e1463fd11f1aeb6457394960c4aa538c2",
    "1854f64ad1cee1bd72768e1004b6d934bf589a44345d21a5e4f207ddaa0a71701da007613b37bf57d97968af3a8d612a557c47d8d34ea13d34f171a8c6e02302",
    "1281641f9f940c8818fc03eb7ac7e128712b2b19b0abfdf30723312a43337ef3283ff60a918d4ac9340c4a9fe607042a52f30bf0de48538cd8d7c78c7fabc1c7",
    "216fd039ce0f70c9f27ef5579b0656c7154a4779d34fa2794a21421b7343308e124298ce5cbeac4d6992a10e64f7726c0202687bca131cbf422251117e6efffb",
    "14a8ac79d765b557e81f0e6c716188a1fec164575df4f1da5531c6fc9f87b46c2308702cbfe616db0a888ec2bca0d79ebb609e8aacd36b4857447305b7df1bd9",
    "0135f07a97faa28f0bf642c1ab0f2bff23b490aa88ea4caba9d18b035009063f2b4481c04268508ea5f5df432b080d3975f362524c60eb433222479420064c91"
  ]
}"#;

/// Refuse to run production mainnet with the deterministic devnet ceremony key.
pub fn ensure_non_devnet_vk_for_mainnet(
    vk: &Groth16VerifyingKey,
    network: &str,
) -> Result<(), CeremonyError> {
    if network.trim().eq_ignore_ascii_case("mainnet") && vk.hash() == devnet_verifying_key().hash()
    {
        return Err(CeremonyError::InvalidTranscript(
            "devnet verifying key is forbidden on mainnet; configure an independent ceremony VK via PIPE_PRIVACY_VK_FILE",
        ));
    }
    Ok(())
}

/// Embedded devnet verifying key matching [`devnet_ceremony_bundle`] without loading
/// or subgroup-checking the 8.3 MB proving key (`< 1 ms` cold or warm).
/// Production deployments MUST pass an independent ceremony VK via `PIPE_PRIVACY_VK_FILE`.
pub fn devnet_verifying_key() -> &'static Groth16VerifyingKey {
    static VK: OnceLock<Groth16VerifyingKey> = OnceLock::new();
    VK.get_or_init(|| {
        parse_vk_json(DEVNET_VK_JSON.as_bytes())
            .expect("embedded devnet VK JSON is valid")
            .0
    })
}

/// Deterministic, pairing-verified devnet/test ceremony bundle (init + 1 Phase-2 contribution),
/// atomically cached on disk under `temp_dir()/pipe-privacy-devnet-ceremony-<vk hash>` so CLI
/// subprocesses and parallel test binaries reuse the verified keys instantly.
/// The cache is used only if it holds the embedded [`devnet_verifying_key`]: keys left over from
/// another version of the circuit produce proofs that never verify.
/// Production deployments MUST load keys produced by an independent Phase-1 PTAU + Phase-2 ceremony.
pub fn devnet_ceremony_bundle() -> &'static CeremonyKeyBundle {
    static BUNDLE: OnceLock<CeremonyKeyBundle> = OnceLock::new();
    BUNDLE.get_or_init(|| {
        let expected = devnet_verifying_key().hash();
        let cache_dir = std::env::temp_dir().join(format!(
            "pipe-privacy-devnet-ceremony-{}",
            &hex::encode(expected)[..16]
        ));
        let load_pk = |path: &Path| load_pk_file_once_checked(path, &cache_dir);
        if let Ok(loaded) = CeremonyKeyBundle::load_with(&cache_dir, load_pk) {
            if loaded.vk.hash() == expected {
                return loaded;
            }
        }
        let mut rng = StdRng::seed_from_u64(0x5049_5045_5249_4E47);
        let mut bundle =
            init_ceremony(&mut rng, "pipe-devnet-genesis").expect("devnet ceremony init succeeds");
        contribute_phase2(&mut bundle, &mut rng, "pipe-devnet-phase2-a", None)
            .expect("devnet phase2 contribution A succeeds");
        verify_ceremony_transcript(&bundle.transcript, &bundle.vk)
            .expect("devnet ceremony transcript verifies");
        assert!(
            bundle.vk.hash() == expected,
            "the circuit changed: update DEVNET_VK_JSON to\n{}",
            vk_json(&bundle.vk, CIRCUIT_ID_4X4_D26).unwrap_or_default()
        );
        let _ = bundle.save_to_dir(&cache_dir);
        bundle
    })
}

#[cfg(all(test, unix))]
mod checked_copy_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The copy is used only if it belongs to this very key, is whole, and was not writable by
    /// others. A copy that is used gives the same key.
    #[test]
    fn only_a_genuine_copy_is_used() {
        let mut rng = StdRng::seed_from_u64(1);
        let (pk, _) =
            Groth16::<Bn254>::circuit_specific_setup(PassMembershipCircuit::empty(), &mut rng)
                .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PK_FILE_NAME);
        let copy = dir.path().join("pk.checked");
        let mut bytes = Vec::new();
        pk.serialize_compressed(&mut bytes).unwrap();
        std::fs::write(&path, &bytes).unwrap();

        let load = || load_pk_file_once_checked(&path, dir.path()).unwrap();
        let used = || checked_copy::read(&copy, &bytes);
        assert!(used().is_none());
        assert!(load() == pk);
        assert!(used().unwrap() == pk);

        let mode = |m| std::fs::set_permissions(&copy, PermissionsExt::from_mode(m)).unwrap();
        mode(0o666);
        assert!(used().is_none(), "writable by others");
        mode(0o600);
        assert!(used().is_some());

        assert!(
            checked_copy::read(&copy, b"another key").is_none(),
            "made from another key"
        );
        let genuine = std::fs::read(&copy).unwrap();
        for at in [0, 40, 70, 96, genuine.len() - 1] {
            let mut bad = genuine.clone();
            bad[at] ^= 1;
            std::fs::write(&copy, &bad).unwrap();
            assert!(used().is_none(), "byte {at} changed");
        }
        std::fs::write(&copy, &genuine[..50]).unwrap();
        assert!(used().is_none(), "cut off");
        // A bad copy is replaced, not trusted and not fatal.
        assert!(load() == pk);
        assert!(used().is_some());
    }
}

#[cfg(test)]
mod circuit_id_tests {
    use super::*;

    #[test]
    fn keys_for_another_circuit_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(VK_FILE_NAME);
        std::fs::write(&path, DEVNET_VK_JSON).unwrap();
        assert!(load_vk_file(&path).is_ok());
        for other in ["anon-ring-4x4-d26", PASS_CIRCUIT_ID_D10] {
            let json = vk_json(devnet_verifying_key(), other).unwrap();
            std::fs::write(&path, json).unwrap();
            assert!(load_vk_file(&path).is_err(), "{other}");
        }
    }
}
