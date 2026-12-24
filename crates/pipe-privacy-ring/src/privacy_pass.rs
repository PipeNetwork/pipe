//! Zero-knowledge global-epoch anonymous mix pass (`PassMembershipCircuit`, depth 10 = 1,024 slots).
//!
//! Replaces per-user linkable batch roots with a shared issuer-aggregated epoch Merkle tree:
//! - Clients sample a random secret `s` locally and submit only `cm = Poseidon(DOMAIN_PASS_COMMIT, [s])`.
//! - The issuer aggregates commitments from MANY independent users into one shared `PassEpochTree`
//!   root `R_epoch` and signs `(PASS_SIGN_DOMAIN || epoch_id || expiry_unix || R_epoch)` with hybrid
//!   `Ed25519 + FIPS 204 ML-DSA-65`.
//! - When redeeming a pass at `/_pipe/privacy/v1/onion`, the client sends ONLY
//!   `{ epoch_id, expiry_unix, epoch_root_hex, pass_nullifier_hex, proof_hex, issuer_*_sig_hex }` —
//!   proving membership in the shared `R_epoch` and correct derivation of
//!   `pass_nullifier = Poseidon(DOMAIN_PASS_NULLIFIER, [s, epoch_id])` via a real BN254 Groth16 proof.
//! - Zero `preimage`, zero `leaf_index`, zero `siblings`, and zero per-user batch root ever hit the wire.
//!
//! Soundness boundary note: zero-knowledge hiding of `(s, leaf_index)` is statistical/perfect (PQ-safe);
//! soundness currently rests on classical BN254 Groth16 until a PQ-VOPRF (`000005` Sylvanite) or
//! STARK/WHIR backend replaces the circuit.

use crate::field::Fr;
use crate::groth16::{
    alloc_input, alloc_witness, enforce_eq, enforce_range_bits, fr_to_ark, lc_sub,
    load_poseidon_ark_constants, poseidon_sponge_r1cs, proof_to_bytes, vk_to_wire, ArkBn254Backend,
};
use crate::poseidon::{poseidon_sponge, DOMAIN_MERKLE};
use crate::state::Groth16ProofBytes;
use crate::verifier::{verify_groth16_proof, Groth16VerifyingKey};
use ark_bn254::{Bn254, Fr as ArkFr};
use ark_groth16::{Groth16, ProvingKey};
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError,
};
use ark_snark::SNARK;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pipe_pq::mldsa::{sign_mldsa65_hex, verify_mldsa65_hex};
use rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PASS_TREE_DEPTH: usize = 10;
pub const MAX_PASS_EPOCH_LEAVES: usize = 1 << PASS_TREE_DEPTH;
/// Default minimum independent commitments required before issuing a shared epoch pass root.
pub const DEFAULT_MIN_PASS_COHORT: u64 = 32;
pub const DOMAIN_PASS_COMMIT: Fr = Fr::from_u64(100);
pub const DOMAIN_PASS_NULLIFIER: Fr = Fr::from_u64(101);
pub const PASS_SIGN_DOMAIN: &[u8] = b"pipe-privacy-zk-pass-epoch-v2\n";

#[derive(Debug, thiserror::Error)]
pub enum PrivacyPassError {
    #[error("pass epoch tree is full (max {MAX_PASS_EPOCH_LEAVES} leaves)")]
    TreeFull,
    #[error("privacy pass expired")]
    Expired,
    #[error("invalid issuer signature: {0}")]
    InvalidSignature(&'static str),
    #[error("invalid zero-knowledge membership proof")]
    InvalidProof,
    #[error("privacy pass already redeemed")]
    AlreadyRedeemed,
    #[error("malformed pass encoding")]
    Malformed,
    #[error("leaf index out of range")]
    InvalidLeafIndex,
    #[error("devnet pass verifying key is forbidden on mainnet")]
    DevnetKeyForbidden,
    #[error("insufficient anonymity cohort for pass epoch tree ({have} < {min})")]
    InsufficientAnonymityCohort { have: u64, min: u64 },
}

/// Bind an `AnonymousMixPass` proof to the exact raw onion packet bytes so a MITM/proxy
/// cannot steal and replay the pass header on a different request.
pub fn pass_context_from_packet_bytes(packet_bytes: &[u8]) -> Fr {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-pass-ctx-v1\n");
    h.update(packet_bytes);
    let digest: [u8; 32] = h.finalize().into();
    let mut trunc = [0u8; 32];
    trunc[1..32].copy_from_slice(&digest[0..31]);
    Fr::from_be_bytes_canonical(&trunc).unwrap_or(Fr::ONE)
}

fn pass_sign_message(epoch_id: u64, expiry_unix: u64, epoch_root: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PASS_SIGN_DOMAIN.len() + 8 + 8 + 32);
    msg.extend_from_slice(PASS_SIGN_DOMAIN);
    msg.extend_from_slice(&epoch_id.to_be_bytes());
    msg.extend_from_slice(&expiry_unix.to_be_bytes());
    msg.extend_from_slice(epoch_root);
    msg
}

/// Client-local secret backing one anonymous epoch pass (`ZeroizeOnDrop`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PassSecret {
    pub secret: Fr,
}

impl PassSecret {
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        bytes[0] &= 0x1f; // strictly < BN254 Fr modulus p
        let secret = Fr::from_be_bytes_canonical(&bytes).unwrap_or(Fr::ONE);
        bytes.zeroize();
        Self { secret }
    }

    pub fn commitment(&self) -> Fr {
        poseidon_sponge(DOMAIN_PASS_COMMIT, &[self.secret])
    }

    pub fn nullifier(&self, epoch_id: u64) -> Fr {
        poseidon_sponge(
            DOMAIN_PASS_NULLIFIER,
            &[self.secret, Fr::from_u64(epoch_id)],
        )
    }
}

/// Shared issuer-aggregated global epoch anonymity tree (`2^10 = 1,024` commitments).
pub struct PassEpochTree {
    pub epoch_id: u64,
    zeros: [Fr; PASS_TREE_DEPTH + 1],
    layers: Vec<BTreeMap<u64, Fr>>,
    next_index: u64,
}

impl PassEpochTree {
    pub fn new(epoch_id: u64) -> Self {
        let mut zeros = [Fr::ZERO; PASS_TREE_DEPTH + 1];
        for level in 0..PASS_TREE_DEPTH {
            zeros[level + 1] = poseidon_sponge(DOMAIN_MERKLE, &[zeros[level], zeros[level]]);
        }
        let layers = (0..=PASS_TREE_DEPTH).map(|_| BTreeMap::new()).collect();
        Self {
            epoch_id,
            zeros,
            layers,
            next_index: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.next_index
    }

    pub fn is_empty(&self) -> bool {
        self.next_index == 0
    }

    pub fn insert(&mut self, commitment: Fr) -> Result<u64, PrivacyPassError> {
        if self.next_index >= MAX_PASS_EPOCH_LEAVES as u64 {
            return Err(PrivacyPassError::TreeFull);
        }
        let idx = self.next_index;
        let mut cur_idx = idx;
        let mut cur_hash = commitment;
        self.layers[0].insert(idx, commitment);
        for level in 0..PASS_TREE_DEPTH {
            let sib_idx = cur_idx ^ 1;
            let sib = *self.layers[level]
                .get(&sib_idx)
                .unwrap_or(&self.zeros[level]);
            let (left, right) = if cur_idx & 1 == 0 {
                (cur_hash, sib)
            } else {
                (sib, cur_hash)
            };
            cur_hash = poseidon_sponge(DOMAIN_MERKLE, &[left, right]);
            cur_idx >>= 1;
            self.layers[level + 1].insert(cur_idx, cur_hash);
        }
        self.next_index += 1;
        Ok(idx)
    }

    pub fn root(&self) -> [u8; 32] {
        self.root_fr().to_be_bytes()
    }

    pub fn root_fr(&self) -> Fr {
        *self.layers[PASS_TREE_DEPTH]
            .get(&0)
            .unwrap_or(&self.zeros[PASS_TREE_DEPTH])
    }

    pub fn merkle_path(&self, leaf_index: u64) -> Option<[Fr; PASS_TREE_DEPTH]> {
        if leaf_index >= self.next_index {
            return None;
        }
        let mut siblings = [Fr::ZERO; PASS_TREE_DEPTH];
        let mut cur_idx = leaf_index;
        for (level, slot) in siblings.iter_mut().enumerate() {
            let sib_idx = cur_idx ^ 1;
            *slot = *self.layers[level]
                .get(&sib_idx)
                .unwrap_or(&self.zeros[level]);
            cur_idx >>= 1;
        }
        Some(siblings)
    }
}

/// Hybrid `Ed25519 + ML-DSA-65` certificate over a shared global epoch pass root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPassRootCert {
    pub epoch_id: u64,
    pub expiry_unix: u64,
    pub epoch_root_hex: String,
    pub ed25519_sig_hex: String,
    pub mldsa65_sig_hex: String,
}

/// BN254 Groth16 R1CS circuit proving membership in a shared global `PassEpochTree`
/// and exact derivation of `pass_nullifier` without revealing `secret` or `leaf_index`.
///
/// Public inputs (exact order): `[epoch_root, epoch_id, pass_nullifier, request_context]`.
#[derive(Clone)]
pub struct PassMembershipCircuit {
    epoch_root: Option<ArkFr>,
    epoch_id: Option<ArkFr>,
    pass_nullifier: Option<ArkFr>,
    request_context: Option<ArkFr>,
    secret: Option<ArkFr>,
    leaf_index: Option<ArkFr>,
    siblings: [Option<ArkFr>; PASS_TREE_DEPTH],
}

impl PassMembershipCircuit {
    pub fn empty() -> Self {
        Self {
            epoch_root: None,
            epoch_id: None,
            pass_nullifier: None,
            request_context: None,
            secret: None,
            leaf_index: None,
            siblings: [None; PASS_TREE_DEPTH],
        }
    }
}

impl ConstraintSynthesizer<ArkFr> for PassMembershipCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<ArkFr>) -> Result<(), SynthesisError> {
        let (rcs, mds) = load_poseidon_ark_constants();

        let pub_root = alloc_input(&cs, self.epoch_root)?;
        let pub_epoch = alloc_input(&cs, self.epoch_id)?;
        let pub_nf = alloc_input(&cs, self.pass_nullifier)?;
        let pub_ctx = alloc_input(&cs, self.request_context)?;
        // Non-trivial quadratic constraint binds `request_context` into the Groth16 IC table
        // so a MITM cannot strip or substitute the pass header onto another onion packet.
        let ctx_sq = alloc_witness(&cs, pub_ctx.val.map(|v| v * v))?;
        cs.enforce_r1cs_constraint(|| pub_ctx.lc(), || pub_ctx.lc(), || ctx_sq.lc())?;

        let secret = alloc_witness(&cs, self.secret)?;
        let leaf_idx = alloc_witness(&cs, self.leaf_index)?;
        let idx_bits = enforce_range_bits::<PASS_TREE_DEPTH>(&cs, leaf_idx)?;

        let cm = poseidon_sponge_r1cs(&cs, DOMAIN_PASS_COMMIT, &[secret], rcs, mds)?;
        let mut cur = cm;
        for d in 0..PASS_TREE_DEPTH {
            let sib = alloc_witness(&cs, self.siblings[d])?;
            let bit = idx_bits[d];
            let diff_val = match (bit.val, sib.val, cur.val) {
                (Some(bv), Some(sv), Some(cv)) => Some(bv * (sv - cv)),
                _ => None,
            };
            let diff = alloc_witness(&cs, diff_val)?;
            cs.enforce_r1cs_constraint(|| bit.lc(), || lc_sub(sib.lc(), cur.lc()), || diff.lc())?;
            let left_val = match (cur.val, diff.val) {
                (Some(cv), Some(dv)) => Some(cv + dv),
                _ => None,
            };
            let right_val = match (sib.val, diff.val) {
                (Some(sv), Some(dv)) => Some(sv - dv),
                _ => None,
            };
            let left = alloc_witness(&cs, left_val)?;
            let right = alloc_witness(&cs, right_val)?;
            cs.enforce_r1cs_constraint(
                || left.lc(),
                || {
                    let mut lc = LinearCombination::new();
                    lc.0.push((ark_ff::One::one(), ark_relations::gr1cs::Variable::One));
                    lc
                },
                || {
                    let mut lc = cur.lc();
                    lc.0.extend(diff.lc().0);
                    lc
                },
            )?;
            cs.enforce_r1cs_constraint(
                || right.lc(),
                || {
                    let mut lc = LinearCombination::new();
                    lc.0.push((ark_ff::One::one(), ark_relations::gr1cs::Variable::One));
                    lc
                },
                || lc_sub(sib.lc(), diff.lc()),
            )?;
            cur = poseidon_sponge_r1cs(&cs, DOMAIN_MERKLE, &[left, right], rcs, mds)?;
        }
        enforce_eq(&cs, cur, pub_root)?;

        let derived_nf =
            poseidon_sponge_r1cs(&cs, DOMAIN_PASS_NULLIFIER, &[secret, pub_epoch], rcs, mds)?;
        enforce_eq(&cs, derived_nf, pub_nf)?;
        Ok(())
    }
}

/// Run an independent Groth16 setup for `PassMembershipCircuit` using caller-supplied CSPRNG.
/// Production mainnet deployments MUST use keys from an independent multi-party ceremony.
pub fn setup_pass_circuit_with_rng<R: CryptoRng + RngCore>(
    rng: &mut R,
) -> Result<(ProvingKey<Bn254>, Groth16VerifyingKey), PrivacyPassError> {
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(PassMembershipCircuit::empty(), rng)
        .map_err(|_| PrivacyPassError::InvalidProof)?;
    Ok((pk, vk_to_wire(&vk)))
}

/// Refuse to accept the deterministic devnet `PassMembershipCircuit` VK on production mainnet.
pub fn ensure_non_devnet_pass_vk_for_mainnet(
    vk: &Groth16VerifyingKey,
    network: &str,
) -> Result<(), PrivacyPassError> {
    if network.trim().eq_ignore_ascii_case("mainnet") && vk.hash() == pass_circuit_keys().1.hash() {
        return Err(PrivacyPassError::DevnetKeyForbidden);
    }
    Ok(())
}

/// Cached deterministic DEVNET proving/verifying keys for the depth-10 ZK mix-pass circuit.
/// NEVER use on mainnet (see [`ensure_non_devnet_pass_vk_for_mainnet`]).
pub fn pass_circuit_keys() -> &'static (ProvingKey<Bn254>, Groth16VerifyingKey) {
    static KEYS: OnceLock<(ProvingKey<Bn254>, Groth16VerifyingKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut rng = StdRng::seed_from_u64(0x5041_5353_5632_3032);
        setup_pass_circuit_with_rng(&mut rng).expect("pass membership Groth16 setup succeeds")
    })
}

/// Unlinkable zero-knowledge mix-route authorization token sent in `x-pipe-privacy-pass`.
/// Contains ZERO secret preimage, ZERO leaf index, ZERO Merkle siblings, and ZERO per-user root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymousMixPass {
    pub epoch_id: u64,
    pub expiry_unix: u64,
    pub epoch_root_hex: String,
    pub pass_nullifier_hex: String,
    pub proof_hex: String,
    pub issuer_ed25519_sig_hex: String,
    pub issuer_mldsa65_sig_hex: String,
}

impl AnonymousMixPass {
    /// Generate a real BN254 Groth16 membership proof bound to `request_context` using caller keys.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_with_keys<R: CryptoRng + RngCore>(
        rng: &mut R,
        pk: &ProvingKey<Bn254>,
        vk: &Groth16VerifyingKey,
        secret: &PassSecret,
        leaf_index: u64,
        siblings: &[Fr; PASS_TREE_DEPTH],
        cert: &EpochPassRootCert,
        request_context: Fr,
    ) -> Result<Self, PrivacyPassError> {
        if leaf_index >= MAX_PASS_EPOCH_LEAVES as u64 {
            return Err(PrivacyPassError::InvalidLeafIndex);
        }
        let root_bytes: [u8; 32] = hex::decode(&cert.epoch_root_hex)
            .map_err(|_| PrivacyPassError::Malformed)?
            .try_into()
            .map_err(|_| PrivacyPassError::Malformed)?;
        let root_fr =
            Fr::from_be_bytes_canonical(&root_bytes).ok_or(PrivacyPassError::Malformed)?;
        let nf_fr = secret.nullifier(cert.epoch_id);
        let epoch_fr = Fr::from_u64(cert.epoch_id);
        let circuit = PassMembershipCircuit {
            epoch_root: Some(fr_to_ark(root_fr)),
            epoch_id: Some(fr_to_ark(epoch_fr)),
            pass_nullifier: Some(fr_to_ark(nf_fr)),
            request_context: Some(fr_to_ark(request_context)),
            secret: Some(fr_to_ark(secret.secret)),
            leaf_index: Some(fr_to_ark(Fr::from_u64(leaf_index))),
            siblings: core::array::from_fn(|d| Some(fr_to_ark(siblings[d]))),
        };
        let proof = Groth16::<Bn254>::prove(pk, circuit, rng)
            .map_err(|_| PrivacyPassError::InvalidProof)?;
        let proof_bytes = proof_to_bytes(&proof);
        let pub_inputs = [
            root_fr.to_be_bytes(),
            epoch_fr.to_be_bytes(),
            nf_fr.to_be_bytes(),
            request_context.to_be_bytes(),
        ];
        verify_groth16_proof(&ArkBn254Backend, vk, &proof_bytes, &pub_inputs)
            .map_err(|_| PrivacyPassError::InvalidProof)?;
        let mut raw_proof = Vec::with_capacity(256);
        raw_proof.extend_from_slice(&proof_bytes.a);
        raw_proof.extend_from_slice(&proof_bytes.b);
        raw_proof.extend_from_slice(&proof_bytes.c);
        Ok(Self {
            epoch_id: cert.epoch_id,
            expiry_unix: cert.expiry_unix,
            epoch_root_hex: cert.epoch_root_hex.clone(),
            pass_nullifier_hex: hex::encode(nf_fr.to_be_bytes()),
            proof_hex: hex::encode(raw_proof),
            issuer_ed25519_sig_hex: cert.ed25519_sig_hex.clone(),
            issuer_mldsa65_sig_hex: cert.mldsa65_sig_hex.clone(),
        })
    }

    /// Generate a devnet/default BN254 Groth16 membership proof bound to `request_context`.
    pub fn prove<R: CryptoRng + RngCore>(
        rng: &mut R,
        secret: &PassSecret,
        leaf_index: u64,
        siblings: &[Fr; PASS_TREE_DEPTH],
        cert: &EpochPassRootCert,
        request_context: Fr,
    ) -> Result<Self, PrivacyPassError> {
        let (pk, vk) = pass_circuit_keys();
        Self::prove_with_keys(
            rng,
            pk,
            vk,
            secret,
            leaf_index,
            siblings,
            cert,
            request_context,
        )
    }

    /// Verify issuer's hybrid `Ed25519 + ML-DSA-65` signature on the shared epoch root,
    /// expiry, `expected_request_context`, and BN254 Groth16 proof using caller-supplied `zk_vk`.
    pub fn verify_with_vk(
        &self,
        zk_vk: &Groth16VerifyingKey,
        issuer_ed25519_pk: &[u8; 32],
        issuer_mldsa65_pk_hex: &str,
        expected_request_context: Fr,
        now_unix: u64,
    ) -> Result<[u8; 32], PrivacyPassError> {
        if now_unix > self.expiry_unix {
            return Err(PrivacyPassError::Expired);
        }
        let root_bytes: [u8; 32] = hex::decode(&self.epoch_root_hex)
            .map_err(|_| PrivacyPassError::Malformed)?
            .try_into()
            .map_err(|_| PrivacyPassError::Malformed)?;
        let nf_bytes: [u8; 32] = hex::decode(&self.pass_nullifier_hex)
            .map_err(|_| PrivacyPassError::Malformed)?
            .try_into()
            .map_err(|_| PrivacyPassError::Malformed)?;
        let proof_raw: [u8; 256] = hex::decode(&self.proof_hex)
            .map_err(|_| PrivacyPassError::Malformed)?
            .try_into()
            .map_err(|_| PrivacyPassError::Malformed)?;
        let ed_sig_bytes: [u8; 64] = hex::decode(&self.issuer_ed25519_sig_hex)
            .map_err(|_| PrivacyPassError::Malformed)?
            .try_into()
            .map_err(|_| PrivacyPassError::Malformed)?;

        let msg = pass_sign_message(self.epoch_id, self.expiry_unix, &root_bytes);
        let vk_ed = VerifyingKey::from_bytes(issuer_ed25519_pk)
            .map_err(|_| PrivacyPassError::InvalidSignature("bad issuer Ed25519 key"))?;
        vk_ed
            .verify(&msg, &Signature::from_bytes(&ed_sig_bytes))
            .map_err(|_| PrivacyPassError::InvalidSignature("Ed25519 signature invalid"))?;
        verify_mldsa65_hex(issuer_mldsa65_pk_hex, &self.issuer_mldsa65_sig_hex, &msg)
            .map_err(|_| PrivacyPassError::InvalidSignature("ML-DSA-65 signature invalid"))?;

        let proof = Groth16ProofBytes::from_bytes(&proof_raw);
        let epoch_bytes = Fr::from_u64(self.epoch_id).to_be_bytes();
        let ctx_bytes = expected_request_context.to_be_bytes();
        let pub_inputs = [root_bytes, epoch_bytes, nf_bytes, ctx_bytes];
        verify_groth16_proof(&ArkBn254Backend, zk_vk, &proof, &pub_inputs)
            .map_err(|_| PrivacyPassError::InvalidProof)?;
        Ok(nf_bytes)
    }

    /// Verify using the default devnet `pass_circuit_keys()`.
    pub fn verify(
        &self,
        issuer_ed25519_pk: &[u8; 32],
        issuer_mldsa65_pk_hex: &str,
        expected_request_context: Fr,
        now_unix: u64,
    ) -> Result<[u8; 32], PrivacyPassError> {
        let (_pk, zk_vk) = pass_circuit_keys();
        self.verify_with_vk(
            zk_vk,
            issuer_ed25519_pk,
            issuer_mldsa65_pk_hex,
            expected_request_context,
            now_unix,
        )
    }
}

/// Hybrid PQ (`Ed25519 + ML-DSA-65`) issuer signing shared global `PassEpochTree` roots.
pub struct MixPassIssuer {
    ed25519_sk: SigningKey,
    mldsa_seed: [u8; 32],
    pub mldsa65_pubkey_hex: String,
}

impl Drop for MixPassIssuer {
    fn drop(&mut self) {
        self.mldsa_seed.zeroize();
    }
}

impl MixPassIssuer {
    pub fn from_seeds(
        ed25519_seed: [u8; 32],
        mldsa_seed: [u8; 32],
    ) -> Result<Self, PrivacyPassError> {
        let ed25519_sk = SigningKey::from_bytes(&ed25519_seed);
        let mldsa65_pubkey_hex = pipe_pq::mldsa::mldsa65_pubkey_hex(&mldsa_seed)
            .map_err(|_| PrivacyPassError::InvalidSignature("ML-DSA-65 keygen failed"))?;
        Ok(Self {
            ed25519_sk,
            mldsa_seed,
            mldsa65_pubkey_hex,
        })
    }

    pub fn ed25519_pubkey(&self) -> [u8; 32] {
        self.ed25519_sk.verifying_key().to_bytes()
    }

    pub fn sign_epoch_root(
        &self,
        epoch_id: u64,
        epoch_root: &[u8; 32],
        expiry_unix: u64,
    ) -> Result<EpochPassRootCert, PrivacyPassError> {
        let msg = pass_sign_message(epoch_id, expiry_unix, epoch_root);
        let ed_sig = self.ed25519_sk.sign(&msg).to_bytes();
        let (_pk, pq_sig_hex) = sign_mldsa65_hex(&self.mldsa_seed, &msg)
            .map_err(|_| PrivacyPassError::InvalidSignature("ML-DSA-65 sign failed"))?;
        Ok(EpochPassRootCert {
            epoch_id,
            expiry_unix,
            epoch_root_hex: hex::encode(epoch_root),
            ed25519_sig_hex: hex::encode(ed_sig),
            mldsa65_sig_hex: pq_sig_hex,
        })
    }

    /// Sign a shared global `PassEpochTree` only when it meets the minimum anonymity cohort size.
    /// Prevents issuing unlinkable-looking passes over tiny cohorts where timing/size leaks identity.
    pub fn sign_epoch_tree(
        &self,
        tree: &PassEpochTree,
        expiry_unix: u64,
        min_cohort_size: u64,
    ) -> Result<EpochPassRootCert, PrivacyPassError> {
        let have = tree.len();
        if have < min_cohort_size {
            return Err(PrivacyPassError::InsufficientAnonymityCohort {
                have,
                min: min_cohort_size,
            });
        }
        self.sign_epoch_root(tree.epoch_id, &tree.root(), expiry_unix)
    }
}
