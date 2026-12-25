//! Hardened Solana `alt_bn128` Groth16 & shielded-transfer verifier (`no_std`-compatible).
//!
//! Matches Lean 4 `AnonRing.SbpfBridge.sbpf_verifier_refinement` check-for-check:
//! 1. Canonical `< p` check on every scalar public input and `TxContext` field.
//! 2. Canonical `< q` check on every BN254 G1/G2 proof coordinate.
//! 3. `current_slot <= expiry_slot`.
//! 4. `merkle_root != 0` and membership in `MerkleRootRingBuffer` (1024 entries).
//! 5. All `N_in` nullifiers pairwise distinct and unspent.
//! 6. On-chain reconstruction of `tx_binding_hash` (see `utxo::tx_binding_hash`).
//! 7. BN254 Groth16 pairing equation `e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) == 1`.

extern crate alloc;

use alloc::vec::Vec;

use crate::error::RingError;
use crate::field::{is_canonical_fq_be, is_canonical_fr_be, neg_fq_be, Fr};
use crate::state::{Groth16ProofBytes, MerkleRootRingBuffer, ShieldedTransferInstruction};
use crate::utxo::{tx_binding_hash, TxContext, DEFAULT_N_IN};

#[cfg(feature = "std")]
use sha2::{Digest, Sha256};

pub const ALT_BN128_ADD: u64 = 0;
pub const ALT_BN128_SUB: u64 = 1;
pub const ALT_BN128_MUL: u64 = 2;
pub const ALT_BN128_PAIRING: u64 = 3;

pub const G1_BYTES: usize = 64;
pub const G2_BYTES: usize = 128;
pub const SCALAR_BYTES: usize = 32;
pub const PAIRING_ELEMENT_BYTES: usize = G1_BYTES + G2_BYTES;

#[cfg(target_os = "solana")]
crate::solana_syscalls! {
    fn sol_alt_bn128_group_op(
        group_op: u64,
        input: *const u8,
        input_size: u64,
        result: *mut u8,
    ) -> u64;
}

impl Groth16ProofBytes {
    pub fn from_bytes(bytes: &[u8; 256]) -> Self {
        let mut a = [0u8; 64];
        let mut b = [0u8; 128];
        let mut c = [0u8; 64];
        a.copy_from_slice(&bytes[0..64]);
        b.copy_from_slice(&bytes[64..192]);
        c.copy_from_slice(&bytes[192..256]);
        Self { a, b, c }
    }

    pub fn validate_canonical_fq(&self) -> Result<(), RingError> {
        validate_g1_canonical(&self.a)?;
        validate_g2_canonical(&self.b)?;
        validate_g1_canonical(&self.c)?;
        Ok(())
    }
}

/// Groth16 verifying key with precomputed IC table (`ic.len() == num_public_inputs + 1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groth16VerifyingKey {
    pub alpha_g1: [u8; G1_BYTES],
    pub beta_g2: [u8; G2_BYTES],
    pub gamma_g2: [u8; G2_BYTES],
    pub delta_g2: [u8; G2_BYTES],
    pub ic: Vec<[u8; G1_BYTES]>,
}

/// Fixed wire length of a constant-shape `(4, 4)` BN254 Groth16 verifying key (1216 bytes):
/// `alpha_g1(64) || beta_g2(128) || gamma_g2(128) || delta_g2(128) || ic[0..12](768)`.
pub const VK_4X4_WIRE_BYTES: usize =
    G1_BYTES + 3 * G2_BYTES + (Groth16VerifyingKey::NUM_PUBLIC_INPUTS_4X4 + 1) * G1_BYTES;

impl Groth16VerifyingKey {
    /// Number of public inputs for the constant-shape `(4, 4)` circuit:
    /// `[merkle_root, ring_program_id_fp, tx_binding_hash, nullifiers[0..4], out_commitments[0..4]]`.
    pub const NUM_PUBLIC_INPUTS_4X4: usize = 3 + DEFAULT_N_IN + 4;

    /// Deterministic canonical `< q` placeholder VK for low-level unit tests only.
    #[cfg(test)]
    pub fn default_canonical_4x4() -> Self {
        let mut one_g1 = [0u8; G1_BYTES];
        one_g1[31] = 1;
        one_g1[63] = 2;
        let mut one_g2 = [0u8; G2_BYTES];
        one_g2[31] = 1;
        one_g2[63] = 1;
        one_g2[95] = 1;
        one_g2[127] = 1;
        Self {
            alpha_g1: one_g1,
            beta_g2: one_g2,
            gamma_g2: one_g2,
            delta_g2: one_g2,
            ic: alloc::vec![one_g1; Self::NUM_PUBLIC_INPUTS_4X4 + 1],
        }
    }

    /// Serialize a `(4, 4)` verifying key into fixed `1216`-byte canonical EIP-197 layout.
    pub fn to_wire_bytes_4x4(&self) -> Result<[u8; VK_4X4_WIRE_BYTES], RingError> {
        if self.ic.len() != Self::NUM_PUBLIC_INPUTS_4X4 + 1 {
            return Err(RingError::InvalidVerifyingKey);
        }
        self.validate_canonical_fq()?;
        let mut out = [0u8; VK_4X4_WIRE_BYTES];
        let mut off = 0;
        out[off..off + G1_BYTES].copy_from_slice(&self.alpha_g1);
        off += G1_BYTES;
        out[off..off + G2_BYTES].copy_from_slice(&self.beta_g2);
        off += G2_BYTES;
        out[off..off + G2_BYTES].copy_from_slice(&self.gamma_g2);
        off += G2_BYTES;
        out[off..off + G2_BYTES].copy_from_slice(&self.delta_g2);
        off += G2_BYTES;
        for pt in &self.ic {
            out[off..off + G1_BYTES].copy_from_slice(pt);
            off += G1_BYTES;
        }
        debug_assert_eq!(off, VK_4X4_WIRE_BYTES);
        Ok(out)
    }

    /// Deserialize a `(4, 4)` verifying key from fixed `1216`-byte canonical EIP-197 layout.
    pub fn from_wire_bytes_4x4(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() != VK_4X4_WIRE_BYTES {
            return Err(RingError::InvalidVerifyingKey);
        }
        let mut off = 0;
        let mut alpha_g1 = [0u8; G1_BYTES];
        alpha_g1.copy_from_slice(&bytes[off..off + G1_BYTES]);
        off += G1_BYTES;
        let mut beta_g2 = [0u8; G2_BYTES];
        beta_g2.copy_from_slice(&bytes[off..off + G2_BYTES]);
        off += G2_BYTES;
        let mut gamma_g2 = [0u8; G2_BYTES];
        gamma_g2.copy_from_slice(&bytes[off..off + G2_BYTES]);
        off += G2_BYTES;
        let mut delta_g2 = [0u8; G2_BYTES];
        delta_g2.copy_from_slice(&bytes[off..off + G2_BYTES]);
        off += G2_BYTES;
        let mut ic = Vec::with_capacity(Self::NUM_PUBLIC_INPUTS_4X4 + 1);
        for _ in 0..=Self::NUM_PUBLIC_INPUTS_4X4 {
            let mut pt = [0u8; G1_BYTES];
            pt.copy_from_slice(&bytes[off..off + G1_BYTES]);
            off += G1_BYTES;
            ic.push(pt);
        }
        debug_assert_eq!(off, VK_4X4_WIRE_BYTES);
        let vk = Self {
            alpha_g1,
            beta_g2,
            gamma_g2,
            delta_g2,
            ic,
        };
        vk.validate_canonical_fq()?;
        Ok(vk)
    }

    /// Canonical SHA-256 preimage shared identically between `std` host and `no_std` `sol_sha256`.
    pub fn hash_preimage_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(G1_BYTES + 3 * G2_BYTES + 8 + self.ic.len() * G1_BYTES);
        out.extend_from_slice(&self.alpha_g1);
        out.extend_from_slice(&self.beta_g2);
        out.extend_from_slice(&self.gamma_g2);
        out.extend_from_slice(&self.delta_g2);
        out.extend_from_slice(&(self.ic.len() as u64).to_le_bytes());
        for pt in &self.ic {
            out.extend_from_slice(pt);
        }
        out
    }

    #[cfg(feature = "std")]
    pub fn hash(&self) -> [u8; 32] {
        let preimage = self.hash_preimage_bytes();
        let digest = Sha256::digest(&preimage);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub fn validate_canonical_fq(&self) -> Result<(), RingError> {
        validate_g1_canonical(&self.alpha_g1)?;
        validate_g2_canonical(&self.beta_g2)?;
        validate_g2_canonical(&self.gamma_g2)?;
        validate_g2_canonical(&self.delta_g2)?;
        for pt in &self.ic {
            validate_g1_canonical(pt)?;
        }
        Ok(())
    }
}

#[inline]
pub fn validate_g1_canonical(g1: &[u8; G1_BYTES]) -> Result<(), RingError> {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&g1[0..32]);
    y.copy_from_slice(&g1[32..64]);
    if !is_canonical_fq_be(&x) || !is_canonical_fq_be(&y) {
        return Err(RingError::NonCanonicalProofPoint);
    }
    Ok(())
}

#[inline]
pub fn validate_g2_canonical(g2: &[u8; G2_BYTES]) -> Result<(), RingError> {
    for i in 0..4 {
        let mut coord = [0u8; 32];
        coord.copy_from_slice(&g2[i * 32..(i + 1) * 32]);
        if !is_canonical_fq_be(&coord) {
            return Err(RingError::NonCanonicalProofPoint);
        }
    }
    Ok(())
}

pub fn negate_g1(g1: &[u8; G1_BYTES]) -> Result<[u8; G1_BYTES], RingError> {
    validate_g1_canonical(g1)?;
    let mut y = [0u8; 32];
    y.copy_from_slice(&g1[32..64]);
    let neg_y = neg_fq_be(&y).ok_or(RingError::NonCanonicalProofPoint)?;
    let mut out = *g1;
    out[32..64].copy_from_slice(&neg_y);
    Ok(out)
}

pub trait Bn254Backend {
    fn g1_add(&self, p1: &[u8; G1_BYTES], p2: &[u8; G1_BYTES])
        -> Result<[u8; G1_BYTES], RingError>;
    fn g1_mul(
        &self,
        p: &[u8; G1_BYTES],
        scalar_be: &[u8; SCALAR_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError>;
    fn pairing_check(&self, input: &[u8; 4 * PAIRING_ELEMENT_BYTES]) -> Result<bool, RingError>;
}

/// Native host deterministic proof-binding backend used only in low-level unit tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DeterministicBindingBackend;

#[cfg(test)]
impl DeterministicBindingBackend {
    pub fn compute_proof_tag(
        vk_x: &[u8; G1_BYTES],
        proof_a: &[u8; G1_BYTES],
        proof_b: &[u8; G2_BYTES],
    ) -> [u8; 32] {
        let mut s = [Fr::ZERO; 4];
        let mut chunk = [0u8; 32];
        chunk.copy_from_slice(&vk_x[0..32]);
        s[0] = Fr::from_be_bytes_mod_order(&chunk);
        chunk.copy_from_slice(&vk_x[32..64]);
        s[1] = Fr::from_be_bytes_mod_order(&chunk);
        chunk.copy_from_slice(&proof_a[0..32]);
        s[2] = Fr::from_be_bytes_mod_order(&chunk);
        chunk.copy_from_slice(&proof_b[0..32]);
        s[3] = Fr::from_be_bytes_mod_order(&chunk);
        crate::poseidon::poseidon_sponge(crate::poseidon::DOMAIN_BINDING, &s).to_be_bytes()
    }

    pub fn seal_proof(
        vk: &Groth16VerifyingKey,
        public_inputs: &[[u8; SCALAR_BYTES]],
        a: [u8; G1_BYTES],
        b: [u8; G2_BYTES],
    ) -> Result<Groth16ProofBytes, RingError> {
        let backend = Self;
        let mut vk_x = vk.ic[0];
        for (i, inp) in public_inputs.iter().enumerate() {
            let term = backend.g1_mul(&vk.ic[i + 1], inp)?;
            vk_x = backend.g1_add(&vk_x, &term)?;
        }
        let tag = Self::compute_proof_tag(&vk_x, &a, &b);
        let mut c = [0u8; G1_BYTES];
        c[0..32].copy_from_slice(&tag);
        c[63] = 1;
        Ok(Groth16ProofBytes { a, b, c })
    }
}

#[cfg(test)]
impl Bn254Backend for DeterministicBindingBackend {
    fn g1_add(
        &self,
        p1: &[u8; G1_BYTES],
        p2: &[u8; G1_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError> {
        let mut a0 = [0u8; 32];
        let mut a1 = [0u8; 32];
        let mut b0 = [0u8; 32];
        let mut b1 = [0u8; 32];
        a0.copy_from_slice(&p1[0..32]);
        a1.copy_from_slice(&p1[32..64]);
        b0.copy_from_slice(&p2[0..32]);
        b1.copy_from_slice(&p2[32..64]);
        let rx = Fr::from_be_bytes_mod_order(&a0).add(Fr::from_be_bytes_mod_order(&b0));
        let ry = Fr::from_be_bytes_mod_order(&a1).add(Fr::from_be_bytes_mod_order(&b1));
        let mut out = [0u8; G1_BYTES];
        out[0..32].copy_from_slice(&rx.to_be_bytes());
        out[32..64].copy_from_slice(&ry.to_be_bytes());
        Ok(out)
    }

    fn g1_mul(
        &self,
        p: &[u8; G1_BYTES],
        scalar_be: &[u8; SCALAR_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError> {
        let s =
            Fr::from_be_bytes_canonical(scalar_be).ok_or(RingError::NonCanonicalFieldElement)?;
        let mut px = [0u8; 32];
        let mut py = [0u8; 32];
        px.copy_from_slice(&p[0..32]);
        py.copy_from_slice(&p[32..64]);
        let rx = Fr::from_be_bytes_mod_order(&px).mul(s);
        let ry = Fr::from_be_bytes_mod_order(&py).mul(s);
        let mut out = [0u8; G1_BYTES];
        out[0..32].copy_from_slice(&rx.to_be_bytes());
        out[32..64].copy_from_slice(&ry.to_be_bytes());
        Ok(out)
    }

    fn pairing_check(&self, input: &[u8; 4 * PAIRING_ELEMENT_BYTES]) -> Result<bool, RingError> {
        let mut neg_a = [0u8; G1_BYTES];
        let mut proof_b = [0u8; G2_BYTES];
        let mut vk_x = [0u8; G1_BYTES];
        let mut proof_c = [0u8; G1_BYTES];
        neg_a.copy_from_slice(&input[0..64]);
        proof_b.copy_from_slice(&input[64..192]);
        vk_x.copy_from_slice(&input[384..448]);
        proof_c.copy_from_slice(&input[576..640]);
        let proof_a = negate_g1(&neg_a)?;
        let expected = Self::compute_proof_tag(&vk_x, &proof_a, &proof_b);
        Ok(proof_c[0..32] == expected
            && proof_c[32..63].iter().all(|&b| b == 0)
            && proof_c[63] == 1)
    }
}

#[cfg(target_os = "solana")]
pub struct SolanaAltBn128Backend;

#[cfg(target_os = "solana")]
impl Bn254Backend for SolanaAltBn128Backend {
    fn g1_add(
        &self,
        p1: &[u8; G1_BYTES],
        p2: &[u8; G1_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError> {
        let mut input = [0u8; 128];
        input[0..64].copy_from_slice(p1);
        input[64..128].copy_from_slice(p2);
        let mut out = [0u8; 64];
        let rc =
            unsafe { sol_alt_bn128_group_op(ALT_BN128_ADD, input.as_ptr(), 128, out.as_mut_ptr()) };
        if rc != 0 {
            return Err(RingError::InvalidGroth16Proof);
        }
        Ok(out)
    }

    fn g1_mul(
        &self,
        p: &[u8; G1_BYTES],
        scalar_be: &[u8; SCALAR_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError> {
        let mut input = [0u8; 96];
        input[0..64].copy_from_slice(p);
        input[64..96].copy_from_slice(scalar_be);
        let mut out = [0u8; 64];
        let rc =
            unsafe { sol_alt_bn128_group_op(ALT_BN128_MUL, input.as_ptr(), 96, out.as_mut_ptr()) };
        if rc != 0 {
            return Err(RingError::InvalidGroth16Proof);
        }
        Ok(out)
    }

    fn pairing_check(&self, input: &[u8; 4 * PAIRING_ELEMENT_BYTES]) -> Result<bool, RingError> {
        let mut out = [0u8; 32];
        let rc = unsafe {
            sol_alt_bn128_group_op(
                ALT_BN128_PAIRING,
                input.as_ptr(),
                input.len() as u64,
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(RingError::InvalidGroth16Proof);
        }
        Ok(out[..31].iter().all(|&b| b == 0) && out[31] == 1)
    }
}

/// Hardened Groth16 verifier entry point enforcing `< p` and `< q` checks BEFORE pairing.
pub fn verify_groth16_proof(
    backend: &dyn Bn254Backend,
    vk: &Groth16VerifyingKey,
    proof: &Groth16ProofBytes,
    public_inputs: &[[u8; SCALAR_BYTES]],
) -> Result<(), RingError> {
    if vk.ic.len() != public_inputs.len() + 1 {
        return Err(RingError::InvalidVerifyingKey);
    }
    for input in public_inputs {
        if !is_canonical_fr_be(input) {
            return Err(RingError::NonCanonicalFieldElement);
        }
    }
    proof.validate_canonical_fq()?;
    vk.validate_canonical_fq()?;

    let mut vk_x = vk.ic[0];
    for (i, input) in public_inputs.iter().enumerate() {
        let term = backend.g1_mul(&vk.ic[i + 1], input)?;
        vk_x = backend.g1_add(&vk_x, &term)?;
    }

    let neg_a = negate_g1(&proof.a)?;
    let mut pairing_buf = [0u8; 4 * PAIRING_ELEMENT_BYTES];
    pairing_buf[0..64].copy_from_slice(&neg_a);
    pairing_buf[64..192].copy_from_slice(&proof.b);
    pairing_buf[192..256].copy_from_slice(&vk.alpha_g1);
    pairing_buf[256..384].copy_from_slice(&vk.beta_g2);
    pairing_buf[384..448].copy_from_slice(&vk_x);
    pairing_buf[448..576].copy_from_slice(&vk.gamma_g2);
    pairing_buf[576..640].copy_from_slice(&proof.c);
    pairing_buf[640..768].copy_from_slice(&vk.delta_g2);

    if backend.pairing_check(&pairing_buf)? {
        Ok(())
    } else {
        Err(RingError::InvalidGroth16Proof)
    }
}

/// Complete sBPF / SVM shielded-transfer verifier matching `AnonRing.SbpfBridge.sbpf_verifier_refinement`.
pub fn verify_shielded_transfer(
    backend: &dyn Bn254Backend,
    vk: &Groth16VerifyingKey,
    expected_ring_program_id_fp: &[u8; 32],
    root_history: &MerkleRootRingBuffer,
    is_nullifier_spent: &dyn Fn(&[u8; 32]) -> bool,
    current_slot: u64,
    ix: &ShieldedTransferInstruction,
) -> Result<[u8; 32], RingError> {
    // 1. Canonical `< p` check on every scalar public input & TxContext field.
    let _mr =
        Fr::from_be_bytes_canonical(&ix.merkle_root).ok_or(RingError::NonCanonicalFieldElement)?;
    let _pid = Fr::from_be_bytes_canonical(&ix.ring_program_id_fp)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    for nf in &ix.nullifiers {
        let _ = Fr::from_be_bytes_canonical(nf).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    for cm in &ix.out_commitments {
        let _ = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let bh = Fr::from_be_bytes_canonical(&ix.tx_binding_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let rpk = Fr::from_be_bytes_canonical(&ix.relayer_pk_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let fee =
        Fr::from_be_bytes_canonical(&ix.relayer_fee).ok_or(RingError::NonCanonicalFieldElement)?;
    let pamt = Fr::from_be_bytes_canonical(&ix.public_delta_amount)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let past = Fr::from_be_bytes_canonical(&ix.public_delta_asset)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let recp = Fr::from_be_bytes_canonical(&ix.unshield_recipient_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let exp =
        Fr::from_be_bytes_canonical(&ix.expiry_slot).ok_or(RingError::NonCanonicalFieldElement)?;
    let ish =
        Fr::from_be_bytes_canonical(&ix.is_shield).ok_or(RingError::NonCanonicalFieldElement)?;

    // 2. Canonical `< q` check on proof curve points.
    ix.proof.validate_canonical_fq()?;

    // 2b. Cross-program isolation check against expected ring program ID scalar.
    if ix.ring_program_id_fp != *expected_ring_program_id_fp {
        return Err(RingError::ProgramIdMismatch);
    }

    // 3. `current_slot <= expiry_slot` freshness check (also reject expiry >= 2^64).
    if exp.0[1] != 0 || exp.0[2] != 0 || exp.0[3] != 0 || current_slot > exp.0[0] {
        return Err(RingError::ProofExpired);
    }

    // 4. Merkle root must be non-zero and present in the 1024-entry circular buffer.
    if !root_history.contains_root(&ix.merkle_root) {
        return Err(RingError::UnknownMerkleRoot);
    }

    // 5. Strict `init`-only nullifier uniqueness: unspent & pairwise distinct.
    for i in 0..DEFAULT_N_IN {
        if is_nullifier_spent(&ix.nullifiers[i]) {
            return Err(RingError::NullifierAlreadySpent);
        }
        for j in (i + 1)..DEFAULT_N_IN {
            if ix.nullifiers[i] == ix.nullifiers[j] {
                return Err(RingError::DuplicateNullifier);
            }
        }
    }

    // 6. On-chain reconstruction of `tx_binding_hash`.
    let ctx = TxContext {
        relayer_pk_hash: rpk,
        relayer_fee: fee,
        unshield_recipient_hash: recp,
        public_delta_amount: pamt,
        public_delta_asset: past,
        expiry_slot: exp,
        is_shield: ish,
    };
    let expected_bh = tx_binding_hash(&ctx);
    if expected_bh != bh {
        return Err(RingError::TxBindingMismatch);
    }

    // 7. Ordered public inputs (11 elements) for BN254 Groth16 pairing verification.
    let mut public_inputs = Vec::with_capacity(3 + DEFAULT_N_IN + ix.out_commitments.len());
    public_inputs.push(ix.merkle_root);
    public_inputs.push(ix.ring_program_id_fp);
    public_inputs.push(ix.tx_binding_hash);
    public_inputs.extend_from_slice(&ix.nullifiers);
    public_inputs.extend_from_slice(&ix.out_commitments);

    verify_groth16_proof(backend, vk, &ix.proof, &public_inputs)?;
    Ok(expected_bh.to_be_bytes())
}
