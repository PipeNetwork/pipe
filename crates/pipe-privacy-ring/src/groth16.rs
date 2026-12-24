//! Real BN254 Groth16 prover, EIP-197 Solana `alt_bn128` pairing backend, and
//! constant-shape R1CS circuit (`AnonRingCircuit<N_IN, N_OUT>`) matching Lean 4
//! `AnonRing.Circuit` and `crates/pipe-privacy-ring/src/utxo.rs` bit-for-bit.
//!
//! Public inputs (in exact order for `(N_IN = 4, N_OUT = 4)` -> 11 elements):
//!   `[merkle_root, ring_program_id, tx_binding_hash, nullifiers[0..N_IN], out_commitments[0..N_OUT]]`

use crate::error::RingError;
use crate::field::{is_canonical_fr_be, Fr};
use crate::poseidon::{
    DOMAIN_BINDING, DOMAIN_DUMMY_NULLIFIER, DOMAIN_MERKLE, DOMAIN_NULLIFIER, DOMAIN_OWNER_PK,
    DOMAIN_UTXO,
};
use crate::poseidon_constants::{MDS_MATRIX, ROUND_CONSTANTS, R_F_HALF, R_P};
use crate::state::Groth16ProofBytes;
use crate::utxo::{PublicInputs, TransitionWitness, DEFAULT_N_IN, DEFAULT_N_OUT, MERKLE_DEPTH};
use crate::verifier::{
    Bn254Backend, Groth16VerifyingKey, G1_BYTES, G2_BYTES, PAIRING_ELEMENT_BYTES, SCALAR_BYTES,
};
use ark_bn254::{Bn254, Fq, Fq12, Fq2, Fr as ArkFr, G1Affine, G1Projective, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable,
};
use ark_snark::SNARK;
use rand::{CryptoRng, RngCore};

/// Convert canonical `crate::field::Fr` to `ark_bn254::Fr`.
#[inline]
pub fn fr_to_ark(x: Fr) -> ArkFr {
    ArkFr::from_be_bytes_mod_order(&x.to_be_bytes())
}

/// Convert `ark_bn254::Fr` to canonical `crate::field::Fr`.
#[inline]
pub fn ark_to_fr(x: ArkFr) -> Fr {
    let bytes = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[..bytes.len().min(32)]);
    Fr::from_be_bytes_canonical(&out).expect("ark_bn254::Fr is always canonical < p")
}

#[inline]
fn fq_to_be32(x: Fq) -> [u8; 32] {
    let bytes = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[..bytes.len().min(32)]);
    out
}

#[inline]
fn fq_from_canonical_be32(bytes: &[u8; 32]) -> Result<Fq, RingError> {
    if !crate::field::is_canonical_fq_be(bytes) {
        return Err(RingError::NonCanonicalProofPoint);
    }
    Ok(Fq::from_be_bytes_mod_order(bytes))
}

/// Encode BN254 G1 point in EIP-197 / Solana `alt_bn128` big-endian format (`x || y`).
pub fn g1_to_eip197(p: &G1Affine) -> [u8; G1_BYTES] {
    if p.is_zero() {
        return [0u8; G1_BYTES];
    }
    let mut out = [0u8; G1_BYTES];
    out[0..32].copy_from_slice(&fq_to_be32(p.x));
    out[32..64].copy_from_slice(&fq_to_be32(p.y));
    out
}

/// Decode EIP-197 G1 point with strict `< q`, on-curve, and prime-subgroup validation.
pub fn g1_from_eip197(bytes: &[u8; G1_BYTES]) -> Result<G1Affine, RingError> {
    if bytes.iter().all(|&b| b == 0) {
        return Ok(G1Affine::identity());
    }
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    xb.copy_from_slice(&bytes[0..32]);
    yb.copy_from_slice(&bytes[32..64]);
    let x = fq_from_canonical_be32(&xb)?;
    let y = fq_from_canonical_be32(&yb)?;
    let pt = G1Affine::new_unchecked(x, y);
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(RingError::InvalidGroth16Proof);
    }
    Ok(pt)
}

/// Encode BN254 G2 point in EIP-197 / Solana `alt_bn128` order:
/// `be32(x.c1) || be32(x.c0) || be32(y.c1) || be32(y.c0)` (imaginary limb first!).
pub fn g2_to_eip197(p: &G2Affine) -> [u8; G2_BYTES] {
    if p.is_zero() {
        return [0u8; G2_BYTES];
    }
    let mut out = [0u8; G2_BYTES];
    out[0..32].copy_from_slice(&fq_to_be32(p.x.c1));
    out[32..64].copy_from_slice(&fq_to_be32(p.x.c0));
    out[64..96].copy_from_slice(&fq_to_be32(p.y.c1));
    out[96..128].copy_from_slice(&fq_to_be32(p.y.c0));
    out
}

/// Decode EIP-197 G2 point (`x.c1 || x.c0 || y.c1 || y.c0`) with strict `< q`,
/// on-curve, and prime-order subgroup validation.
pub fn g2_from_eip197(bytes: &[u8; G2_BYTES]) -> Result<G2Affine, RingError> {
    if bytes.iter().all(|&b| b == 0) {
        return Ok(G2Affine::identity());
    }
    let mut x1b = [0u8; 32];
    let mut x0b = [0u8; 32];
    let mut y1b = [0u8; 32];
    let mut y0b = [0u8; 32];
    x1b.copy_from_slice(&bytes[0..32]);
    x0b.copy_from_slice(&bytes[32..64]);
    y1b.copy_from_slice(&bytes[64..96]);
    y0b.copy_from_slice(&bytes[96..128]);
    let x = Fq2::new(fq_from_canonical_be32(&x0b)?, fq_from_canonical_be32(&x1b)?);
    let y = Fq2::new(fq_from_canonical_be32(&y0b)?, fq_from_canonical_be32(&y1b)?);
    let pt = G2Affine::new_unchecked(x, y);
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(RingError::InvalidGroth16Proof);
    }
    Ok(pt)
}

/// Convert `ark_groth16::Proof<Bn254>` to EIP-197 `Groth16ProofBytes`.
pub fn proof_to_bytes(proof: &Proof<Bn254>) -> Groth16ProofBytes {
    Groth16ProofBytes {
        a: g1_to_eip197(&proof.a),
        b: g2_to_eip197(&proof.b),
        c: g1_to_eip197(&proof.c),
    }
}

/// Convert `ark_groth16::VerifyingKey<Bn254>` to EIP-197 wire `Groth16VerifyingKey`.
pub fn vk_to_wire(vk: &VerifyingKey<Bn254>) -> Groth16VerifyingKey {
    Groth16VerifyingKey {
        alpha_g1: g1_to_eip197(&vk.alpha_g1),
        beta_g2: g2_to_eip197(&vk.beta_g2),
        gamma_g2: g2_to_eip197(&vk.gamma_g2),
        delta_g2: g2_to_eip197(&vk.delta_g2),
        ic: vk.gamma_abc_g1.iter().map(g1_to_eip197).collect(),
    }
}

/// Convert EIP-197 wire `Groth16VerifyingKey` back to `ark_groth16::VerifyingKey<Bn254>`.
pub fn vk_from_wire(vk: &Groth16VerifyingKey) -> Result<VerifyingKey<Bn254>, RingError> {
    let alpha_g1 = g1_from_eip197(&vk.alpha_g1)?;
    let beta_g2 = g2_from_eip197(&vk.beta_g2)?;
    let gamma_g2 = g2_from_eip197(&vk.gamma_g2)?;
    let delta_g2 = g2_from_eip197(&vk.delta_g2)?;
    let mut gamma_abc_g1 = Vec::with_capacity(vk.ic.len());
    for pt in &vk.ic {
        gamma_abc_g1.push(g1_from_eip197(pt)?);
    }
    Ok(VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    })
}

/// Real BN254 pairing & curve-arithmetic backend (matches Solana `sol_alt_bn128_group_op`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ArkBn254Backend;

impl Bn254Backend for ArkBn254Backend {
    fn g1_add(
        &self,
        p1: &[u8; G1_BYTES],
        p2: &[u8; G1_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError> {
        let a = g1_from_eip197(p1)?;
        let b = g1_from_eip197(p2)?;
        let sum = (G1Projective::from(a) + G1Projective::from(b)).into_affine();
        Ok(g1_to_eip197(&sum))
    }

    fn g1_mul(
        &self,
        p: &[u8; G1_BYTES],
        scalar_be: &[u8; SCALAR_BYTES],
    ) -> Result<[u8; G1_BYTES], RingError> {
        if !is_canonical_fr_be(scalar_be) {
            return Err(RingError::NonCanonicalFieldElement);
        }
        let a = g1_from_eip197(p)?;
        let s = ArkFr::from_be_bytes_mod_order(scalar_be);
        let prod = (G1Projective::from(a) * s).into_affine();
        Ok(g1_to_eip197(&prod))
    }

    fn pairing_check(&self, input: &[u8; 4 * PAIRING_ELEMENT_BYTES]) -> Result<bool, RingError> {
        use ark_ec::pairing::Pairing;
        let mut g1s = Vec::with_capacity(4);
        let mut g2s = Vec::with_capacity(4);
        for i in 0..4 {
            let off = i * PAIRING_ELEMENT_BYTES;
            let mut g1_b = [0u8; G1_BYTES];
            let mut g2_b = [0u8; G2_BYTES];
            g1_b.copy_from_slice(&input[off..off + G1_BYTES]);
            g2_b.copy_from_slice(&input[off + G1_BYTES..off + PAIRING_ELEMENT_BYTES]);
            g1s.push(g1_from_eip197(&g1_b)?);
            g2s.push(g2_from_eip197(&g2_b)?);
        }
        let res = Bn254::multi_pairing(&g1s, &g2s);
        Ok(res.0 == Fq12::one())
    }
}

/// Allocated R1CS variable paired with its optional witness value (None during setup).
#[derive(Clone, Copy)]
pub(crate) struct Var {
    pub(crate) v: Variable,
    pub(crate) val: Option<ArkFr>,
}

impl Var {
    #[inline]
    pub(crate) fn lc(self) -> LinearCombination<ArkFr> {
        LinearCombination(vec![(ArkFr::one(), self.v)])
    }
}

#[inline]
pub(crate) fn lc_const(c: ArkFr) -> LinearCombination<ArkFr> {
    if c.is_zero() {
        LinearCombination::new()
    } else {
        LinearCombination(vec![(c, Variable::One)])
    }
}

#[inline]
fn lc_add_const(mut lc: LinearCombination<ArkFr>, c: ArkFr) -> LinearCombination<ArkFr> {
    if !c.is_zero() {
        lc.0.push((c, Variable::One));
    }
    lc
}

#[inline]
pub(crate) fn lc_sub(
    mut a: LinearCombination<ArkFr>,
    b: LinearCombination<ArkFr>,
) -> LinearCombination<ArkFr> {
    for (coeff, var) in b.0 {
        a.0.push((-coeff, var));
    }
    a
}

pub(crate) fn alloc_witness(
    cs: &ConstraintSystemRef<ArkFr>,
    val: Option<ArkFr>,
) -> Result<Var, SynthesisError> {
    let v = cs.new_witness_variable(|| val.ok_or(SynthesisError::AssignmentMissing))?;
    Ok(Var { v, val })
}

pub(crate) fn alloc_input(
    cs: &ConstraintSystemRef<ArkFr>,
    val: Option<ArkFr>,
) -> Result<Var, SynthesisError> {
    let v = cs.new_input_variable(|| val.ok_or(SynthesisError::AssignmentMissing))?;
    Ok(Var { v, val })
}

pub(crate) fn enforce_eq(
    cs: &ConstraintSystemRef<ArkFr>,
    a: Var,
    b: Var,
) -> Result<(), SynthesisError> {
    cs.enforce_r1cs_constraint(|| a.lc(), || lc_const(ArkFr::one()), || b.lc())
}

fn enforce_zero(
    cs: &ConstraintSystemRef<ArkFr>,
    lc: LinearCombination<ArkFr>,
) -> Result<(), SynthesisError> {
    cs.enforce_r1cs_constraint(|| lc, || lc_const(ArkFr::one()), LinearCombination::new)
}

/// Enforce `bit * (bit - 1) == 0`.
pub(crate) fn enforce_bool(
    cs: &ConstraintSystemRef<ArkFr>,
    bit: Var,
) -> Result<(), SynthesisError> {
    let one = ArkFr::one();
    cs.enforce_r1cs_constraint(
        || bit.lc(),
        || lc_add_const(bit.lc(), -one),
        LinearCombination::new,
    )
}

/// Enforce `x` fits in `BITS` unsigned bits and return the allocated bit variables (LSB first).
pub(crate) fn enforce_range_bits<const BITS: usize>(
    cs: &ConstraintSystemRef<ArkFr>,
    x: Var,
) -> Result<[Var; BITS], SynthesisError> {
    let mut bits_vec = Vec::with_capacity(BITS);
    let bigint = x.val.map(|v| v.into_bigint());
    let mut recon_lc = LinearCombination::new();
    let mut pow2 = ArkFr::one();
    for i in 0..BITS {
        let bit_val = bigint.map(|bi| {
            let limb_idx = i / 64;
            let bit_idx = i % 64;
            let is_set = ((bi.as_ref()[limb_idx] >> bit_idx) & 1) == 1;
            if is_set {
                ArkFr::one()
            } else {
                ArkFr::zero()
            }
        });
        let b = alloc_witness(cs, bit_val)?;
        enforce_bool(cs, b)?;
        recon_lc.0.push((pow2, b.v));
        pow2 += pow2;
        bits_vec.push(b);
    }
    cs.enforce_r1cs_constraint(|| recon_lc, || lc_const(ArkFr::one()), || x.lc())?;
    Ok(bits_vec.try_into().unwrap_or_else(|_| unreachable!()))
}

/// Sound 2-constraint equality indicator: returns boolean `eq` with `eq == 1 ↔ a == b`.
fn is_equal(cs: &ConstraintSystemRef<ArkFr>, a: Var, b: Var) -> Result<Var, SynthesisError> {
    let diff_val = match (a.val, b.val) {
        (Some(av), Some(bv)) => Some(av - bv),
        _ => None,
    };
    let eq_val = diff_val.map(|d| {
        if d.is_zero() {
            ArkFr::one()
        } else {
            ArkFr::zero()
        }
    });
    let inv_val = diff_val.map(|d| d.inverse().unwrap_or_else(ArkFr::zero));
    let eq = alloc_witness(cs, eq_val)?;
    let inv = alloc_witness(cs, inv_val)?;
    // (a - b) * eq == 0
    cs.enforce_r1cs_constraint(
        || lc_sub(a.lc(), b.lc()),
        || eq.lc(),
        LinearCombination::new,
    )?;
    // (a - b) * inv == 1 - eq
    cs.enforce_r1cs_constraint(
        || lc_sub(a.lc(), b.lc()),
        || inv.lc(),
        || lc_sub(lc_const(ArkFr::one()), eq.lc()),
    )?;
    Ok(eq)
}

/// Multiply two variables: allocates `out = a * b` with 1 constraint.
fn mul_vars(cs: &ConstraintSystemRef<ArkFr>, a: Var, b: Var) -> Result<Var, SynthesisError> {
    let out_val = match (a.val, b.val) {
        (Some(av), Some(bv)) => Some(av * bv),
        _ => None,
    };
    let out = alloc_witness(cs, out_val)?;
    cs.enforce_r1cs_constraint(|| a.lc(), || b.lc(), || out.lc())?;
    Ok(out)
}

/// Poseidon S-box `(x + rc)^5` in 3 multiplication constraints.
fn sbox5_lc(
    cs: &ConstraintSystemRef<ArkFr>,
    x: &LinearCombination<ArkFr>,
    x_val: Option<ArkFr>,
    rc: ArkFr,
) -> Result<(LinearCombination<ArkFr>, Option<ArkFr>), SynthesisError> {
    let t1_val = x_val.map(|v| v + rc);
    let t2_val = t1_val.map(|v| v * v);
    let t4_val = t2_val.map(|v| v * v);
    let t5_val = match (t4_val, t1_val) {
        (Some(a), Some(b)) => Some(a * b),
        _ => None,
    };
    let t2 = alloc_witness(cs, t2_val)?;
    let t4 = alloc_witness(cs, t4_val)?;
    let t5 = alloc_witness(cs, t5_val)?;
    // (x + rc) * (x + rc) = t2
    cs.enforce_r1cs_constraint(
        || lc_add_const(x.clone(), rc),
        || lc_add_const(x.clone(), rc),
        || t2.lc(),
    )?;
    // t2 * t2 = t4
    cs.enforce_r1cs_constraint(|| t2.lc(), || t2.lc(), || t4.lc())?;
    // t4 * (x + rc) = t5
    cs.enforce_r1cs_constraint(|| t4.lc(), || lc_add_const(x.clone(), rc), || t5.lc())?;
    Ok((t5.lc(), t5_val))
}

/// Exact linear MDS mix layer matching `crate::poseidon::mds_mul`.
fn mds_mul_lc(
    state: [LinearCombination<ArkFr>; 3],
    vals: [Option<ArkFr>; 3],
    mds: &[[ArkFr; 3]; 3],
) -> ([LinearCombination<ArkFr>; 3], [Option<ArkFr>; 3]) {
    let mut out_lc = [
        LinearCombination::new(),
        LinearCombination::new(),
        LinearCombination::new(),
    ];
    let mut out_val = [None; 3];
    for i in 0..3 {
        let mut lc = LinearCombination::new();
        for (j, st) in state.iter().enumerate() {
            let coeff = mds[i][j];
            for (c, v) in &st.0 {
                lc.0.push((coeff * c, *v));
            }
        }
        lc.compactify();
        out_lc[i] = lc;
        out_val[i] = match (vals[0], vals[1], vals[2]) {
            (Some(v0), Some(v1), Some(v2)) => {
                Some(mds[i][0] * v0 + mds[i][1] * v1 + mds[i][2] * v2)
            }
            _ => None,
        };
    }
    (out_lc, out_val)
}

type PoseidonState = ([LinearCombination<ArkFr>; 3], [Option<ArkFr>; 3]);

/// Width-3 BN254 Poseidon permutation (`R_F = 8`, `R_P = 57`) inside GR1CS/R1CS.
fn poseidon_perm_r1cs(
    cs: &ConstraintSystemRef<ArkFr>,
    mut state: [LinearCombination<ArkFr>; 3],
    mut vals: [Option<ArkFr>; 3],
    rcs: &[[ArkFr; 3]; R_F_HALF * 2 + R_P],
    mds: &[[ArkFr; 3]; 3],
) -> Result<PoseidonState, SynthesisError> {
    // 4 pre-full rounds
    for rc in rcs.iter().take(R_F_HALF) {
        let (l0, v0) = sbox5_lc(cs, &state[0], vals[0], rc[0])?;
        let (l1, v1) = sbox5_lc(cs, &state[1], vals[1], rc[1])?;
        let (l2, v2) = sbox5_lc(cs, &state[2], vals[2], rc[2])?;
        (state, vals) = mds_mul_lc([l0, l1, l2], [v0, v1, v2], mds);
    }
    // 57 partial rounds (S-box on lane 0 only); materialize lanes 1 & 2 every 8 rounds
    // to keep R1CS linear combinations sparse instead of O(57^2) dense.
    for (idx, rc) in rcs.iter().skip(R_F_HALF).take(R_P).enumerate() {
        let (l0, v0) = sbox5_lc(cs, &state[0], vals[0], rc[0])?;
        let l1 = lc_add_const(state[1].clone(), rc[1]);
        let l2 = lc_add_const(state[2].clone(), rc[2]);
        let v1 = vals[1].map(|v| v + rc[1]);
        let v2 = vals[2].map(|v| v + rc[2]);
        (state, vals) = mds_mul_lc([l0, l1, l2], [v0, v1, v2], mds);
        if idx % 8 == 7 {
            let s1 = alloc_witness(cs, vals[1])?;
            enforce_zero(cs, lc_sub(s1.lc(), state[1].clone()))?;
            state[1] = s1.lc();
            let s2 = alloc_witness(cs, vals[2])?;
            enforce_zero(cs, lc_sub(s2.lc(), state[2].clone()))?;
            state[2] = s2.lc();
        }
    }
    // 4 post-full rounds
    for rc in rcs.iter().skip(R_F_HALF + R_P).take(R_F_HALF) {
        let (l0, v0) = sbox5_lc(cs, &state[0], vals[0], rc[0])?;
        let (l1, v1) = sbox5_lc(cs, &state[1], vals[1], rc[1])?;
        let (l2, v2) = sbox5_lc(cs, &state[2], vals[2], rc[2])?;
        (state, vals) = mds_mul_lc([l0, l1, l2], [v0, v1, v2], mds);
    }
    Ok((state, vals))
}

/// Domain- and arity-separated Poseidon sponge with dynamic capacity LC (used for unified
/// real/dummy nullifier derivation, saving one full sponge per input slot).
fn poseidon_sponge_with_cap_lc_r1cs(
    cs: &ConstraintSystemRef<ArkFr>,
    cap0_lc: LinearCombination<ArkFr>,
    cap0_val: Option<ArkFr>,
    inputs: &[Var],
    rcs: &[[ArkFr; 3]; R_F_HALF * 2 + R_P],
    mds: &[[ArkFr; 3]; 3],
) -> Result<Var, SynthesisError> {
    let mut state = [cap0_lc, LinearCombination::new(), LinearCombination::new()];
    let mut vals = [cap0_val, Some(ArkFr::zero()), Some(ArkFr::zero())];

    if inputs.is_empty() {
        (state, vals) = poseidon_perm_r1cs(cs, state, vals, rcs, mds)?;
    } else {
        let mut i = 0;
        while i < inputs.len() {
            if i + 1 < inputs.len() {
                state[1].0.push((ArkFr::one(), inputs[i].v));
                state[2].0.push((ArkFr::one(), inputs[i + 1].v));
                vals[1] = match (vals[1], inputs[i].val) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
                vals[2] = match (vals[2], inputs[i + 1].val) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
                (state, vals) = poseidon_perm_r1cs(cs, state, vals, rcs, mds)?;
                i += 2;
            } else {
                state[1].0.push((ArkFr::one(), inputs[i].v));
                vals[1] = match (vals[1], inputs[i].val) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
                (state, vals) = poseidon_perm_r1cs(cs, state, vals, rcs, mds)?;
                i += 1;
            }
        }
    }
    let out = alloc_witness(cs, vals[0])?;
    cs.enforce_r1cs_constraint(|| state[0].clone(), || lc_const(ArkFr::one()), || out.lc())?;
    Ok(out)
}

/// Domain- and arity-separated Poseidon sponge matching `crate::poseidon::poseidon_sponge`.
pub(crate) fn poseidon_sponge_r1cs(
    cs: &ConstraintSystemRef<ArkFr>,
    domain_tag: Fr,
    inputs: &[Var],
    rcs: &[[ArkFr; 3]; R_F_HALF * 2 + R_P],
    mds: &[[ArkFr; 3]; 3],
) -> Result<Var, SynthesisError> {
    let cap0 = fr_to_ark(Fr::from_arity_tag(domain_tag, inputs.len()));
    poseidon_sponge_with_cap_lc_r1cs(cs, lc_const(cap0), Some(cap0), inputs, rcs, mds)
}

pub(crate) type PoseidonArkConstants = ([[ArkFr; 3]; R_F_HALF * 2 + R_P], [[ArkFr; 3]; 3]);

pub(crate) fn load_poseidon_ark_constants() -> &'static PoseidonArkConstants {
    static CONSTS: std::sync::OnceLock<PoseidonArkConstants> = std::sync::OnceLock::new();
    CONSTS.get_or_init(|| {
        let mut rcs = [[ArkFr::zero(); 3]; R_F_HALF * 2 + R_P];
        for (r, row) in ROUND_CONSTANTS.iter().enumerate() {
            for (c, &v) in row.iter().enumerate() {
                rcs[r][c] = fr_to_ark(v);
            }
        }
        let mut mds = [[ArkFr::zero(); 3]; 3];
        for (i, row) in MDS_MATRIX.iter().enumerate() {
            for (j, &v) in row.iter().enumerate() {
                mds[i][j] = fr_to_ark(v);
            }
        }
        (rcs, mds)
    })
}

#[derive(Clone)]
struct UtxoWitnessOpt {
    owner_pk_hash: Option<ArkFr>,
    asset: Option<ArkFr>,
    amount: Option<ArkFr>,
    blinding: Option<ArkFr>,
    ring_program_id: Option<ArkFr>,
    epk_x: Option<ArkFr>,
    epk_y: Option<ArkFr>,
    ciphertext_hash: Option<ArkFr>,
}

impl UtxoWitnessOpt {
    fn empty() -> Self {
        Self {
            owner_pk_hash: None,
            asset: None,
            amount: None,
            blinding: None,
            ring_program_id: None,
            epk_x: None,
            epk_y: None,
            ciphertext_hash: None,
        }
    }
}

#[derive(Clone)]
struct InputWitnessOpt {
    is_dummy: Option<ArkFr>,
    utxo: UtxoWitnessOpt,
    nullifier_sk: Option<ArkFr>,
    owner_diversifier: Option<ArkFr>,
    leaf_index: Option<ArkFr>,
    siblings: [Option<ArkFr>; MERKLE_DEPTH],
}

impl InputWitnessOpt {
    fn empty() -> Self {
        Self {
            is_dummy: None,
            utxo: UtxoWitnessOpt::empty(),
            nullifier_sk: None,
            owner_diversifier: None,
            leaf_index: None,
            siblings: [None; MERKLE_DEPTH],
        }
    }
}

#[derive(Clone)]
struct TxContextOpt {
    relayer_pk_hash: Option<ArkFr>,
    relayer_fee: Option<ArkFr>,
    unshield_recipient_hash: Option<ArkFr>,
    public_delta_amount: Option<ArkFr>,
    public_delta_asset: Option<ArkFr>,
    expiry_slot: Option<ArkFr>,
    is_shield: Option<ArkFr>,
}

impl TxContextOpt {
    fn empty() -> Self {
        Self {
            relayer_pk_hash: None,
            relayer_fee: None,
            unshield_recipient_hash: None,
            public_delta_amount: None,
            public_delta_asset: None,
            expiry_slot: None,
            is_shield: None,
        }
    }
}

/// Constant-shape Anonymous Privacy Ring Groth16 R1CS Circuit.
/// Constraint matrices are 100% witness-independent (`empty()` matches `from_witness()` exactly).
#[derive(Clone)]
pub struct AnonRingCircuit<const N_IN: usize, const N_OUT: usize> {
    merkle_root: Option<ArkFr>,
    ring_program_id: Option<ArkFr>,
    tx_binding_hash: Option<ArkFr>,
    nullifiers: [Option<ArkFr>; N_IN],
    out_commitments: [Option<ArkFr>; N_OUT],
    inputs: [InputWitnessOpt; N_IN],
    outputs: [UtxoWitnessOpt; N_OUT],
    tx_ctx: TxContextOpt,
}

impl<const N_IN: usize, const N_OUT: usize> AnonRingCircuit<N_IN, N_OUT> {
    /// Setup-mode circuit with identical constraint structure and empty assignments.
    pub fn empty() -> Self {
        Self {
            merkle_root: None,
            ring_program_id: None,
            tx_binding_hash: None,
            nullifiers: [None; N_IN],
            out_commitments: [None; N_OUT],
            inputs: core::array::from_fn(|_| InputWitnessOpt::empty()),
            outputs: core::array::from_fn(|_| UtxoWitnessOpt::empty()),
            tx_ctx: TxContextOpt::empty(),
        }
    }

    /// Populate circuit assignments from verified public inputs and private witness.
    pub fn from_witness(
        pub_in: &PublicInputs<N_IN, N_OUT>,
        wit: &TransitionWitness<N_IN, N_OUT>,
    ) -> Self {
        let inputs = core::array::from_fn(|i| {
            let inp = &wit.inputs[i];
            InputWitnessOpt {
                is_dummy: Some(fr_to_ark(inp.is_dummy)),
                utxo: UtxoWitnessOpt {
                    owner_pk_hash: Some(fr_to_ark(inp.utxo.owner_pk_hash)),
                    asset: Some(fr_to_ark(inp.utxo.asset)),
                    amount: Some(fr_to_ark(inp.utxo.amount)),
                    blinding: Some(fr_to_ark(inp.utxo.blinding)),
                    ring_program_id: Some(fr_to_ark(inp.utxo.ring_program_id)),
                    epk_x: Some(fr_to_ark(inp.utxo.epk_x)),
                    epk_y: Some(fr_to_ark(inp.utxo.epk_y)),
                    ciphertext_hash: Some(fr_to_ark(inp.utxo.ciphertext_hash)),
                },
                nullifier_sk: Some(fr_to_ark(inp.nullifier_sk)),
                owner_diversifier: Some(fr_to_ark(inp.owner_diversifier)),
                leaf_index: Some(fr_to_ark(inp.leaf_index)),
                siblings: core::array::from_fn(|d| Some(fr_to_ark(inp.path.siblings[d]))),
            }
        });
        let outputs = core::array::from_fn(|j| {
            let out = &wit.outputs[j];
            UtxoWitnessOpt {
                owner_pk_hash: Some(fr_to_ark(out.owner_pk_hash)),
                asset: Some(fr_to_ark(out.asset)),
                amount: Some(fr_to_ark(out.amount)),
                blinding: Some(fr_to_ark(out.blinding)),
                ring_program_id: Some(fr_to_ark(out.ring_program_id)),
                epk_x: Some(fr_to_ark(out.epk_x)),
                epk_y: Some(fr_to_ark(out.epk_y)),
                ciphertext_hash: Some(fr_to_ark(out.ciphertext_hash)),
            }
        });
        let ctx = &wit.tx_ctx;
        Self {
            merkle_root: Some(fr_to_ark(pub_in.merkle_root)),
            ring_program_id: Some(fr_to_ark(pub_in.ring_program_id)),
            tx_binding_hash: Some(fr_to_ark(pub_in.tx_binding_hash)),
            nullifiers: core::array::from_fn(|i| Some(fr_to_ark(pub_in.nullifiers[i]))),
            out_commitments: core::array::from_fn(|j| Some(fr_to_ark(pub_in.out_commitments[j]))),
            inputs,
            outputs,
            tx_ctx: TxContextOpt {
                relayer_pk_hash: Some(fr_to_ark(ctx.relayer_pk_hash)),
                relayer_fee: Some(fr_to_ark(ctx.relayer_fee)),
                unshield_recipient_hash: Some(fr_to_ark(ctx.unshield_recipient_hash)),
                public_delta_amount: Some(fr_to_ark(ctx.public_delta_amount)),
                public_delta_asset: Some(fr_to_ark(ctx.public_delta_asset)),
                expiry_slot: Some(fr_to_ark(ctx.expiry_slot)),
                is_shield: Some(fr_to_ark(ctx.is_shield)),
            },
        }
    }
}

fn alloc_utxo_vars(
    cs: &ConstraintSystemRef<ArkFr>,
    u: &UtxoWitnessOpt,
) -> Result<[Var; 8], SynthesisError> {
    Ok([
        alloc_witness(cs, u.owner_pk_hash)?,
        alloc_witness(cs, u.asset)?,
        alloc_witness(cs, u.amount)?,
        alloc_witness(cs, u.blinding)?,
        alloc_witness(cs, u.ring_program_id)?,
        alloc_witness(cs, u.epk_x)?,
        alloc_witness(cs, u.epk_y)?,
        alloc_witness(cs, u.ciphertext_hash)?,
    ])
}

impl<const N_IN: usize, const N_OUT: usize> ConstraintSynthesizer<ArkFr>
    for AnonRingCircuit<N_IN, N_OUT>
{
    fn generate_constraints(self, cs: ConstraintSystemRef<ArkFr>) -> Result<(), SynthesisError> {
        let (rcs, mds) = load_poseidon_ark_constants();

        // 1. Register public inputs in exact verifier ABI order:
        //    [merkle_root, ring_program_id, tx_binding_hash, nullifiers[0..N_IN], out_commitments[0..N_OUT]]
        let pub_root = alloc_input(&cs, self.merkle_root)?;
        let pub_prog_id = alloc_input(&cs, self.ring_program_id)?;
        let pub_binding = alloc_input(&cs, self.tx_binding_hash)?;
        let mut pub_nfs = Vec::with_capacity(N_IN);
        for nf in self.nullifiers.iter().take(N_IN) {
            pub_nfs.push(alloc_input(&cs, *nf)?);
        }
        let mut pub_cms = Vec::with_capacity(N_OUT);
        for cm in self.out_commitments.iter().take(N_OUT) {
            pub_cms.push(alloc_input(&cs, *cm)?);
        }

        // Collect (asset, amount) variables for constant-shape multi-asset conservation.
        let mut in_asset_amts: Vec<(Var, Var)> = Vec::with_capacity(N_IN);
        let mut out_asset_amts: Vec<(Var, Var)> = Vec::with_capacity(N_OUT);

        // 2. Input slot constraints (uniform shape for real & dummy notes).
        for i in 0..N_IN {
            let inp = &self.inputs[i];
            let is_dummy = alloc_witness(&cs, inp.is_dummy)?;
            enforce_bool(&cs, is_dummy)?;

            let uv = alloc_utxo_vars(&cs, &inp.utxo)?;
            let owner_var = uv[0];
            let asset_var = uv[1];
            let amount_var = uv[2];
            let prog_var = uv[4];

            // is_dummy * amount == 0
            cs.enforce_r1cs_constraint(
                || is_dummy.lc(),
                || amount_var.lc(),
                LinearCombination::new,
            )?;
            // 64-bit range check on amount
            let _ = enforce_range_bits::<64>(&cs, amount_var)?;
            // ring_program_id binding
            enforce_eq(&cs, prog_var, pub_prog_id)?;

            // Ownership: owner_pk_hash == Poseidon(DOMAIN_OWNER_PK, [nullifier_sk, owner_diversifier])
            let nsk = alloc_witness(&cs, inp.nullifier_sk)?;
            let odiv = alloc_witness(&cs, inp.owner_diversifier)?;
            let derived_owner = poseidon_sponge_r1cs(&cs, DOMAIN_OWNER_PK, &[nsk, odiv], rcs, mds)?;
            enforce_eq(&cs, derived_owner, owner_var)?;

            // Note commitment: utxo_hash
            let u_hash = poseidon_sponge_r1cs(&cs, DOMAIN_UTXO, &uv, rcs, mds)?;

            // 26-bit leaf index range check & conditional depth-26 Merkle inclusion
            let leaf_idx = alloc_witness(&cs, inp.leaf_index)?;
            let leaf_bits = enforce_range_bits::<MERKLE_DEPTH>(&cs, leaf_idx)?;
            let mut cur = u_hash;
            for d in 0..MERKLE_DEPTH {
                let sib = alloc_witness(&cs, inp.siblings[d])?;
                let bit = leaf_bits[d];
                let diff_val = match (bit.val, sib.val, cur.val) {
                    (Some(bv), Some(sv), Some(cv)) => Some(bv * (sv - cv)),
                    _ => None,
                };
                let diff = alloc_witness(&cs, diff_val)?;
                // diff = bit * (sib - cur)
                cs.enforce_r1cs_constraint(
                    || bit.lc(),
                    || lc_sub(sib.lc(), cur.lc()),
                    || diff.lc(),
                )?;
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
                enforce_zero(
                    &cs,
                    lc_sub(left.lc(), {
                        let mut s = cur.lc();
                        s.0.push((ArkFr::one(), diff.v));
                        s
                    }),
                )?;
                enforce_zero(&cs, lc_sub(right.lc(), lc_sub(sib.lc(), diff.lc())))?;
                cur = poseidon_sponge_r1cs(&cs, DOMAIN_MERKLE, &[left, right], rcs, mds)?;
            }
            // (1 - is_dummy) * (cur - pub_root) == 0
            cs.enforce_r1cs_constraint(
                || lc_sub(lc_const(ArkFr::one()), is_dummy.lc()),
                || lc_sub(cur.lc(), pub_root.lc()),
                LinearCombination::new,
            )?;

            // Unified constant-shape domain-separated nullifier matching `utxo::compute_nullifier`:
            // cap0 = (DOMAIN_NULLIFIER + 3 * 2^64) + is_dummy * (DOMAIN_DUMMY_NULLIFIER - DOMAIN_NULLIFIER)
            let base_cap = fr_to_ark(Fr::from_arity_tag(DOMAIN_NULLIFIER, 3));
            let delta_dom = fr_to_ark(DOMAIN_DUMMY_NULLIFIER - DOMAIN_NULLIFIER);
            let cap_lc =
                LinearCombination(vec![(base_cap, Variable::One), (delta_dom, is_dummy.v)]);
            let cap_val = is_dummy.val.map(|d| base_cap + d * delta_dom);
            let computed_nf = poseidon_sponge_with_cap_lc_r1cs(
                &cs,
                cap_lc,
                cap_val,
                &[nsk, u_hash, leaf_idx],
                rcs,
                mds,
            )?;
            enforce_eq(&cs, computed_nf, pub_nfs[i])?;

            in_asset_amts.push((asset_var, amount_var));
        }

        // 3. Output slot constraints.
        for j in 0..N_OUT {
            let uv = alloc_utxo_vars(&cs, &self.outputs[j])?;
            let asset_var = uv[1];
            let amount_var = uv[2];
            let prog_var = uv[4];
            let _ = enforce_range_bits::<64>(&cs, amount_var)?;
            enforce_eq(&cs, prog_var, pub_prog_id)?;
            let cm = poseidon_sponge_r1cs(&cs, DOMAIN_UTXO, &uv, rcs, mds)?;
            enforce_eq(&cs, cm, pub_cms[j])?;
            out_asset_amts.push((asset_var, amount_var));
        }

        // 4. TxContext constraints & anti-malleability tx_binding_hash
        //    Exact field order matches `utxo.rs::tx_binding_hash`:
        //    [relayer_pk_hash, relayer_fee, public_delta_amount, public_delta_asset,
        //     unshield_recipient_hash, expiry_slot, is_shield]
        let rpk = alloc_witness(&cs, self.tx_ctx.relayer_pk_hash)?;
        let fee = alloc_witness(&cs, self.tx_ctx.relayer_fee)?;
        let pamt = alloc_witness(&cs, self.tx_ctx.public_delta_amount)?;
        let past = alloc_witness(&cs, self.tx_ctx.public_delta_asset)?;
        let recp = alloc_witness(&cs, self.tx_ctx.unshield_recipient_hash)?;
        let exp = alloc_witness(&cs, self.tx_ctx.expiry_slot)?;
        let ish = alloc_witness(&cs, self.tx_ctx.is_shield)?;

        enforce_bool(&cs, ish)?;
        let _ = enforce_range_bits::<64>(&cs, fee)?;
        let _ = enforce_range_bits::<64>(&cs, pamt)?;
        let _ = enforce_range_bits::<64>(&cs, exp)?;

        // Chain of pair hashes starting from the constant DOMAIN_BINDING.
        let tag = fr_to_ark(DOMAIN_BINDING);
        let mut bh = alloc_witness(&cs, Some(tag))?;
        enforce_zero(&cs, lc_add_const(bh.lc(), -tag))?;
        for field in [rpk, fee, pamt, past, recp, exp, ish] {
            bh = poseidon_sponge_r1cs(&cs, DOMAIN_MERKLE, &[bh, field], rcs, mds)?;
        }
        enforce_eq(&cs, bh, pub_binding)?;

        // public_inflow = is_shield * public_delta_amount
        let inflow = mul_vars(&cs, ish, pamt)?;
        // public_outflow = (1 - is_shield) * public_delta_amount = public_delta_amount - inflow
        let outflow_val = match (pamt.val, inflow.val) {
            (Some(p), Some(i)) => Some(p - i),
            _ => None,
        };
        let outflow = alloc_witness(&cs, outflow_val)?;
        let mut inf_plus_out = inflow.lc();
        inf_plus_out.0.push((ArkFr::one(), outflow.v));
        enforce_zero(&cs, lc_sub(inf_plus_out, pamt.lc()))?;

        // 5. Constant-shape multi-asset conservation across all candidate asset IDs.
        let mut candidates: Vec<Var> = Vec::with_capacity(N_IN + N_OUT + 1);
        for &(a, _) in &in_asset_amts {
            candidates.push(a);
        }
        for &(a, _) in &out_asset_amts {
            candidates.push(a);
        }
        candidates.push(past);

        let pub_out_val = match (outflow.val, fee.val) {
            (Some(o), Some(f)) => Some(o + f),
            _ => None,
        };
        let pub_out_tot = alloc_witness(&cs, pub_out_val)?;
        let mut of_fee = outflow.lc();
        of_fee.0.push((ArkFr::one(), fee.v));
        enforce_zero(&cs, lc_sub(pub_out_tot.lc(), of_fee))?;

        for cand in candidates {
            let mut sum_in = LinearCombination::new();
            let mut sum_out = LinearCombination::new();
            for &(a, amt) in &in_asset_amts {
                let eq = is_equal(&cs, a, cand)?;
                let term = mul_vars(&cs, amt, eq)?;
                sum_in.0.push((ArkFr::one(), term.v));
            }
            for &(a, amt) in &out_asset_amts {
                let eq = is_equal(&cs, a, cand)?;
                let term = mul_vars(&cs, amt, eq)?;
                sum_out.0.push((ArkFr::one(), term.v));
            }
            let eq_pub = is_equal(&cs, past, cand)?;
            let pub_in_term = mul_vars(&cs, inflow, eq_pub)?;
            let pub_out_term = mul_vars(&cs, pub_out_tot, eq_pub)?;
            sum_in.0.push((ArkFr::one(), pub_in_term.v));
            sum_out.0.push((ArkFr::one(), pub_out_term.v));
            enforce_zero(&cs, lc_sub(sum_in, sum_out))?;
        }

        Ok(())
    }
}

/// Generate a real BN254 Groth16 proof encoded in EIP-197 Solana `alt_bn128` format.
pub fn prove_groth16<R: CryptoRng + RngCore, const N_IN: usize, const N_OUT: usize>(
    rng: &mut R,
    pk: &ProvingKey<Bn254>,
    pub_in: &PublicInputs<N_IN, N_OUT>,
    wit: &TransitionWitness<N_IN, N_OUT>,
) -> Result<Groth16ProofBytes, RingError> {
    let circuit = AnonRingCircuit::from_witness(pub_in, wit);
    let proof =
        Groth16::<Bn254>::prove(pk, circuit, rng).map_err(|_| RingError::InvalidGroth16Proof)?;
    Ok(proof_to_bytes(&proof))
}

/// Helper to build the exact canonical 11-element public input vector for `(4, 4)`.
pub fn public_inputs_be_4x4(pub_in: &PublicInputs<DEFAULT_N_IN, DEFAULT_N_OUT>) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(3 + DEFAULT_N_IN + DEFAULT_N_OUT);
    out.push(pub_in.merkle_root.to_be_bytes());
    out.push(pub_in.ring_program_id.to_be_bytes());
    out.push(pub_in.tx_binding_hash.to_be_bytes());
    for nf in &pub_in.nullifiers {
        out.push(nf.to_be_bytes());
    }
    for cm in &pub_in.out_commitments {
        out.push(cm.to_be_bytes());
    }
    out
}
