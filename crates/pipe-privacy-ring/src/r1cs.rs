//! Constant-shape R1CS constraint checker mirroring Lean 4 `AnonRing.Circuit` & `AnonRing.Theorems`.
//!
//! Used by the client-side prover to verify every single gate (booleanity, 64-bit & 26-bit
//! bit-decompositions, domain-separated Poseidon hashes, 26-level conditional Merkle path,
//! real/dummy nullifier domain separation, anti-malleability `tx_binding_hash`, and overflow-free
//! multi-asset conservation) *before* generating a Groth16 proof.

use crate::field::Fr;
use crate::utxo::{
    compute_nullifier, merkle_root_from_index, owner_pk_hash_diversified, tx_binding_hash,
    utxo_hash, PublicInputs, TransitionWitness, MAX_N_IN, MAX_N_OUT, MERKLE_DEPTH,
};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Exact reason a witness failed R1CS constraint satisfaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstraintViolation {
    NonBooleanDummyFlag(usize),
    NonZeroDummyAmount(usize),
    AmountOutOfRange64 { is_input: bool, index: usize },
    LeafIndexOutOfRange26(usize),
    ProgramIdMismatch { is_input: bool, index: usize },
    OwnerPkHashMismatch(usize),
    InvalidMerkleInclusion(usize),
    NullifierMismatch(usize),
    OutputCommitmentMismatch(usize),
    InvalidIsShieldFlag,
    FeeOutOfRange64,
    PublicDeltaOutOfRange64,
    ExpirySlotOutOfRange64,
    TxBindingHashMismatch,
    FanInOutExceedsOverflowBound,
    AssetConservationMismatch([u8; 32]),
}

/// Verify the 64-bit bit-decomposition range check gadget exactly as in `AnonRing.Field.RangeCheck64`.
pub fn check_range_64(val: Fr) -> bool {
    let mut recon = Fr::ZERO;
    let mut pow2 = Fr::ONE;
    for i in 0..64 {
        let b = if val.bit(i) { Fr::ONE } else { Fr::ZERO };
        // Boolean constraint: b * (b - 1) == 0
        if b * (b - Fr::ONE) != Fr::ZERO {
            return false;
        }
        recon = recon + b * pow2;
        pow2 = pow2 + pow2;
    }
    recon == val
}

/// Verify the 26-bit bit-decomposition range check gadget for Merkle leaf indices (`D = 26`).
pub fn check_range_26(val: Fr) -> bool {
    let mut recon = Fr::ZERO;
    let mut pow2 = Fr::ONE;
    for i in 0..MERKLE_DEPTH {
        let b = if val.bit(i) { Fr::ONE } else { Fr::ZERO };
        if b * (b - Fr::ONE) != Fr::ZERO {
            return false;
        }
        recon = recon + b * pow2;
        pow2 = pow2 + pow2;
    }
    recon == val
}

/// Verify every constraint of the constant-shape `(N_IN, N_OUT)` circuit against `(pub_in, wit)`.
pub fn verify_r1cs_witness<const N_IN: usize, const N_OUT: usize>(
    pub_in: &PublicInputs<N_IN, N_OUT>,
    wit: &TransitionWitness<N_IN, N_OUT>,
) -> Result<(), ConstraintViolation> {
    if N_IN > MAX_N_IN || N_OUT > MAX_N_OUT {
        return Err(ConstraintViolation::FanInOutExceedsOverflowBound);
    }

    // Track multi-asset balances over all distinct assets in Fr (exact equality also verified in u128).
    let mut in_totals: BTreeMap<[u8; 32], (Fr, u128)> = BTreeMap::new();
    let mut out_totals: BTreeMap<[u8; 32], (Fr, u128)> = BTreeMap::new();

    // Input slot constraints (constant shape for real & dummy notes)
    for (i, inp) in wit.inputs.iter().enumerate() {
        // is_dummy * (is_dummy - 1) == 0
        if inp.is_dummy * (inp.is_dummy - Fr::ONE) != Fr::ZERO {
            return Err(ConstraintViolation::NonBooleanDummyFlag(i));
        }
        // is_dummy * amount == 0
        if inp.is_dummy * inp.utxo.amount != Fr::ZERO {
            return Err(ConstraintViolation::NonZeroDummyAmount(i));
        }
        // 64-bit range check on amount
        if !check_range_64(inp.utxo.amount) {
            return Err(ConstraintViolation::AmountOutOfRange64 {
                is_input: true,
                index: i,
            });
        }
        // 26-bit range check on leaf_index
        if !check_range_26(inp.leaf_index) {
            return Err(ConstraintViolation::LeafIndexOutOfRange26(i));
        }
        // Ring program ID binding
        if inp.utxo.ring_program_id != pub_in.ring_program_id {
            return Err(ConstraintViolation::ProgramIdMismatch {
                is_input: true,
                index: i,
            });
        }
        // Ownership constraint: owner_pk_hash == Poseidon(DOMAIN_OWNER_PK, [nullifier_sk, owner_diversifier])
        if inp.utxo.owner_pk_hash
            != owner_pk_hash_diversified(inp.nullifier_sk, inp.owner_diversifier)
        {
            return Err(ConstraintViolation::OwnerPkHashMismatch(i));
        }
        let u_hash = utxo_hash(&inp.utxo);
        // Conditional Merkle inclusion gated by (1 - is_dummy) * (root - pub_root) == 0
        let computed_root = merkle_root_from_index(
            u_hash,
            inp.leaf_index.to_u64_checked().unwrap_or(u64::MAX),
            &inp.path,
        );
        if (Fr::ONE - inp.is_dummy) * (computed_root - pub_in.merkle_root) != Fr::ZERO {
            return Err(ConstraintViolation::InvalidMerkleInclusion(i));
        }
        // Constant-shape domain-separated nullifier (2 for real, 5 for dummy)
        let nf = compute_nullifier(inp.is_dummy, inp.nullifier_sk, u_hash, inp.leaf_index);
        if nf != pub_in.nullifiers[i] {
            return Err(ConstraintViolation::NullifierMismatch(i));
        }
        let key = inp.utxo.asset.to_be_bytes();
        let entry = in_totals.entry(key).or_insert((Fr::ZERO, 0));
        entry.0 = entry.0 + inp.utxo.amount;
        entry.1 += inp.utxo.amount.to_u64_checked().unwrap() as u128;
    }

    // Output slot constraints
    for (j, out) in wit.outputs.iter().enumerate() {
        if !check_range_64(out.amount) {
            return Err(ConstraintViolation::AmountOutOfRange64 {
                is_input: false,
                index: j,
            });
        }
        if out.ring_program_id != pub_in.ring_program_id {
            return Err(ConstraintViolation::ProgramIdMismatch {
                is_input: false,
                index: j,
            });
        }
        if utxo_hash(out) != pub_in.out_commitments[j] {
            return Err(ConstraintViolation::OutputCommitmentMismatch(j));
        }
        let key = out.asset.to_be_bytes();
        let entry = out_totals.entry(key).or_insert((Fr::ZERO, 0));
        entry.0 = entry.0 + out.amount;
        entry.1 += out.amount.to_u64_checked().unwrap() as u128;
    }

    // TxContext constraints
    let ctx = &wit.tx_ctx;
    if ctx.is_shield * (ctx.is_shield - Fr::ONE) != Fr::ZERO {
        return Err(ConstraintViolation::InvalidIsShieldFlag);
    }
    if !check_range_64(ctx.relayer_fee) {
        return Err(ConstraintViolation::FeeOutOfRange64);
    }
    if !check_range_64(ctx.public_delta_amount) {
        return Err(ConstraintViolation::PublicDeltaOutOfRange64);
    }
    if !check_range_64(ctx.expiry_slot) {
        return Err(ConstraintViolation::ExpirySlotOutOfRange64);
    }
    if tx_binding_hash(ctx) != pub_in.tx_binding_hash {
        return Err(ConstraintViolation::TxBindingHashMismatch);
    }

    // Add public inflow/outflow/fee to tracked asset totals
    let delta_key = ctx.public_delta_asset.to_be_bytes();
    let inflow = ctx.public_inflow();
    let outflow = ctx.public_outflow();
    {
        let entry = in_totals.entry(delta_key).or_insert((Fr::ZERO, 0));
        entry.0 = entry.0 + inflow;
        entry.1 += inflow.to_u64_checked().unwrap() as u128;
    }
    {
        let entry = out_totals.entry(delta_key).or_insert((Fr::ZERO, 0));
        entry.0 = entry.0 + outflow + ctx.relayer_fee;
        entry.1 += (outflow.to_u64_checked().unwrap() as u128)
            + (ctx.relayer_fee.to_u64_checked().unwrap() as u128);
    }

    // Multi-asset conservation check in both Fr and exact natural numbers (u128)
    let mut keys: Vec<[u8; 32]> = in_totals.keys().copied().collect();
    for k in out_totals.keys() {
        if !in_totals.contains_key(k) {
            keys.push(*k);
        }
    }
    for k in keys {
        let lhs = in_totals.get(&k).copied().unwrap_or((Fr::ZERO, 0));
        let rhs = out_totals.get(&k).copied().unwrap_or((Fr::ZERO, 0));
        if lhs.0 != rhs.0 || lhs.1 != rhs.1 {
            return Err(ConstraintViolation::AssetConservationMismatch(k));
        }
    }

    Ok(())
}
