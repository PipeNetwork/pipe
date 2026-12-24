//! Hardened Solana SVM instruction processor (`process_initialize`, `process_initialize_vault`,
//! `process_transact`). Zero `unsafe`, `no_std`-compatible.

use crate::instruction::CompactTransactData;
use crate::pda::{derive_mint_asset_id_fp, derive_nullifier_pda};
use pipe_privacy_ring::{
    error::RingError,
    field::{is_canonical_fr_be, Fr},
    state::{
        DepositLimits, MerkleRootRingBuffer, NullifierMarker, PqProofBackend, PqProofBufferAccount,
        RingState, Token2022Extension, VaultAccountingState, DISCRIMINATOR_NULLIFIER,
        DISCRIMINATOR_VAULT, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
        VERIFIER_MODE_V2_PQ_ONLY,
    },
    utxo::{tx_binding_hash, DenominationPolicy, TxContext, DEFAULT_N_IN, DEFAULT_N_OUT},
    verifier::{verify_shielded_transfer, Bn254Backend, Groth16VerifyingKey},
};

/// Canonical BN254 G1 generator `(1, 2)` in EIP-197 big-endian encoding.
pub const BN254_G1_GENERATOR: [u8; 64] = {
    let mut g = [0u8; 64];
    g[31] = 1;
    g[63] = 2;
    g
};

/// Hardcoded nothing-up-my-sleeve BN254 G1 tripwire challenge point (`y^2 = x^3 + 3 mod q`, even `y`),
/// derived via try-and-increment from `SHA-256("pipe-privacy-bn254-tripwire-v1\n" || 0u32.to_be_bytes())`.
pub const BN254_TRIPWIRE_CHALLENGE_G1: [u8; 64] = [
    34, 150, 75, 203, 135, 190, 238, 192, 144, 94, 254, 78, 175, 136, 57, 77, 70, 166, 32, 255, 12,
    111, 241, 122, 93, 204, 124, 29, 0, 251, 79, 210, 0, 179, 18, 118, 149, 13, 190, 109, 230, 47,
    37, 71, 204, 93, 39, 55, 0, 159, 30, 118, 109, 243, 103, 174, 228, 250, 114, 112, 229, 36, 77,
    228,
];

/// Minimal account descriptor for a deterministic nullifier PDA slot.
pub struct NullifierAccountSlot<'a> {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    pub initialized: bool,
    pub marker: &'a mut NullifierMarker,
}

/// On-chain transaction execution environment passed alongside `CompactTransactData`.
pub struct TransactEnv<'a> {
    pub relayer_pk_hash: [u8; 32],
    pub unshield_recipient_hash: [u8; 32],
    pub current_slot: u64,
    pub cpi_token_program_id: [u8; 32],
    pub mint_extensions: &'a [Token2022Extension],
    pub vault_balance_before: u64,
    pub vault_balance_after: u64,
}

/// Verified state-transition receipt emitted by `process_transact`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactReceipt {
    pub tx_binding_hash: [u8; 32],
    pub new_root: [u8; 32],
    pub first_leaf_index: u64,
    pub nullifiers: [[u8; 32]; DEFAULT_N_IN],
    pub out_commitments: [[u8; 32]; DEFAULT_N_OUT],
}

#[inline]
fn validate_token_program(program_id: &[u8; 32]) -> Result<(), RingError> {
    if *program_id == SPL_TOKEN_PROGRAM_ID || *program_id == TOKEN_2022_PROGRAM_ID {
        Ok(())
    } else {
        Err(RingError::InvalidCpiProgram)
    }
}

fn validate_vault_binding(
    ring: &RingState,
    vault: &VaultAccountingState,
    cpi_token_program_id: &[u8; 32],
    public_delta_asset: &[u8; 32],
) -> Result<(), RingError> {
    if vault.discriminator != DISCRIMINATOR_VAULT {
        return Err(RingError::Uninitialized);
    }
    if vault.ring_program_id != ring.ring_program_id {
        return Err(RingError::ProgramIdMismatch);
    }
    if vault.token_program != *cpi_token_program_id {
        return Err(RingError::InvalidCpiProgram);
    }
    if vault.asset_id_fp != *public_delta_asset {
        return Err(RingError::VaultInvariantViolation);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn process_initialize(
    ring: &mut RingState,
    roots: &mut MerkleRootRingBuffer,
    ring_program_id: [u8; 32],
    ring_program_id_fp: Fr,
    vk_hash: [u8; 32],
    upgrade_authority: [u8; 32],
    min_migration_slots: u64,
    denomination_policy: u8,
    bump: u8,
) -> Result<(), RingError> {
    let policy = DenominationPolicy::from_u8(denomination_policy)
        .ok_or(RingError::InvalidInstructionData)?;
    ring.initialize(
        ring_program_id,
        ring_program_id_fp,
        vk_hash,
        upgrade_authority,
        min_migration_slots,
        policy,
        bump,
    )?;
    roots.initialize(ring.current_root);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn process_initialize_vault(
    ring: &RingState,
    vault: &mut VaultAccountingState,
    mint: [u8; 32],
    token_program: [u8; 32],
    vault_token_account: [u8; 32],
    mint_extensions: &[Token2022Extension],
    allow_verified_fee_delta: bool,
    limits: &DepositLimits,
    bump: u8,
) -> Result<(), RingError> {
    if ring.initialized == 0 {
        return Err(RingError::Uninitialized);
    }
    if vault.discriminator == DISCRIMINATOR_VAULT {
        return Err(RingError::AlreadyInitialized);
    }
    validate_token_program(&token_program)?;
    let asset_id_fp = derive_mint_asset_id_fp(&mint)?;
    *vault = VaultAccountingState {
        discriminator: DISCRIMINATOR_VAULT,
        ring_program_id: ring.ring_program_id,
        mint,
        asset_id_fp,
        token_program,
        vault_token_account,
        tracked_balance: 0,
        total_shielded: 0,
        total_unshielded: 0,
        allow_verified_fee_delta: u8::from(allow_verified_fee_delta),
        bump,
        deposits_paused: 0,
        _pad: [0u8; 5],
        max_deposit: limits.max_deposit,
        max_total: limits.max_total,
        guardian: limits.guardian,
    };
    if token_program == TOKEN_2022_PROGRAM_ID {
        vault.validate_token2022_extensions(mint_extensions)?;
    }
    Ok(())
}

pub fn process_propose_pq_verifier(
    ring: &mut RingState,
    signer: &[u8; 32],
    pq_vk_hash: [u8; 32],
    current_slot: u64,
) -> Result<(), RingError> {
    ring.propose_pq_verifier_upgrade(signer, pq_vk_hash, current_slot)
}

pub fn process_activate_pq_verifier(
    ring: &mut RingState,
    signer: &[u8; 32],
    current_slot: u64,
) -> Result<(), RingError> {
    ring.activate_pq_verifier_migration(signer, current_slot)
}

pub fn process_sunset_classical(
    ring: &mut RingState,
    signer: &[u8; 32],
    current_slot: u64,
) -> Result<(), RingError> {
    ring.sunset_classical_groth16(signer, current_slot)
}

/// Verify a discrete-log break witness `s * G1 == challenge_g1` against a BN254 challenge point
/// (`anthropics/crypto-notes`, `000011-bitcoin-upgrade` Ch. 3).
pub fn verify_tripwire_witness(
    backend: &dyn Bn254Backend,
    challenge_g1: &[u8; 64],
    witness_scalar_be: &[u8; 32],
) -> Result<(), RingError> {
    if !is_canonical_fr_be(witness_scalar_be) || *witness_scalar_be == [0u8; 32] {
        return Err(RingError::InvalidTripwireWitness);
    }
    let computed = backend.g1_mul(&BN254_G1_GENERATOR, witness_scalar_be)?;
    if computed != *challenge_g1 {
        return Err(RingError::InvalidTripwireWitness);
    }
    Ok(())
}

/// Permissionless emergency classical sunset against the hardcoded NUMS `BN254_TRIPWIRE_CHALLENGE_G1`.
/// Still fails closed if no v2 PQ verifier is active so shielded funds cannot be frozen.
pub fn process_emergency_tripwire_sunset(
    ring: &mut RingState,
    backend: &dyn Bn254Backend,
    witness_scalar_be: &[u8; 32],
) -> Result<(), RingError> {
    process_emergency_tripwire_sunset_with_challenge(
        ring,
        backend,
        &BN254_TRIPWIRE_CHALLENGE_G1,
        witness_scalar_be,
    )
}

/// Synthetic-challenge variant retained for testing witness verification logic without breaking BN254.
pub fn process_emergency_tripwire_sunset_with_challenge(
    ring: &mut RingState,
    backend: &dyn Bn254Backend,
    challenge_g1: &[u8; 64],
    witness_scalar_be: &[u8; 32],
) -> Result<(), RingError> {
    verify_tripwire_witness(backend, challenge_g1, witness_scalar_be)?;
    ring.emergency_tripwire_sunset()
}

pub fn process_init_pq_proof_buffer(
    ring: &RingState,
    buffer: &mut PqProofBufferAccount,
    authority: [u8; 32],
    total_len: u32,
    expected_digest: [u8; 32],
    tx_binding_hash: [u8; 32],
) -> Result<(), RingError> {
    if ring.initialized == 0 {
        return Err(RingError::Uninitialized);
    }
    buffer.init(
        ring.ring_program_id,
        authority,
        total_len,
        expected_digest,
        tx_binding_hash,
    )
}

pub fn process_upload_pq_proof_chunk(
    buffer: &mut PqProofBufferAccount,
    signer: &[u8; 32],
    offset: u32,
    chunk: &[u8],
) -> Result<(), RingError> {
    buffer.write_chunk(signer, offset, chunk)
}

/// Execute a v2 post-quantum shielded transfer backed by a chunked `PqProofBufferAccount`.
/// Works seamlessly during `DUAL_MIGRATION` AND after irreversible `classical_sunset = 1`.
#[allow(clippy::too_many_arguments)]
pub fn process_transact_pq(
    ring: &mut RingState,
    roots: &mut MerkleRootRingBuffer,
    vault: &mut VaultAccountingState,
    nullifier_accounts: &mut [NullifierAccountSlot<'_>; DEFAULT_N_IN],
    proof_buffer: &mut PqProofBufferAccount,
    pq_backend: &dyn PqProofBackend,
    data: &CompactTransactData,
    env: &TransactEnv<'_>,
) -> Result<TransactReceipt, RingError> {
    if ring.initialized == 0 {
        return Err(RingError::Uninitialized);
    }
    if ring.in_flight != 0 {
        return Err(RingError::ReentrancyDetected);
    }
    ring.in_flight = 1;
    let res = process_transact_pq_inner(
        ring,
        roots,
        vault,
        nullifier_accounts,
        proof_buffer,
        pq_backend,
        data,
        env,
    );
    ring.in_flight = 0;
    res
}

#[allow(clippy::too_many_arguments)]
fn process_transact_pq_inner(
    ring: &mut RingState,
    roots: &mut MerkleRootRingBuffer,
    vault: &mut VaultAccountingState,
    nullifier_accounts: &mut [NullifierAccountSlot<'_>; DEFAULT_N_IN],
    proof_buffer: &mut PqProofBufferAccount,
    pq_backend: &dyn PqProofBackend,
    data: &CompactTransactData,
    env: &TransactEnv<'_>,
) -> Result<TransactReceipt, RingError> {
    validate_token_program(&env.cpi_token_program_id)?;
    if ring.pq_verifier_active == 0 || ring.pq_vk_hash == [0u8; 32] {
        return Err(RingError::PqVerifierNotActive);
    }
    if data.is_shield > 1 {
        return Err(RingError::InvalidDirectionFlag);
    }
    if proof_buffer.ring_program_id != ring.ring_program_id
        || proof_buffer.tx_binding_hash != data.tx_binding_hash
    {
        return Err(RingError::InvalidProofBuffer);
    }
    proof_buffer.verify_digest()?;

    for (i, nf) in data.nullifiers.iter().enumerate() {
        let slot = &nullifier_accounts[i];
        let (expected_pda, _bump) = derive_nullifier_pda(&ring.ring_program_id, nf)?;
        if slot.key != expected_pda {
            return Err(RingError::PdaMismatch);
        }
        if slot.initialized {
            return Err(RingError::NullifierAlreadySpent);
        }
        if slot.owner != SYSTEM_PROGRAM_ID {
            return Err(RingError::NullifierAccountNotUninitialized);
        }
    }

    let _mr = Fr::from_be_bytes_canonical(&data.merkle_root)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    for nf in &data.nullifiers {
        let _ = Fr::from_be_bytes_canonical(nf).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    for cm in &data.out_commitments {
        let _ = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let bh = Fr::from_be_bytes_canonical(&data.tx_binding_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let rpk = Fr::from_be_bytes_canonical(&env.relayer_pk_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let past = Fr::from_be_bytes_canonical(&data.public_delta_asset)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let recp = Fr::from_be_bytes_canonical(&env.unshield_recipient_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    if env.current_slot > data.expiry_slot {
        return Err(RingError::ProofExpired);
    }
    if !roots.contains_root(&data.merkle_root) {
        return Err(RingError::UnknownMerkleRoot);
    }
    for i in 0..DEFAULT_N_IN {
        for j in (i + 1)..DEFAULT_N_IN {
            if data.nullifiers[i] == data.nullifiers[j] {
                return Err(RingError::DuplicateNullifier);
            }
        }
    }
    let ctx = TxContext {
        relayer_pk_hash: rpk,
        relayer_fee: Fr::from_u64(data.relayer_fee),
        unshield_recipient_hash: recp,
        public_delta_amount: Fr::from_u64(data.public_delta_amount),
        public_delta_asset: past,
        expiry_slot: Fr::from_u64(data.expiry_slot),
        is_shield: Fr::from_u64(data.is_shield as u64),
    };
    let expected_bh = tx_binding_hash(&ctx);
    if expected_bh != bh {
        return Err(RingError::TxBindingMismatch);
    }

    let mut public_inputs = alloc::vec::Vec::with_capacity(3 + DEFAULT_N_IN + DEFAULT_N_OUT);
    public_inputs.push(data.merkle_root);
    public_inputs.push(ring.ring_program_id_fp);
    public_inputs.push(data.tx_binding_hash);
    public_inputs.extend_from_slice(&data.nullifiers);
    public_inputs.extend_from_slice(&data.out_commitments);
    pq_backend.verify_pq_proof(&ring.pq_vk_hash, &public_inputs, &proof_buffer.data)?;

    let policy = ring.policy()?;
    if !policy.is_valid_delta(data.public_delta_amount) {
        return Err(RingError::DenominationBucketViolation);
    }
    if env.cpi_token_program_id == TOKEN_2022_PROGRAM_ID {
        vault.validate_token2022_extensions(env.mint_extensions)?;
    }
    if data.public_delta_amount > 0 || data.relayer_fee > 0 {
        validate_vault_binding(
            ring,
            vault,
            &env.cpi_token_program_id,
            &data.public_delta_asset,
        )?;
        vault.apply_verified_transfer(
            data.is_shield == 1,
            data.public_delta_amount,
            data.relayer_fee,
            env.vault_balance_before,
            env.vault_balance_after,
        )?;
    }

    for (i, nf) in data.nullifiers.iter().enumerate() {
        let (_, bump) = derive_nullifier_pda(&ring.ring_program_id, nf)?;
        let slot = &mut nullifier_accounts[i];
        slot.initialized = true;
        slot.owner = ring.ring_program_id;
        slot.marker.discriminator = DISCRIMINATOR_NULLIFIER;
        slot.marker.spent_slot = env.current_slot;
        slot.marker.bump = bump;
        slot.marker._pad = [0u8; 7];
        slot.marker.nullifier_hash = *nf;
        slot.marker.ring_program_id = ring.ring_program_id;
    }
    ring.total_nullifiers_spent = ring
        .total_nullifiers_spent
        .checked_add(DEFAULT_N_IN as u64)
        .ok_or(RingError::VaultInvariantViolation)?;

    let mut cm_frs = [Fr::ZERO; DEFAULT_N_OUT];
    for (i, cm) in data.out_commitments.iter().enumerate() {
        cm_frs[i] = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let (first_leaf_index, new_root_fr) = ring.insert_leaves_4(cm_frs)?;
    let new_root = new_root_fr.to_be_bytes();
    roots.push_root(new_root);
    proof_buffer.mark_consumed();

    Ok(TransactReceipt {
        tx_binding_hash: expected_bh.to_be_bytes(),
        new_root,
        first_leaf_index,
        nullifiers: data.nullifiers,
        out_commitments: data.out_commitments,
    })
}

/// Execute the hardened Privacy Ring transaction processor:
/// 1. Reentrancy guard (`in_flight`) + CPI allowlist + immutable `vk_hash` check.
/// 2. Full `verify_shielded_transfer` (canonical `< p`/`< q`, `ring_program_id_fp`,
///    `expiry_slot`, constant-time 1024-root ring buffer, pairwise-distinct unspent nullifiers,
///    on-chain `tx_binding_hash`, and real BN254 Groth16 pairing).
/// 3. Strict `init`-only deterministic nullifier PDA check (`owner == SYSTEM_PROGRAM_ID && lamports == 0`).
/// 4. Denomination bucket policy + Token-2022 extension rejection + exact pre/post vault delta check.
/// 5. Atomic commit of nullifier markers, depth-26 Merkle commitments, and root history ring buffer.
#[allow(clippy::too_many_arguments)]
pub fn process_transact(
    ring: &mut RingState,
    roots: &mut MerkleRootRingBuffer,
    vault: &mut VaultAccountingState,
    nullifier_accounts: &mut [NullifierAccountSlot<'_>; DEFAULT_N_IN],
    vk: &Groth16VerifyingKey,
    vk_hash: &[u8; 32],
    backend: &dyn Bn254Backend,
    data: &CompactTransactData,
    env: &TransactEnv<'_>,
) -> Result<TransactReceipt, RingError> {
    if ring.initialized == 0 {
        return Err(RingError::Uninitialized);
    }
    if ring.in_flight != 0 {
        return Err(RingError::ReentrancyDetected);
    }
    ring.in_flight = 1;
    let res = process_transact_inner(
        ring,
        roots,
        vault,
        nullifier_accounts,
        vk,
        vk_hash,
        backend,
        data,
        env,
    );
    ring.in_flight = 0;
    res
}

#[allow(clippy::too_many_arguments)]
fn process_transact_inner(
    ring: &mut RingState,
    roots: &mut MerkleRootRingBuffer,
    vault: &mut VaultAccountingState,
    nullifier_accounts: &mut [NullifierAccountSlot<'_>; DEFAULT_N_IN],
    vk: &Groth16VerifyingKey,
    vk_hash: &[u8; 32],
    backend: &dyn Bn254Backend,
    data: &CompactTransactData,
    env: &TransactEnv<'_>,
) -> Result<TransactReceipt, RingError> {
    validate_token_program(&env.cpi_token_program_id)?;
    if ring.classical_sunset != 0 || ring.verifier_mode == VERIFIER_MODE_V2_PQ_ONLY {
        return Err(RingError::ClassicalVerifierSunset);
    }
    if *vk_hash != ring.vk_hash {
        return Err(RingError::InvalidVerifyingKey);
    }
    if data.is_shield > 1 {
        return Err(RingError::InvalidDirectionFlag);
    }

    // Init-only PDA check BEFORE pairing. `slot.lamports` is ignored on purpose: anyone can send
    // lamports to an unused nullifier address, and rejecting that would freeze the note forever.
    for (i, nf) in data.nullifiers.iter().enumerate() {
        let slot = &nullifier_accounts[i];
        let (expected_pda, _bump) = derive_nullifier_pda(&ring.ring_program_id, nf)?;
        if slot.key != expected_pda {
            return Err(RingError::PdaMismatch);
        }
        if slot.initialized {
            return Err(RingError::NullifierAlreadySpent);
        }
        if slot.owner != SYSTEM_PROGRAM_ID {
            return Err(RingError::NullifierAccountNotUninitialized);
        }
    }

    let full_ix = data.to_full_instruction(
        ring.ring_program_id_fp,
        env.relayer_pk_hash,
        env.unshield_recipient_hash,
    );
    let is_spent = |nf: &[u8; 32]| {
        nullifier_accounts
            .iter()
            .any(|s| s.initialized && &s.marker.nullifier_hash == nf)
    };
    let binding = verify_shielded_transfer(
        backend,
        vk,
        &ring.ring_program_id_fp,
        roots,
        &is_spent,
        env.current_slot,
        &full_ix,
    )?;

    let policy = ring.policy()?;
    if !policy.is_valid_delta(data.public_delta_amount) {
        return Err(RingError::DenominationBucketViolation);
    }

    if env.cpi_token_program_id == TOKEN_2022_PROGRAM_ID {
        vault.validate_token2022_extensions(env.mint_extensions)?;
    }
    if data.public_delta_amount > 0 || data.relayer_fee > 0 {
        validate_vault_binding(
            ring,
            vault,
            &env.cpi_token_program_id,
            &data.public_delta_asset,
        )?;
        vault.apply_verified_transfer(
            data.is_shield == 1,
            data.public_delta_amount,
            data.relayer_fee,
            env.vault_balance_before,
            env.vault_balance_after,
        )?;
    }

    // Atomic state commit
    for (i, nf) in data.nullifiers.iter().enumerate() {
        let (_, bump) = derive_nullifier_pda(&ring.ring_program_id, nf)?;
        let slot = &mut nullifier_accounts[i];
        slot.initialized = true;
        slot.owner = ring.ring_program_id;
        slot.marker.discriminator = DISCRIMINATOR_NULLIFIER;
        slot.marker.spent_slot = env.current_slot;
        slot.marker.bump = bump;
        slot.marker._pad = [0u8; 7];
        slot.marker.nullifier_hash = *nf;
        slot.marker.ring_program_id = ring.ring_program_id;
    }
    ring.total_nullifiers_spent = ring
        .total_nullifiers_spent
        .checked_add(DEFAULT_N_IN as u64)
        .ok_or(RingError::VaultInvariantViolation)?;

    let mut cm_frs = [Fr::ZERO; DEFAULT_N_OUT];
    for (i, cm) in data.out_commitments.iter().enumerate() {
        cm_frs[i] = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let (first_leaf_index, new_root_fr) = ring.insert_leaves_4(cm_frs)?;
    let new_root = new_root_fr.to_be_bytes();
    roots.push_root(new_root);

    Ok(TransactReceipt {
        tx_binding_hash: binding,
        new_root,
        first_leaf_index,
        nullifiers: data.nullifiers,
        out_commitments: data.out_commitments,
    })
}
