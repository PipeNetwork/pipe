//! Zero-`unsafe`, host-testable Solana SBF instruction dispatcher bridging wire instructions
//! to hardened `processor::*` handlers with explicit signer & account privilege checks.

use crate::instruction::PrivacyProgramInstruction;
use crate::processor::{
    process_activate_pq_verifier, process_emergency_tripwire_sunset, process_init_pq_proof_buffer,
    process_initialize, process_initialize_vault, process_propose_pq_verifier,
    process_sunset_classical, process_transact, process_transact_pq, process_upload_pq_proof_chunk,
    NullifierAccountSlot, TransactEnv, TransactReceipt,
};
use pipe_privacy_ring::{
    error::RingError,
    field::Fr,
    state::{
        MerkleRootRingBuffer, PqProofBackend, PqProofBufferAccount, RingState, VaultAccountingState,
    },
    utxo::DEFAULT_N_IN,
    verifier::{Bn254Backend, Groth16VerifyingKey},
};

/// Minimal signer/key header matching Solana `AccountInfo` privilege flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbfAccountMeta {
    pub key: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

/// Complete host/SBF dispatch context passed alongside decoded wire instruction bytes.
pub struct SbfDispatchContext<'a, 'b> {
    pub program_id: [u8; 32],
    pub program_id_fp: Fr,
    pub signer: SbfAccountMeta,
    pub ring: &'a mut RingState,
    pub roots: &'a mut MerkleRootRingBuffer,
    pub vault: &'a mut VaultAccountingState,
    pub vault_token_account: [u8; 32],
    pub pq_buffer: Option<&'a mut PqProofBufferAccount>,
    pub nullifier_accounts: Option<&'a mut [NullifierAccountSlot<'b>; DEFAULT_N_IN]>,
    pub vk: &'a Groth16VerifyingKey,
    pub vk_hash: &'a [u8; 32],
    pub bn254_backend: &'a dyn Bn254Backend,
    pub pq_backend: &'a dyn PqProofBackend,
    pub env: &'a TransactEnv<'b>,
    pub bump: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SbfDispatchOutcome {
    Ok,
    Transacted(alloc::boxed::Box<TransactReceipt>),
}

/// Build an SPL Token / Token-2022 `TransferChecked` instruction payload (`tag=12 || amount_le || decimals`).
pub fn build_spl_token_transfer_checked_ix(amount: u64, decimals: u8) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = 12;
    out[1..9].copy_from_slice(&amount.to_le_bytes());
    out[9] = decimals;
    out
}

/// Validate writable/signer account privilege invariants required before executing `Transact`.
pub fn verify_transact_account_privileges(
    signer: SbfAccountMeta,
    ring_writable: bool,
    roots_writable: bool,
    vault_writable: bool,
) -> Result<(), RingError> {
    if !signer.is_signer || !ring_writable || !roots_writable || !vault_writable {
        return Err(RingError::InvalidInstructionData);
    }
    Ok(())
}

/// Decode and dispatch a raw Solana instruction buffer with strict signer checks.
pub fn dispatch_sbf_instruction(
    ctx: &mut SbfDispatchContext<'_, '_>,
    ix_data: &[u8],
) -> Result<SbfDispatchOutcome, RingError> {
    let ix = PrivacyProgramInstruction::decode(ix_data)?;
    match ix {
        PrivacyProgramInstruction::Initialize {
            vk_hash,
            upgrade_authority,
            min_migration_slots,
            denomination_policy,
        } => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            process_initialize(
                ctx.ring,
                ctx.roots,
                ctx.program_id,
                ctx.program_id_fp,
                vk_hash,
                upgrade_authority,
                min_migration_slots,
                denomination_policy,
                ctx.bump,
            )?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::InitializeVault {
            mint,
            token_program,
            allow_verified_fee_delta,
            limits,
        } => {
            if !ctx.signer.is_signer || ctx.signer.key != ctx.ring.upgrade_authority {
                return Err(RingError::UnauthorizedAuthority);
            }
            process_initialize_vault(
                ctx.ring,
                ctx.vault,
                mint,
                token_program,
                ctx.vault_token_account,
                ctx.env.mint_extensions,
                allow_verified_fee_delta != 0,
                &limits,
                ctx.bump,
            )?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::PublishNotes => Ok(SbfDispatchOutcome::Ok),
        PrivacyProgramInstruction::SetDepositLimits(limits) => {
            if !ctx.signer.is_signer || ctx.signer.key != ctx.ring.upgrade_authority {
                return Err(RingError::UnauthorizedAuthority);
            }
            ctx.vault.set_deposit_limits(&limits);
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::SetDepositsPaused(paused) => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            ctx.vault
                .set_deposits_paused(&ctx.signer.key, &ctx.ring.upgrade_authority, paused)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::ProposeAuthority { new_authority } => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            ctx.ring.propose_authority(&ctx.signer.key, new_authority)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::AcceptAuthority => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            ctx.ring.accept_authority(&ctx.signer.key)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::ProposePqVerifier { pq_vk_hash } => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            process_propose_pq_verifier(
                ctx.ring,
                &ctx.signer.key,
                pq_vk_hash,
                ctx.env.current_slot,
            )?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::ActivatePqVerifier => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            process_activate_pq_verifier(ctx.ring, &ctx.signer.key, ctx.env.current_slot)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::SunsetClassical => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            process_sunset_classical(ctx.ring, &ctx.signer.key, ctx.env.current_slot)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::EmergencyTripwireSunset { witness_scalar_be } => {
            process_emergency_tripwire_sunset(ctx.ring, ctx.bn254_backend, &witness_scalar_be)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::InitPqProofBuffer {
            total_len,
            expected_digest,
            tx_binding_hash,
        } => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            let buf = ctx
                .pq_buffer
                .as_deref_mut()
                .ok_or(RingError::InvalidProofBuffer)?;
            process_init_pq_proof_buffer(
                ctx.ring,
                buf,
                ctx.signer.key,
                total_len,
                expected_digest,
                tx_binding_hash,
            )?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::UploadPqProofChunk { offset, chunk } => {
            if !ctx.signer.is_signer {
                return Err(RingError::UnauthorizedAuthority);
            }
            let buf = ctx
                .pq_buffer
                .as_deref_mut()
                .ok_or(RingError::InvalidProofBuffer)?;
            process_upload_pq_proof_chunk(buf, &ctx.signer.key, offset, &chunk)?;
            Ok(SbfDispatchOutcome::Ok)
        }
        PrivacyProgramInstruction::Transact(compact) => {
            let slots = ctx
                .nullifier_accounts
                .as_deref_mut()
                .ok_or(RingError::InvalidInstructionData)?;
            let receipt = process_transact(
                ctx.ring,
                ctx.roots,
                ctx.vault,
                slots,
                ctx.vk,
                ctx.vk_hash,
                ctx.bn254_backend,
                &compact,
                ctx.env,
            )?;
            Ok(SbfDispatchOutcome::Transacted(alloc::boxed::Box::new(
                receipt,
            )))
        }
        PrivacyProgramInstruction::TransactVault(vault_ix) => {
            let slots = ctx
                .nullifier_accounts
                .as_deref_mut()
                .ok_or(RingError::InvalidInstructionData)?;
            let rpk = Fr::from_be_bytes_canonical(&ctx.env.relayer_pk_hash)
                .ok_or(RingError::NonCanonicalFieldElement)?;
            let recp = Fr::from_be_bytes_canonical(&ctx.env.unshield_recipient_hash)
                .ok_or(RingError::NonCanonicalFieldElement)?;
            let past = Fr::from_be_bytes_canonical(&ctx.vault.asset_id_fp)
                .ok_or(RingError::NonCanonicalFieldElement)?;
            let tx_ctx = pipe_privacy_ring::utxo::TxContext {
                relayer_pk_hash: rpk,
                relayer_fee: Fr::from_u64(vault_ix.relayer_fee),
                unshield_recipient_hash: recp,
                public_delta_amount: Fr::from_u64(vault_ix.public_delta_amount),
                public_delta_asset: past,
                expiry_slot: Fr::from_u64(vault_ix.expiry_slot),
                is_shield: Fr::from_u64(vault_ix.is_shield as u64),
            };
            let bh = pipe_privacy_ring::utxo::tx_binding_hash(&tx_ctx).to_be_bytes();
            let compact = vault_ix.into_compact_transact(ctx.vault.asset_id_fp, bh);
            let receipt = process_transact(
                ctx.ring,
                ctx.roots,
                ctx.vault,
                slots,
                ctx.vk,
                ctx.vk_hash,
                ctx.bn254_backend,
                &compact,
                ctx.env,
            )?;
            Ok(SbfDispatchOutcome::Transacted(alloc::boxed::Box::new(
                receipt,
            )))
        }
        PrivacyProgramInstruction::UploadVkChunk { .. }
        | PrivacyProgramInstruction::ExpandRootBuffer => Err(RingError::InvalidInstructionData),
        PrivacyProgramInstruction::TransactPq(compact) => {
            let buf = ctx
                .pq_buffer
                .as_deref_mut()
                .ok_or(RingError::InvalidProofBuffer)?;
            let slots = ctx
                .nullifier_accounts
                .as_deref_mut()
                .ok_or(RingError::InvalidInstructionData)?;
            let receipt = process_transact_pq(
                ctx.ring,
                ctx.roots,
                ctx.vault,
                slots,
                buf,
                ctx.pq_backend,
                &compact,
                ctx.env,
            )?;
            Ok(SbfDispatchOutcome::Transacted(alloc::boxed::Box::new(
                receipt,
            )))
        }
    }
}
