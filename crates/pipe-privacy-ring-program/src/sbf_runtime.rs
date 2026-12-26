//! Live Solana SBF runtime entrypoint, C-ABI syscall bridge, Token-2022 TLV parser,
//! and zero-`unsafe` host ABI simulator (`HostSbfRuntime`).
//!
//! Host builds (`#[cfg(not(target_os = "solana"))]`) contain **zero `unsafe` code**.
//! Only the `#[cfg(target_os = "solana")]` syscall/entrypoint section uses `unsafe`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::instruction::{CompactTransactData, PrivacyProgramInstruction, UPGRADE_PATHS_ENABLED};
use crate::processor::process_initialize_vault;
#[cfg(not(target_os = "solana"))]
use crate::processor::{
    process_activate_pq_verifier, process_emergency_tripwire_sunset, process_init_pq_proof_buffer,
    process_propose_pq_verifier, process_sunset_classical, process_upload_pq_proof_chunk,
};
use crate::sbf_entry::build_spl_token_transfer_checked_ix;
#[cfg(not(target_os = "solana"))]
use pipe_privacy_ring::state::{PqProofBufferAccount, DISCRIMINATOR_PQ_PROOF_BUFFER};
use pipe_privacy_ring::{
    error::RingError,
    field::Fr,
    state::{
        DepositLimits, MerkleRootRingBuffer, NullifierMarker, PqProofBackend, RingState,
        Token2022Extension, VaultAccountingState, DISCRIMINATOR_NULLIFIER,
        DISCRIMINATOR_RING_STATE, DISCRIMINATOR_ROOT_BUFFER, DISCRIMINATOR_VAULT,
        RING_STATE_WITH_VK_ACCOUNT_LEN, SEED_NULLIFIER, SEED_RING_STATE, SEED_ROOT_BUFFER,
        SEED_VAULT, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
        VERIFIER_MODE_V2_PQ_ONLY,
    },
    utxo::{tx_binding_hash, DenominationPolicy, TxContext, DEFAULT_N_IN, DEFAULT_N_OUT},
    verifier::{verify_groth16_proof, Bn254Backend, Groth16VerifyingKey, VK_4X4_WIRE_BYTES},
};

/// Solana SBF ABI constants.
pub const SBF_NON_DUP_MARKER: u8 = 0xFF;
pub const SBF_MAX_PERMITTED_DATA_INCREASE: usize = 10_240;
pub const SBF_BPF_ALIGN_OF_U128: usize = 8;
/// `BPFLoaderUpgradeab1e11111111111111111111111`.
pub const BPF_LOADER_UPGRADEABLE_ID: [u8; 32] =
    pipe_privacy_ring::state::BPF_LOADER_UPGRADEABLE_PROGRAM_ID;
pub const SPL_TOKEN_ACCOUNT_MIN_LEN: usize = 165;
pub const SPL_MINT_MIN_LEN: usize = 82;
pub const SYSTEM_IX_CREATE_ACCOUNT: u32 = 0;
pub const SYSTEM_IX_ASSIGN: u32 = 1;
pub const SYSTEM_IX_TRANSFER: u32 = 2;
pub const SYSTEM_IX_ALLOCATE: u32 = 8;

/// Token-2022 base account size before the 1-byte `AccountType` tag and TLV extension array.
const TOKEN_2022_TLV_START: usize = 165;
const TOKEN_2022_ACCOUNT_TYPE_MINT: u8 = 1;
const TOKEN_2022_TLV_UNINITIALIZED: u16 = 0;
const TOKEN_2022_EXT_TRANSFER_FEE_CONFIG: u16 = 1;
const TOKEN_2022_EXT_CONFIDENTIAL_TRANSFER_MINT: u16 = 3;
const TOKEN_2022_EXT_DEFAULT_ACCOUNT_STATE: u16 = 6;
const TOKEN_2022_EXT_NON_TRANSFERABLE: u16 = 9;
const TOKEN_2022_EXT_INTEREST_BEARING_CONFIG: u16 = 10;
const TOKEN_2022_EXT_PERMANENT_DELEGATE: u16 = 12;
const TOKEN_2022_EXT_TRANSFER_HOOK: u16 = 14;
const TOKEN_2022_EXT_METADATA_POINTER: u16 = 18;
const TOKEN_2022_EXT_TOKEN_METADATA: u16 = 19;
const TOKEN_2022_EXT_GROUP_POINTER: u16 = 20;
const TOKEN_2022_EXT_GROUP_MEMBER_POINTER: u16 = 22;

#[allow(dead_code)]
#[repr(C)]
pub struct SolAccountMetaC {
    pub pubkey: *mut u8,
    pub is_writable: bool,
    pub is_signer: bool,
}

#[allow(dead_code)]
#[repr(C)]
pub struct SolAccountInfoC {
    pub key: *const u8,
    pub lamports: *mut u64,
    pub data_len: u64,
    pub data: *mut u8,
    pub owner: *const u8,
    pub rent_epoch: u64,
    pub is_signer: bool,
    pub is_writable: bool,
    pub executable: bool,
}

#[allow(dead_code)]
#[repr(C)]
pub struct SolInstructionC {
    pub program_id: *const u8,
    pub accounts: *const SolAccountMetaC,
    pub account_len: u64,
    pub data: *const u8,
    pub data_len: u64,
}

#[allow(dead_code)]
#[repr(C)]
pub struct SolSignerSeedC {
    pub addr: *const u8,
    pub len: u64,
}

#[allow(dead_code)]
#[repr(C)]
pub struct SolSignerSeedsC {
    pub addr: *const SolSignerSeedC,
    pub len: u64,
}

/// Compute Solana rent-exempt minimum balance purely with integer IEEE-754 `f64` math
/// (no floating-point instructions emitted on SBF).
///
/// Layout of Solana Rent sysvar prefix (17 bytes):
/// `lamports_per_byte_year: u64 LE || exemption_threshold: f64 LE || burn_percent: u8`.
/// For Solana's default (`3480`, `2.0`), this returns exact `3480 * 2 * (128 + data_len)`.
/// For any non-integer threshold, rounds up conservatively so `CreateAccount` never under-funds.
pub fn compute_rent_minimum_balance_from_sysvar(
    rent_bytes: &[u8; 17],
    data_len: usize,
) -> Result<u64, RingError> {
    let lamports_per_byte_year = u64::from_le_bytes(rent_bytes[0..8].try_into().unwrap()) as u128;
    let threshold_bits = u64::from_le_bytes(rent_bytes[8..16].try_into().unwrap());
    let sign = threshold_bits >> 63;
    let exp_bits = ((threshold_bits >> 52) & 0x7ff) as i32;
    let frac = threshold_bits & ((1u64 << 52) - 1);
    if sign != 0 || exp_bits == 0x7ff {
        return Err(RingError::InvalidInstructionData);
    }
    let account_bytes = 128u128
        .checked_add(data_len as u128)
        .ok_or(RingError::VaultInvariantViolation)?;
    let base = account_bytes
        .checked_mul(lamports_per_byte_year)
        .ok_or(RingError::VaultInvariantViolation)?;
    if exp_bits == 0 && frac == 0 {
        return Ok(0);
    }
    let (mantissa, unbiased_exp) = if exp_bits == 0 {
        (frac as u128, -1022i32)
    } else {
        ((1u128 << 52) | (frac as u128), exp_bits - 1023)
    };
    let shift = unbiased_exp - 52;
    let result = if shift >= 0 {
        let factor = 1u128
            .checked_shl(shift as u32)
            .ok_or(RingError::VaultInvariantViolation)?;
        base.checked_mul(mantissa)
            .and_then(|v| v.checked_mul(factor))
            .ok_or(RingError::VaultInvariantViolation)?
    } else {
        let rshift = (-shift) as u32;
        if rshift >= 128 {
            u128::from(base != 0)
        } else {
            let prod = base
                .checked_mul(mantissa)
                .ok_or(RingError::VaultInvariantViolation)?;
            let denom = 1u128 << rshift;
            prod.div_ceil(denom)
        }
    };
    u64::try_from(result).map_err(|_| RingError::VaultInvariantViolation)
}

/// Build System Program `CreateAccount` instruction data (`tag=0 || lamports || space || owner`).
pub fn build_system_create_account_ix(lamports: u64, space: u64, owner: &[u8; 32]) -> [u8; 52] {
    let mut out = [0u8; 52];
    out[0..4].copy_from_slice(&SYSTEM_IX_CREATE_ACCOUNT.to_le_bytes());
    out[4..12].copy_from_slice(&lamports.to_le_bytes());
    out[12..20].copy_from_slice(&space.to_le_bytes());
    out[20..52].copy_from_slice(owner);
    out
}

/// Build System Program `Transfer` instruction data (`tag=2 || lamports`).
pub fn build_system_transfer_ix(lamports: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&SYSTEM_IX_TRANSFER.to_le_bytes());
    out[4..12].copy_from_slice(&lamports.to_le_bytes());
    out
}

/// Build System Program `Allocate` instruction data (`tag=8 || space`).
pub fn build_system_allocate_ix(space: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&SYSTEM_IX_ALLOCATE.to_le_bytes());
    out[4..12].copy_from_slice(&space.to_le_bytes());
    out
}

/// Build System Program `Assign` instruction data (`tag=1 || owner`).
pub fn build_system_assign_ix(owner: &[u8; 32]) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..4].copy_from_slice(&SYSTEM_IX_ASSIGN.to_le_bytes());
    out[4..36].copy_from_slice(owner);
    out
}

/// Parsed view of an initialized, non-frozen SPL Token or Token-2022 token account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplTokenAccountView {
    pub mint: [u8; 32],
    pub owner: [u8; 32],
    pub amount: u64,
    pub state: u8,
    pub has_delegate: bool,
    pub has_close_authority: bool,
}

/// Parse and validate an SPL Token / Token-2022 token account.
/// Rejects wrong owner program, invalid length, wrong Token-2022 account type,
/// and non-initialized/frozen accounts (`state != 1`).
pub fn parse_spl_token_account(
    owner_program: &[u8; 32],
    data: &[u8],
) -> Result<SplTokenAccountView, RingError> {
    if *owner_program != SPL_TOKEN_PROGRAM_ID && *owner_program != TOKEN_2022_PROGRAM_ID {
        return Err(RingError::InvalidCpiProgram);
    }
    if *owner_program == SPL_TOKEN_PROGRAM_ID {
        if data.len() != SPL_TOKEN_ACCOUNT_MIN_LEN {
            return Err(RingError::InvalidInstructionData);
        }
    } else if data.len() < SPL_TOKEN_ACCOUNT_MIN_LEN
        || (data.len() > SPL_TOKEN_ACCOUNT_MIN_LEN && data[SPL_TOKEN_ACCOUNT_MIN_LEN] != 2)
    {
        return Err(RingError::InvalidInstructionData);
    }
    let state = data[108];
    if state != 1 {
        return Err(RingError::VaultInvariantViolation);
    }
    let mut mint = [0u8; 32];
    mint.copy_from_slice(&data[0..32]);
    let mut owner = [0u8; 32];
    owner.copy_from_slice(&data[32..64]);
    let amount = u64::from_le_bytes(data[64..72].try_into().unwrap());
    let has_delegate = data[72..76] != [0u8; 4];
    let has_close_authority = data[129..133] != [0u8; 4];
    Ok(SplTokenAccountView {
        mint,
        owner,
        amount,
        state,
        has_delegate,
        has_close_authority,
    })
}

/// Parse an SPL Token or Token-2022 mint and its TLV extensions (returns `(decimals, extensions)`).
///
/// Fails CLOSED on:
/// - wrong owner program
/// - invalid SPL Mint length or truncated TLV entry
/// - uninitialized mint (`is_initialized != 1`)
/// - Token-2022 `AccountType != Mint` (`1`)
/// - non-zero trailing bytes after TLV terminator (`ext_type == 0`)
/// - `DefaultAccountState` set to Frozen (`2`)
/// - any unknown Token-2022 extension type tag
pub fn parse_spl_mint_and_extensions(
    owner_program: &[u8; 32],
    data: &[u8],
) -> Result<(u8, Vec<Token2022Extension>), RingError> {
    if *owner_program != SPL_TOKEN_PROGRAM_ID && *owner_program != TOKEN_2022_PROGRAM_ID {
        return Err(RingError::InvalidCpiProgram);
    }
    if data.len() < SPL_MINT_MIN_LEN {
        return Err(RingError::InvalidInstructionData);
    }
    let decimals = data[44];
    let is_initialized = data[45];
    if is_initialized != 1 {
        return Err(RingError::Uninitialized);
    }
    let mut exts = Vec::new();
    if *owner_program == SPL_TOKEN_PROGRAM_ID {
        if data.len() != SPL_MINT_MIN_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        return Ok((decimals, exts));
    }
    if data.len() == SPL_MINT_MIN_LEN {
        return Ok((decimals, exts));
    }
    // Token-2022 mints with extensions are padded to `165` bytes, followed by `AccountType(1)` + TLVs.
    if data.len() <= TOKEN_2022_TLV_START {
        return Err(RingError::UnsupportedToken2022Extension);
    }
    let account_type = data[TOKEN_2022_TLV_START];
    if account_type != TOKEN_2022_ACCOUNT_TYPE_MINT {
        return Err(RingError::InvalidInstructionData);
    }
    let mut off = TOKEN_2022_TLV_START + 1;
    while off < data.len() {
        if off + 2 > data.len() {
            return Err(RingError::UnsupportedToken2022Extension);
        }
        let ext_type = u16::from_le_bytes([data[off], data[off + 1]]);
        if ext_type == TOKEN_2022_TLV_UNINITIALIZED {
            if data[off..].iter().any(|&b| b != 0) {
                return Err(RingError::UnsupportedToken2022Extension);
            }
            break;
        }
        if off + 4 > data.len() {
            return Err(RingError::UnsupportedToken2022Extension);
        }
        let ext_len = u16::from_le_bytes([data[off + 2], data[off + 3]]) as usize;
        off += 4;
        if off + ext_len > data.len() {
            return Err(RingError::UnsupportedToken2022Extension);
        }
        let ext_val = &data[off..off + ext_len];
        off += ext_len;
        let parsed = match ext_type {
            TOKEN_2022_EXT_TRANSFER_FEE_CONFIG => Token2022Extension::TransferFeeConfig,
            TOKEN_2022_EXT_CONFIDENTIAL_TRANSFER_MINT => {
                Token2022Extension::ConfidentialTransferMint
            }
            TOKEN_2022_EXT_DEFAULT_ACCOUNT_STATE => {
                if ext_val.is_empty() {
                    return Err(RingError::UnsupportedToken2022Extension);
                }
                if ext_val[0] == 2 {
                    Token2022Extension::DefaultAccountStateFrozen
                } else {
                    Token2022Extension::DefaultAccountState
                }
            }
            TOKEN_2022_EXT_NON_TRANSFERABLE => Token2022Extension::NonTransferable,
            TOKEN_2022_EXT_INTEREST_BEARING_CONFIG => Token2022Extension::InterestBearingConfig,
            TOKEN_2022_EXT_PERMANENT_DELEGATE => Token2022Extension::PermanentDelegate,
            TOKEN_2022_EXT_TRANSFER_HOOK => Token2022Extension::TransferHook,
            TOKEN_2022_EXT_METADATA_POINTER => Token2022Extension::MetadataPointer,
            TOKEN_2022_EXT_TOKEN_METADATA => Token2022Extension::TokenMetadata,
            TOKEN_2022_EXT_GROUP_POINTER => Token2022Extension::GroupPointer,
            TOKEN_2022_EXT_GROUP_MEMBER_POINTER => Token2022Extension::GroupMemberPointer,
            _ => return Err(RingError::UnsupportedToken2022Extension),
        };
        exts.push(parsed);
    }
    Ok((decimals, exts))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpiAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpiInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<CpiAccountMeta>,
    pub data: Vec<u8>,
}

/// Abstract account store implemented by both `LiveSbfRuntime` and host `HostSbfRuntime`.
pub trait SolanaAccountStore {
    fn account_count(&self) -> usize;
    fn key(&self, idx: usize) -> [u8; 32];
    fn owner(&self, idx: usize) -> [u8; 32];
    fn lamports(&self, idx: usize) -> u64;
    fn is_signer(&self, idx: usize) -> bool;
    fn is_writable(&self, idx: usize) -> bool;
    fn data_len(&self, idx: usize) -> usize;
    fn read_data(&self, idx: usize, dst: &mut [u8]) -> Result<(), RingError>;
    fn with_data<T>(&self, idx: usize, f: impl FnOnce(&[u8]) -> T) -> T;
    fn with_data_mut<T>(&mut self, idx: usize, f: impl FnOnce(&mut [u8]) -> T) -> T;
    fn realloc_zero(&mut self, idx: usize, new_len: usize) -> Result<(), RingError>;
}

/// Full Solana SBF runtime capability trait (accounts + syscalls + CPIs + crypto backends).
pub trait SolanaRuntime: SolanaAccountStore {
    fn current_slot(&self) -> Result<u64, RingError>;
    fn rent_minimum_balance(&self, data_len: usize) -> Result<u64, RingError>;
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], RingError>;
    fn find_pda(&self, seeds: &[&[u8]], program_id: &[u8; 32])
        -> Result<([u8; 32], u8), RingError>;
    fn invoke_signed(
        &mut self,
        ix: &CpiInstruction,
        account_indices: &[usize],
        signer_seeds: &[&[&[u8]]],
    ) -> Result<(), RingError>;
    fn bn254_backend(&self) -> &dyn Bn254Backend;
    fn pq_backend(&self) -> &dyn PqProofBackend;
}

fn require_distinct_accounts<R: SolanaRuntime>(rt: &R, indices: &[usize]) -> Result<(), RingError> {
    for i in 0..indices.len() {
        for j in (i + 1)..indices.len() {
            if indices[i] == indices[j] || rt.key(indices[i]) == rt.key(indices[j]) {
                return Err(RingError::InvalidInstructionData);
            }
        }
    }
    Ok(())
}

/// Derive canonical BN254 `Fr` pubkey hash using the runtime's SHA-256 syscall
/// (matches `pipe_privacy_ring::utxo::pubkey_to_fr` bit-for-bit on both host and SBF).
fn derive_pubkey_fr_via_rt<R: SolanaRuntime>(
    rt: &R,
    pubkey: &[u8; 32],
) -> Result<[u8; 32], RingError> {
    let mut preimage = [0u8; 23 + 32];
    preimage[..23].copy_from_slice(b"pipe-privacy-pubkey-v1\n");
    preimage[23..].copy_from_slice(pubkey);
    let digest = rt.sha256(&preimage)?;
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    let fr = Fr::from_be_bytes_canonical(&truncated).ok_or(RingError::NonCanonicalFieldElement)?;
    Ok(fr.to_be_bytes())
}

fn require_idx<R: SolanaRuntime>(rt: &R, idx: usize) -> Result<(), RingError> {
    if idx >= rt.account_count() {
        Err(RingError::InvalidInstructionData)
    } else {
        Ok(())
    }
}

/// True while `idx` is a System-owned account without data, i.e. a PDA nobody has created yet.
///
/// Lamports are deliberately NOT part of this test. Anyone can transfer lamports to a PDA address
/// before it exists, so treating a non-zero balance as "already used" would let a third party
/// permanently block the account (for a nullifier: freeze the note it belongs to) for ~1 lamport.
/// Only this program can assign the PDA to itself, so owner + data length are the real signal.
fn is_uncreated_pda<R: SolanaRuntime>(rt: &R, idx: usize) -> bool {
    rt.owner(idx) == SYSTEM_PROGRAM_ID && rt.data_len(idx) == 0
}

/// Create the PDA at `pda_idx` with `space` zeroed bytes, rent-exempt and owned by `program_id`.
///
/// Uses one `CreateAccount` CPI when the address is empty. System `CreateAccount` fails on any
/// address that already holds lamports, so a pre-funded PDA is topped up to rent exemption and
/// then allocated and assigned instead.
#[inline(never)]
fn create_pda_account<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    payer_idx: usize,
    pda_idx: usize,
    system_idx: usize,
    space: usize,
    seeds: &[&[u8]],
) -> Result<(), RingError> {
    if !is_uncreated_pda(rt, pda_idx) {
        return Err(RingError::AlreadyInitialized);
    }
    let rent = rt.rent_minimum_balance(space)?;
    let current = rt.lamports(pda_idx);
    let payer_meta = CpiAccountMeta {
        pubkey: rt.key(payer_idx),
        is_signer: true,
        is_writable: true,
    };
    let pda_meta = |is_signer: bool| CpiAccountMeta {
        pubkey: rt.key(pda_idx),
        is_signer,
        is_writable: true,
    };
    let signed_pda = pda_meta(true);
    let unsigned_pda = pda_meta(false);
    if current == 0 {
        let cpi = CpiInstruction {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![payer_meta, signed_pda],
            data: build_system_create_account_ix(rent, space as u64, program_id).to_vec(),
        };
        return rt.invoke_signed(&cpi, &[payer_idx, pda_idx, system_idx], &[seeds]);
    }
    if current < rent {
        let cpi = CpiInstruction {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![payer_meta, unsigned_pda],
            data: build_system_transfer_ix(rent - current).to_vec(),
        };
        rt.invoke_signed(&cpi, &[payer_idx, pda_idx, system_idx], &[])?;
    }
    let allocate = CpiInstruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![signed_pda],
        data: build_system_allocate_ix(space as u64).to_vec(),
    };
    rt.invoke_signed(&allocate, &[pda_idx, system_idx], &[seeds])?;
    let assign = CpiInstruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![signed_pda],
        data: build_system_assign_ix(program_id).to_vec(),
    };
    rt.invoke_signed(&assign, &[pda_idx, system_idx], &[seeds])
}

fn ensure_system_account<R: SolanaRuntime>(rt: &R, idx: usize) -> Result<(), RingError> {
    require_idx(rt, idx)?;
    if rt.key(idx) != SYSTEM_PROGRAM_ID {
        return Err(RingError::InvalidCpiProgram);
    }
    Ok(())
}

fn verify_and_load_vk<R: SolanaRuntime>(
    rt: &R,
    ring_idx: usize,
    expected_vk_hash: &[u8; 32],
) -> Result<Groth16VerifyingKey, RingError> {
    let vk = rt.with_data(ring_idx, |data| {
        if data.len() < RING_STATE_WITH_VK_ACCOUNT_LEN {
            return Err(RingError::InvalidVerifyingKey);
        }
        Groth16VerifyingKey::from_wire_bytes_4x4(
            &data[RingState::SERIALIZED_LEN..RING_STATE_WITH_VK_ACCOUNT_LEN],
        )
    })?;
    let preimage = vk.hash_preimage_bytes();
    let computed = rt.sha256(&preimage)?;
    if computed != *expected_vk_hash {
        return Err(RingError::InvalidVerifyingKey);
    }
    Ok(vk)
}

fn clear_in_flight<R: SolanaRuntime>(rt: &mut R, ring_idx: usize) {
    rt.with_data_mut(ring_idx, |d| {
        if d.len() >= RingState::SERIALIZED_LEN && d[0..8] == DISCRIMINATOR_RING_STATE {
            d[10] = 0;
        }
    });
}

fn handle_expand_root_buffer<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
) -> Result<(), RingError> {
    require_idx(rt, 0)?;
    require_idx(rt, 1)?;
    ensure_system_account(rt, 2)?;
    require_distinct_accounts(rt, &[0, 1, 2])?;
    if !rt.is_signer(0) || !rt.is_writable(0) || !rt.is_writable(1) {
        return Err(RingError::InvalidInstructionData);
    }
    let (root_pda, bump) = rt.find_pda(&[SEED_ROOT_BUFFER, program_id], program_id)?;
    if rt.key(1) != root_pda {
        return Err(RingError::PdaMismatch);
    }
    let target_len = MerkleRootRingBuffer::SERIALIZED_LEN;
    let cur_len = rt.data_len(1);
    if cur_len >= target_len {
        return if rt.owner(1) == *program_id {
            Ok(())
        } else {
            Err(RingError::PdaMismatch)
        };
    }
    let payer = rt.key(0);
    if is_uncreated_pda(rt, 1) {
        let initial_len = target_len.min(SBF_MAX_PERMITTED_DATA_INCREASE);
        let bump_arr = [bump];
        let seeds: &[&[u8]] = &[SEED_ROOT_BUFFER, program_id, &bump_arr];
        create_pda_account(rt, program_id, 0, 1, 2, initial_len, seeds)?;
        return Ok(());
    }
    if rt.owner(1) != *program_id {
        return Err(RingError::PdaMismatch);
    }
    let next_len = target_len.min(cur_len.saturating_add(SBF_MAX_PERMITTED_DATA_INCREASE));
    let needed = rt.rent_minimum_balance(next_len)?;
    let cur_lamports = rt.lamports(1);
    if cur_lamports < needed {
        let delta = needed - cur_lamports;
        let cpi = CpiInstruction {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![
                CpiAccountMeta {
                    pubkey: payer,
                    is_signer: true,
                    is_writable: true,
                },
                CpiAccountMeta {
                    pubkey: root_pda,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data: build_system_transfer_ix(delta).to_vec(),
        };
        rt.invoke_signed(&cpi, &[0, 1, 2], &[])?;
    }
    rt.realloc_zero(1, next_len)
}

/// Require that signer `signer_idx` is the current upgrade authority of this program, as recorded
/// by the upgradeable BPF loader in the program's `ProgramData` account at `programdata_idx`.
fn require_program_upgrade_authority<R: SolanaRuntime>(
    rt: &R,
    program_id: &[u8; 32],
    signer_idx: usize,
    programdata_idx: usize,
) -> Result<(), RingError> {
    require_idx(rt, programdata_idx)?;
    let (programdata, _) = rt.find_pda(&[program_id], &BPF_LOADER_UPGRADEABLE_ID)?;
    if rt.key(programdata_idx) != programdata
        || rt.owner(programdata_idx) != BPF_LOADER_UPGRADEABLE_ID
    {
        return Err(RingError::PdaMismatch);
    }
    // bincode `UpgradeableLoaderState::ProgramData { slot: u64, upgrade_authority: Option<Pubkey> }`
    let mut header = [0u8; 45];
    rt.read_data(programdata_idx, &mut header)?;
    let is_programdata = header[0..4] == 3u32.to_le_bytes();
    let has_authority = header[12] == 1;
    if !rt.is_signer(signer_idx)
        || !is_programdata
        || !has_authority
        || header[13..45] != rt.key(signer_idx)
    {
        return Err(RingError::UnauthorizedAuthority);
    }
    Ok(())
}

fn handle_initialize<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    vk_hash: [u8; 32],
    upgrade_authority: [u8; 32],
    min_migration_slots: u64,
    denomination_policy: u8,
) -> Result<(), RingError> {
    require_idx(rt, 0)?;
    require_idx(rt, 1)?;
    require_idx(rt, 2)?;
    ensure_system_account(rt, 3)?;
    require_distinct_accounts(rt, &[0, 1, 2, 3])?;
    if !rt.is_signer(0) || !rt.is_writable(0) || !rt.is_writable(1) || !rt.is_writable(2) {
        return Err(RingError::InvalidInstructionData);
    }
    // There is one ring per program and its verifying key is fixed here. Without this check,
    // whoever calls first after deployment could install a key they know the trapdoor of.
    require_program_upgrade_authority(rt, program_id, 0, 4)?;
    let (ring_pda, ring_bump) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
    let (root_pda, _root_bump) = rt.find_pda(&[SEED_ROOT_BUFFER, program_id], program_id)?;
    if rt.key(1) != ring_pda || rt.key(2) != root_pda {
        return Err(RingError::PdaMismatch);
    }
    if rt.owner(2) != *program_id || rt.data_len(2) < MerkleRootRingBuffer::SERIALIZED_LEN {
        return Err(RingError::InvalidInstructionData);
    }
    let root_already_init =
        rt.with_data(2, |d| d.len() >= 8 && d[0..8] == DISCRIMINATOR_ROOT_BUFFER);
    if root_already_init {
        return Err(RingError::AlreadyInitialized);
    }
    if is_uncreated_pda(rt, 1) {
        let bump_arr = [ring_bump];
        let seeds: &[&[u8]] = &[SEED_RING_STATE, program_id, &bump_arr];
        create_pda_account(
            rt,
            program_id,
            0,
            1,
            3,
            RING_STATE_WITH_VK_ACCOUNT_LEN,
            seeds,
        )?;
    } else if rt.owner(1) != *program_id || rt.data_len(1) < RING_STATE_WITH_VK_ACCOUNT_LEN {
        return Err(RingError::InvalidInstructionData);
    }
    let mut ring = rt.with_data(1, RingState::from_bytes_boxed)?;
    let policy = DenominationPolicy::from_u8(denomination_policy)
        .ok_or(RingError::InvalidInstructionData)?;
    let prog_fp_bytes = derive_pubkey_fr_via_rt(rt, program_id)?;
    let prog_fp =
        Fr::from_be_bytes_canonical(&prog_fp_bytes).ok_or(RingError::NonCanonicalFieldElement)?;
    ring.initialize(
        *program_id,
        prog_fp,
        vk_hash,
        upgrade_authority,
        min_migration_slots,
        policy,
        ring_bump,
    )?;
    let initial_root = ring.current_root;
    rt.with_data_mut(1, |d| ring.write_to_slice(d))?;
    rt.with_data_mut(2, |d| MerkleRootRingBuffer::init_in_slice(d, initial_root))?;
    Ok(())
}

fn handle_upload_vk_chunk<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    offset: u16,
    chunk: &[u8],
) -> Result<(), RingError> {
    require_idx(rt, 0)?;
    require_idx(rt, 1)?;
    require_distinct_accounts(rt, &[0, 1])?;
    if !rt.is_signer(0) || !rt.is_writable(1) {
        return Err(RingError::UnauthorizedAuthority);
    }
    let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
    if rt.key(1) != ring_pda || rt.owner(1) != *program_id {
        return Err(RingError::PdaMismatch);
    }
    let ring = rt.with_data(1, RingState::from_bytes_boxed)?;
    if ring.initialized == 0 {
        return Err(RingError::Uninitialized);
    }
    if rt.key(0) != ring.upgrade_authority {
        return Err(RingError::UnauthorizedAuthority);
    }
    if rt.data_len(1) < RING_STATE_WITH_VK_ACCOUNT_LEN {
        return Err(RingError::InvalidVerifyingKey);
    }
    // Fail closed once a matching VK is already locked in `ring_state`.
    let already_locked = verify_and_load_vk(rt, 1, &ring.vk_hash).is_ok();
    if already_locked {
        return Err(RingError::AlreadyInitialized);
    }
    let start = offset as usize;
    let end = start
        .checked_add(chunk.len())
        .ok_or(RingError::InvalidInstructionData)?;
    if end > VK_4X4_WIRE_BYTES {
        return Err(RingError::InvalidInstructionData);
    }
    rt.with_data_mut(1, |d| {
        let base = RingState::SERIALIZED_LEN;
        d[base + start..base + end].copy_from_slice(chunk);
    });
    Ok(())
}

fn handle_initialize_vault<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    mint: [u8; 32],
    token_program: [u8; 32],
    allow_verified_fee_delta: u8,
    limits: &DepositLimits,
) -> Result<(), RingError> {
    require_idx(rt, 0)?;
    require_idx(rt, 1)?;
    require_idx(rt, 2)?;
    require_idx(rt, 3)?;
    require_idx(rt, 4)?;
    require_idx(rt, 5)?;
    ensure_system_account(rt, 6)?;
    require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6])?;
    if !rt.is_signer(0) || !rt.is_writable(0) || !rt.is_writable(2) {
        return Err(RingError::InvalidInstructionData);
    }
    let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
    let (vault_pda, vault_bump) = rt.find_pda(&[SEED_VAULT, program_id, &mint], program_id)?;
    if rt.key(1) != ring_pda || rt.owner(1) != *program_id || rt.key(2) != vault_pda {
        return Err(RingError::PdaMismatch);
    }
    if rt.key(3) != mint || rt.key(5) != token_program {
        return Err(RingError::InvalidCpiProgram);
    }
    let allowed = token_program == SPL_TOKEN_PROGRAM_ID
        || (UPGRADE_PATHS_ENABLED && token_program == TOKEN_2022_PROGRAM_ID);
    if !allowed {
        return Err(RingError::InvalidCpiProgram);
    }
    let ring = rt.with_data(1, RingState::from_bytes_boxed)?;
    if ring.initialized == 0 {
        return Err(RingError::Uninitialized);
    }
    if rt.key(0) != ring.upgrade_authority {
        return Err(RingError::UnauthorizedAuthority);
    }
    // Validate mint & Token-2022 extensions fail-closed.
    let (_decimals, exts) = rt.with_data(3, |d| parse_spl_mint_and_extensions(&rt.owner(3), d))?;
    if rt.owner(3) != token_program {
        return Err(RingError::InvalidCpiProgram);
    }
    // Validate vault token account belongs to `vault_pda`, matches `mint`, is active,
    // and carries NO external delegate or close authority that could drain/close the vault.
    let vault_ta = rt.with_data(4, |d| parse_spl_token_account(&rt.owner(4), d))?;
    if rt.owner(4) != token_program
        || vault_ta.mint != mint
        || vault_ta.owner != vault_pda
        || vault_ta.has_delegate
        || vault_ta.has_close_authority
    {
        return Err(RingError::VaultInvariantViolation);
    }
    if is_uncreated_pda(rt, 2) {
        let bump_arr = [vault_bump];
        let seeds: &[&[u8]] = &[SEED_VAULT, program_id, &mint, &bump_arr];
        create_pda_account(
            rt,
            program_id,
            0,
            2,
            6,
            VaultAccountingState::SERIALIZED_LEN,
            seeds,
        )?;
    } else if rt.owner(2) != *program_id || rt.data_len(2) < VaultAccountingState::SERIALIZED_LEN {
        return Err(RingError::InvalidInstructionData);
    }
    let mut vault = rt.with_data(2, VaultAccountingState::from_bytes)?;
    process_initialize_vault(
        &ring,
        &mut vault,
        mint,
        token_program,
        rt.key(4),
        &exts,
        allow_verified_fee_delta != 0,
        limits,
        vault_bump,
    )?;
    let bytes = vault.to_bytes();
    rt.with_data_mut(2, |d| {
        d[..VaultAccountingState::SERIALIZED_LEN].copy_from_slice(&bytes)
    });
    Ok(())
}

/// Load the ring state at account 1 for an instruction signed by account 0.
fn load_signed_ring<R: SolanaRuntime>(
    rt: &R,
    program_id: &[u8; 32],
) -> Result<alloc::boxed::Box<RingState>, RingError> {
    require_idx(rt, 0)?;
    require_idx(rt, 1)?;
    if !rt.is_signer(0) {
        return Err(RingError::UnauthorizedAuthority);
    }
    let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
    if rt.key(1) != ring_pda || rt.owner(1) != *program_id {
        return Err(RingError::PdaMismatch);
    }
    let ring = rt.with_data(1, RingState::from_bytes_boxed)?;
    if ring.initialized == 0 || ring.discriminator != DISCRIMINATOR_RING_STATE {
        return Err(RingError::Uninitialized);
    }
    Ok(ring)
}

/// Accounts: [0]=current authority (s), [1]=ring_state (w).
fn handle_authority_change<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    change: impl FnOnce(&mut RingState, &[u8; 32]) -> Result<(), RingError>,
) -> Result<(), RingError> {
    let mut ring = load_signed_ring(rt, program_id)?;
    if !rt.is_writable(1) {
        return Err(RingError::InvalidInstructionData);
    }
    change(&mut ring, &rt.key(0))?;
    rt.with_data_mut(1, |d| ring.write_to_slice(d))
}

/// Accounts: [0]=authority or guardian (s), [1]=ring_state, [2]=vault (w).
fn handle_vault_change<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    change: impl FnOnce(&mut VaultAccountingState, &RingState, &[u8; 32]) -> Result<(), RingError>,
) -> Result<(), RingError> {
    let ring = load_signed_ring(rt, program_id)?;
    require_idx(rt, 2)?;
    if !rt.is_writable(2) || rt.owner(2) != *program_id {
        return Err(RingError::PdaMismatch);
    }
    let mut vault = rt.with_data(2, VaultAccountingState::from_bytes)?;
    if vault.discriminator != DISCRIMINATOR_VAULT {
        return Err(RingError::Uninitialized);
    }
    let (vault_pda, _) = rt.find_pda(&[SEED_VAULT, program_id, &vault.mint], program_id)?;
    if rt.key(2) != vault_pda {
        return Err(RingError::PdaMismatch);
    }
    change(&mut vault, &ring, &rt.key(0))?;
    let bytes = vault.to_bytes();
    rt.with_data_mut(2, |d| {
        d[..VaultAccountingState::SERIALIZED_LEN].copy_from_slice(&bytes)
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_transact_common<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    data: &CompactTransactData,
    derive_binding_from_vault: bool,
) -> Result<(), RingError> {
    // Base accounts: [0]=payer, [1]=ring_state, [2]=root_buffer, [3..=6]=nullifiers, [7]=system_program.
    for i in 0..8 {
        require_idx(rt, i)?;
    }
    ensure_system_account(rt, 7)?;
    require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6, 7])?;
    if !rt.is_signer(0) || !rt.is_writable(0) || !rt.is_writable(1) || !rt.is_writable(2) {
        return Err(RingError::InvalidInstructionData);
    }
    for i in 3..7 {
        if !rt.is_writable(i) {
            return Err(RingError::InvalidInstructionData);
        }
    }
    let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
    let (root_pda, _) = rt.find_pda(&[SEED_ROOT_BUFFER, program_id], program_id)?;
    if rt.key(1) != ring_pda
        || rt.owner(1) != *program_id
        || rt.key(2) != root_pda
        || rt.owner(2) != *program_id
    {
        return Err(RingError::PdaMismatch);
    }

    let mut ring = rt.with_data(1, RingState::from_bytes_boxed)?;
    if ring.initialized == 0 || ring.discriminator != DISCRIMINATOR_RING_STATE {
        return Err(RingError::Uninitialized);
    }
    if ring.in_flight != 0 {
        return Err(RingError::ReentrancyDetected);
    }
    // Persist reentrancy lock before any CPI or pairing check.
    rt.with_data_mut(1, |d| d[10] = 1);
    ring.in_flight = 1;

    let res = handle_transact_inner(rt, program_id, &mut ring, data, derive_binding_from_vault);
    clear_in_flight(rt, 1);
    res
}

fn handle_transact_inner<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    ring: &mut RingState,
    data: &CompactTransactData,
    derive_binding_from_vault: bool,
) -> Result<(), RingError> {
    if ring.classical_sunset != 0 || ring.verifier_mode == VERIFIER_MODE_V2_PQ_ONLY {
        return Err(RingError::ClassicalVerifierSunset);
    }
    if data.is_shield > 1 {
        return Err(RingError::InvalidDirectionFlag);
    }
    if data.is_shield == 1 && data.relayer_fee != 0 {
        return Err(RingError::VaultInvariantViolation);
    }
    let is_withdrawal = data.is_shield == 0 && data.public_delta_amount > 0;
    if ring.only_withdrawals_left() && !is_withdrawal {
        return Err(RingError::MerkleTreeFull);
    }
    let vk = verify_and_load_vk(rt, 1, &ring.vk_hash)?;

    // Strict `init`-only deterministic nullifier PDAs checked BEFORE pairing.
    let mut nf_bumps = [0u8; DEFAULT_N_IN];
    for i in 0..DEFAULT_N_IN {
        let nf_idx = 3 + i;
        let (expected_pda, bump) = rt.find_pda(
            &[SEED_NULLIFIER, program_id, &data.nullifiers[i]],
            program_id,
        )?;
        if rt.key(nf_idx) != expected_pda {
            return Err(RingError::PdaMismatch);
        }
        if !is_uncreated_pda(rt, nf_idx) {
            return Err(RingError::NullifierAccountNotUninitialized);
        }
        nf_bumps[i] = bump;
    }

    let uses_vault =
        derive_binding_from_vault || data.public_delta_amount > 0 || data.relayer_fee > 0;
    let (vault_opt, decimals, relayer_pk_hash, unshield_recipient_hash) = if uses_vault {
        // Vault accounts: [8]=vault_pda, [9]=vault_ta, [10]=mint, [11]=token_program, [12]=user_ta, [13]=opt relayer_ta
        for i in 8..13 {
            require_idx(rt, i)?;
        }
        require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])?;
        if !rt.is_writable(8) || !rt.is_writable(9) || !rt.is_writable(12) {
            return Err(RingError::InvalidInstructionData);
        }
        if rt.owner(8) != *program_id {
            return Err(RingError::PdaMismatch);
        }
        let vault = rt.with_data(8, VaultAccountingState::from_bytes)?;
        if vault.discriminator != DISCRIMINATOR_VAULT {
            return Err(RingError::Uninitialized);
        }
        if vault.ring_program_id != *program_id {
            return Err(RingError::ProgramIdMismatch);
        }
        let mint_key = rt.key(10);
        let token_program = rt.key(11);
        let (expected_vault, _) = rt.find_pda(&[SEED_VAULT, program_id, &mint_key], program_id)?;
        if rt.key(8) != expected_vault || vault.mint != mint_key {
            return Err(RingError::PdaMismatch);
        }
        if vault.token_program != token_program
            || (token_program != SPL_TOKEN_PROGRAM_ID && token_program != TOKEN_2022_PROGRAM_ID)
        {
            return Err(RingError::InvalidCpiProgram);
        }
        if rt.owner(10) != token_program
            || rt.owner(9) != token_program
            || rt.owner(12) != token_program
        {
            return Err(RingError::InvalidCpiProgram);
        }
        let (decimals, exts) =
            rt.with_data(10, |d| parse_spl_mint_and_extensions(&rt.owner(10), d))?;
        if token_program == TOKEN_2022_PROGRAM_ID {
            vault.validate_token2022_extensions(&exts)?;
        }
        let vault_ta = rt.with_data(9, |d| parse_spl_token_account(&rt.owner(9), d))?;
        let user_ta = rt.with_data(12, |d| parse_spl_token_account(&rt.owner(12), d))?;
        if rt.key(9) != vault.vault_token_account
            || vault_ta.mint != mint_key
            || vault_ta.owner != expected_vault
            || vault_ta.has_delegate
            || vault_ta.has_close_authority
        {
            return Err(RingError::VaultInvariantViolation);
        }
        if user_ta.mint != mint_key || rt.key(12) == rt.key(9) {
            return Err(RingError::VaultInvariantViolation);
        }
        if data.is_shield == 1 && data.public_delta_amount > 0 && user_ta.owner != rt.key(0) {
            return Err(RingError::UnauthorizedAuthority);
        }
        if !derive_binding_from_vault && vault.asset_id_fp != data.public_delta_asset {
            return Err(RingError::VaultInvariantViolation);
        }

        let unshield_recipient_hash = if data.is_shield == 0 && data.public_delta_amount > 0 {
            derive_pubkey_fr_via_rt(rt, &user_ta.owner)?
        } else {
            [0u8; 32]
        };
        let relayer_pk_hash = if data.relayer_fee > 0 {
            let rel_idx = if data.public_delta_amount == 0 {
                12
            } else {
                require_idx(rt, 13)?;
                require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13])?;
                if !rt.is_writable(13) || rt.owner(13) != token_program {
                    return Err(RingError::InvalidInstructionData);
                }
                13
            };
            let rel_ta =
                rt.with_data(rel_idx, |d| parse_spl_token_account(&rt.owner(rel_idx), d))?;
            if rel_ta.mint != mint_key {
                return Err(RingError::VaultInvariantViolation);
            }
            derive_pubkey_fr_via_rt(rt, &rel_ta.owner)?
        } else {
            [0u8; 32]
        };
        (
            Some(vault),
            decimals,
            relayer_pk_hash,
            unshield_recipient_hash,
        )
    } else {
        (None, 0, [0u8; 32], [0u8; 32])
    };

    // Canonical scalar checks + freshness + known-root check + distinct nullifiers.
    let asset_bytes = if derive_binding_from_vault {
        vault_opt
            .as_ref()
            .ok_or(RingError::Uninitialized)?
            .asset_id_fp
    } else {
        data.public_delta_asset
    };
    let _mr = Fr::from_be_bytes_canonical(&data.merkle_root)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    for nf in &data.nullifiers {
        let _ = Fr::from_be_bytes_canonical(nf).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    for cm in &data.out_commitments {
        let _ = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let rpk =
        Fr::from_be_bytes_canonical(&relayer_pk_hash).ok_or(RingError::NonCanonicalFieldElement)?;
    let past =
        Fr::from_be_bytes_canonical(&asset_bytes).ok_or(RingError::NonCanonicalFieldElement)?;
    let recp = Fr::from_be_bytes_canonical(&unshield_recipient_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;

    let current_slot = rt.current_slot()?;
    if current_slot > data.expiry_slot {
        return Err(RingError::ProofExpired);
    }
    let root_ok = rt.with_data(2, |d| {
        MerkleRootRingBuffer::contains_root_in_slice(d, &data.merkle_root)
    })?;
    if !root_ok {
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
    let expected_bh = tx_binding_hash(&ctx).to_be_bytes();
    if !derive_binding_from_vault && expected_bh != data.tx_binding_hash {
        return Err(RingError::TxBindingMismatch);
    }

    // Denomination bucket policy check BEFORE pairing.
    let policy = ring.policy()?;
    if !policy.is_valid_delta(data.public_delta_amount) {
        return Err(RingError::DenominationBucketViolation);
    }

    // Real Groth16 BN254 pairing check (BEFORE any account creation or token CPI!).
    let mut public_inputs = Vec::with_capacity(3 + DEFAULT_N_IN + data.out_commitments.len());
    public_inputs.push(data.merkle_root);
    public_inputs.push(ring.ring_program_id_fp);
    public_inputs.push(expected_bh);
    public_inputs.extend_from_slice(&data.nullifiers);
    public_inputs.extend_from_slice(&data.out_commitments);
    verify_groth16_proof(rt.bn254_backend(), &vk, &data.proof, &public_inputs)?;

    // Phase 2: create all 4 NullifierMarker PDAs (init-only; pre-funded addresses are accepted).
    let payer = rt.key(0);
    for i in 0..DEFAULT_N_IN {
        let nf_idx = 3 + i;
        let bump_arr = [nf_bumps[i]];
        let seeds: &[&[u8]] = &[SEED_NULLIFIER, program_id, &data.nullifiers[i], &bump_arr];
        create_pda_account(
            rt,
            program_id,
            0,
            nf_idx,
            7,
            NullifierMarker::SERIALIZED_LEN,
            seeds,
        )?;
        let marker = NullifierMarker {
            discriminator: DISCRIMINATOR_NULLIFIER,
            spent_slot: current_slot,
            bump: nf_bumps[i],
            _pad: [0u8; 7],
            nullifier_hash: data.nullifiers[i],
            ring_program_id: *program_id,
        };
        let marker_bytes = marker.to_bytes();
        rt.with_data_mut(nf_idx, |d| {
            d[..NullifierMarker::SERIALIZED_LEN].copy_from_slice(&marker_bytes);
        });
    }

    // Execute SPL Token / Token-2022 `TransferChecked` CPI(s) with exact pre/post delta check.
    if let Some(mut vault) = vault_opt {
        if data.public_delta_amount > 0 || data.relayer_fee > 0 {
            let vault_before = rt
                .with_data(9, |d| parse_spl_token_account(&rt.owner(9), d))?
                .amount;
            let mint_key = rt.key(10);
            let token_program = rt.key(11);
            let vault_pda = rt.key(8);
            let vault_bump_arr = [vault.bump];
            let vault_seeds: &[&[u8]] = &[SEED_VAULT, program_id, &mint_key, &vault_bump_arr];
            if data.is_shield == 1 {
                if data.relayer_fee != 0 {
                    return Err(RingError::VaultInvariantViolation);
                }
                let cpi = CpiInstruction {
                    program_id: token_program,
                    accounts: vec![
                        CpiAccountMeta {
                            pubkey: rt.key(12),
                            is_signer: false,
                            is_writable: true,
                        },
                        CpiAccountMeta {
                            pubkey: mint_key,
                            is_signer: false,
                            is_writable: false,
                        },
                        CpiAccountMeta {
                            pubkey: rt.key(9),
                            is_signer: false,
                            is_writable: true,
                        },
                        CpiAccountMeta {
                            pubkey: payer,
                            is_signer: true,
                            is_writable: false,
                        },
                    ],
                    data: build_spl_token_transfer_checked_ix(data.public_delta_amount, decimals)
                        .to_vec(),
                };
                rt.invoke_signed(&cpi, &[12, 10, 9, 0, 11], &[])?;
            } else {
                if data.public_delta_amount > 0 {
                    let cpi = CpiInstruction {
                        program_id: token_program,
                        accounts: vec![
                            CpiAccountMeta {
                                pubkey: rt.key(9),
                                is_signer: false,
                                is_writable: true,
                            },
                            CpiAccountMeta {
                                pubkey: mint_key,
                                is_signer: false,
                                is_writable: false,
                            },
                            CpiAccountMeta {
                                pubkey: rt.key(12),
                                is_signer: false,
                                is_writable: true,
                            },
                            CpiAccountMeta {
                                pubkey: vault_pda,
                                is_signer: true,
                                is_writable: false,
                            },
                        ],
                        data: build_spl_token_transfer_checked_ix(
                            data.public_delta_amount,
                            decimals,
                        )
                        .to_vec(),
                    };
                    rt.invoke_signed(&cpi, &[9, 10, 12, 8, 11], &[vault_seeds])?;
                }
                if data.relayer_fee > 0 {
                    let rel_idx = if data.public_delta_amount == 0 {
                        12
                    } else {
                        13
                    };
                    let cpi = CpiInstruction {
                        program_id: token_program,
                        accounts: vec![
                            CpiAccountMeta {
                                pubkey: rt.key(9),
                                is_signer: false,
                                is_writable: true,
                            },
                            CpiAccountMeta {
                                pubkey: mint_key,
                                is_signer: false,
                                is_writable: false,
                            },
                            CpiAccountMeta {
                                pubkey: rt.key(rel_idx),
                                is_signer: false,
                                is_writable: true,
                            },
                            CpiAccountMeta {
                                pubkey: vault_pda,
                                is_signer: true,
                                is_writable: false,
                            },
                        ],
                        data: build_spl_token_transfer_checked_ix(data.relayer_fee, decimals)
                            .to_vec(),
                    };
                    rt.invoke_signed(&cpi, &[9, 10, rel_idx, 8, 11], &[vault_seeds])?;
                }
            }
            let vault_after = rt
                .with_data(9, |d| parse_spl_token_account(&rt.owner(9), d))?
                .amount;
            vault.apply_verified_transfer(
                data.is_shield == 1,
                data.public_delta_amount,
                data.relayer_fee,
                vault_before,
                vault_after,
            )?;
            let vb = vault.to_bytes();
            rt.with_data_mut(8, |d| {
                d[..VaultAccountingState::SERIALIZED_LEN].copy_from_slice(&vb)
            });
        }
    }

    // Phase 3: atomic commitment of Merkle leaves, root buffer, and nullifier counter.
    ring.total_nullifiers_spent = ring
        .total_nullifiers_spent
        .checked_add(DEFAULT_N_IN as u64)
        .ok_or(RingError::VaultInvariantViolation)?;
    let mut cm_frs = [Fr::ZERO; DEFAULT_N_OUT];
    for (i, cm) in data.out_commitments.iter().enumerate() {
        cm_frs[i] = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let (_, new_root_fr) = ring.insert_leaves_4(cm_frs)?;
    let new_root = new_root_fr.to_be_bytes();
    rt.with_data_mut(2, |d| MerkleRootRingBuffer::push_root_in_slice(d, new_root))?;
    ring.in_flight = 0;
    rt.with_data_mut(1, |d| ring.write_to_slice(d))?;
    Ok(())
}

/// Complete live Solana SBF instruction dispatcher.
pub fn execute_solana_instruction<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    ix_data: &[u8],
) -> Result<(), RingError> {
    let ix = PrivacyProgramInstruction::decode(ix_data)?;
    match ix {
        PrivacyProgramInstruction::ExpandRootBuffer => handle_expand_root_buffer(rt, program_id),
        PrivacyProgramInstruction::Initialize {
            vk_hash,
            upgrade_authority,
            min_migration_slots,
            denomination_policy,
        } => handle_initialize(
            rt,
            program_id,
            vk_hash,
            upgrade_authority,
            min_migration_slots,
            denomination_policy,
        ),
        PrivacyProgramInstruction::UploadVkChunk { offset, chunk } => {
            handle_upload_vk_chunk(rt, program_id, offset, &chunk)
        }
        PrivacyProgramInstruction::InitializeVault {
            mint,
            token_program,
            allow_verified_fee_delta,
            limits,
        } => handle_initialize_vault(
            rt,
            program_id,
            mint,
            token_program,
            allow_verified_fee_delta,
            &limits,
        ),
        PrivacyProgramInstruction::Transact(compact) => {
            handle_transact_common(rt, program_id, &compact, false)
        }
        PrivacyProgramInstruction::TransactVault(vault_ix) => {
            let compact = vault_ix.into_compact_transact([0u8; 32], [0u8; 32]);
            handle_transact_common(rt, program_id, &compact, true)
        }
        PrivacyProgramInstruction::PublishNotes => Ok(()),
        PrivacyProgramInstruction::SetDepositLimits(limits) => {
            handle_vault_change(rt, program_id, |vault, ring, signer| {
                if *signer != ring.upgrade_authority {
                    return Err(RingError::UnauthorizedAuthority);
                }
                vault.set_deposit_limits(&limits);
                Ok(())
            })
        }
        PrivacyProgramInstruction::SetDepositsPaused(paused) => {
            handle_vault_change(rt, program_id, |vault, ring, signer| {
                vault.set_deposits_paused(signer, &ring.upgrade_authority, paused)
            })
        }
        PrivacyProgramInstruction::ProposeAuthority { new_authority } => {
            handle_authority_change(rt, program_id, |ring, signer| {
                ring.propose_authority(signer, new_authority)
            })
        }
        PrivacyProgramInstruction::AcceptAuthority => {
            handle_authority_change(rt, program_id, |ring, signer| ring.accept_authority(signer))
        }
        // `decode` already refuses these on chain; this also keeps their handlers out of the
        // deployed binary.
        #[cfg(target_os = "solana")]
        PrivacyProgramInstruction::ProposePqVerifier { .. }
        | PrivacyProgramInstruction::ActivatePqVerifier
        | PrivacyProgramInstruction::SunsetClassical
        | PrivacyProgramInstruction::EmergencyTripwireSunset { .. }
        | PrivacyProgramInstruction::InitPqProofBuffer { .. }
        | PrivacyProgramInstruction::UploadPqProofChunk { .. }
        | PrivacyProgramInstruction::TransactPq(_) => Err(RingError::PqVerifierNotActive),
        #[cfg(not(target_os = "solana"))]
        _ => execute_post_quantum_instruction(rt, program_id, ix),
    }
}

/// Post-quantum upgrade path. Simulation only, see `UPGRADE_PATHS_ENABLED`.
#[cfg(not(target_os = "solana"))]
fn execute_post_quantum_instruction<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    ix: PrivacyProgramInstruction,
) -> Result<(), RingError> {
    match ix {
        PrivacyProgramInstruction::ProposePqVerifier { pq_vk_hash } => {
            require_idx(rt, 0)?;
            require_idx(rt, 1)?;
            if !rt.is_signer(0) || !rt.is_writable(1) {
                return Err(RingError::UnauthorizedAuthority);
            }
            let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
            if rt.key(1) != ring_pda || rt.owner(1) != *program_id {
                return Err(RingError::PdaMismatch);
            }
            let mut ring = rt.with_data(1, RingState::from_bytes_boxed)?;
            let slot = rt.current_slot()?;
            process_propose_pq_verifier(&mut ring, &rt.key(0), pq_vk_hash, slot)?;
            rt.with_data_mut(1, |d| ring.write_to_slice(d))
        }
        PrivacyProgramInstruction::ActivatePqVerifier => {
            require_idx(rt, 0)?;
            require_idx(rt, 1)?;
            if !rt.is_signer(0) || !rt.is_writable(1) {
                return Err(RingError::UnauthorizedAuthority);
            }
            let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
            if rt.key(1) != ring_pda || rt.owner(1) != *program_id {
                return Err(RingError::PdaMismatch);
            }
            let mut ring = rt.with_data(1, RingState::from_bytes_boxed)?;
            let slot = rt.current_slot()?;
            process_activate_pq_verifier(&mut ring, &rt.key(0), slot)?;
            rt.with_data_mut(1, |d| ring.write_to_slice(d))
        }
        PrivacyProgramInstruction::SunsetClassical => {
            require_idx(rt, 0)?;
            require_idx(rt, 1)?;
            if !rt.is_signer(0) || !rt.is_writable(1) {
                return Err(RingError::UnauthorizedAuthority);
            }
            let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
            if rt.key(1) != ring_pda || rt.owner(1) != *program_id {
                return Err(RingError::PdaMismatch);
            }
            let mut ring = rt.with_data(1, RingState::from_bytes_boxed)?;
            let slot = rt.current_slot()?;
            process_sunset_classical(&mut ring, &rt.key(0), slot)?;
            rt.with_data_mut(1, |d| ring.write_to_slice(d))
        }
        PrivacyProgramInstruction::EmergencyTripwireSunset { witness_scalar_be } => {
            require_idx(rt, 0)?;
            if !rt.is_writable(0) {
                return Err(RingError::InvalidInstructionData);
            }
            let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
            if rt.key(0) != ring_pda || rt.owner(0) != *program_id {
                return Err(RingError::PdaMismatch);
            }
            let mut ring = rt.with_data(0, RingState::from_bytes_boxed)?;
            process_emergency_tripwire_sunset(&mut ring, rt.bn254_backend(), &witness_scalar_be)?;
            rt.with_data_mut(0, |d| ring.write_to_slice(d))
        }
        PrivacyProgramInstruction::InitPqProofBuffer {
            total_len,
            expected_digest,
            tx_binding_hash,
        } => {
            require_idx(rt, 0)?;
            require_idx(rt, 1)?;
            require_idx(rt, 2)?;
            if !rt.is_signer(0) || !rt.is_writable(2) {
                return Err(RingError::UnauthorizedAuthority);
            }
            let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
            if rt.key(1) != ring_pda || rt.owner(1) != *program_id || rt.owner(2) != *program_id {
                return Err(RingError::PdaMismatch);
            }
            let ring = rt.with_data(1, RingState::from_bytes_boxed)?;
            let mut buf = PqProofBufferAccount::default();
            process_init_pq_proof_buffer(
                &ring,
                &mut buf,
                rt.key(0),
                total_len,
                expected_digest,
                tx_binding_hash,
            )?;
            rt.with_data_mut(2, |d| buf.write_to_slice(d))
        }
        PrivacyProgramInstruction::UploadPqProofChunk { offset, chunk } => {
            require_idx(rt, 0)?;
            require_idx(rt, 1)?;
            if !rt.is_signer(0) || !rt.is_writable(1) || rt.owner(1) != *program_id {
                return Err(RingError::UnauthorizedAuthority);
            }
            let mut buf = rt.with_data(1, PqProofBufferAccount::from_bytes)?;
            if buf.discriminator != DISCRIMINATOR_PQ_PROOF_BUFFER {
                return Err(RingError::InvalidProofBuffer);
            }
            process_upload_pq_proof_chunk(&mut buf, &rt.key(0), offset, &chunk)?;
            rt.with_data_mut(1, |d| buf.write_to_slice(d))
        }
        PrivacyProgramInstruction::TransactPq(compact) => {
            // Accounts: [0]=payer (s,w), [1]=ring_pda (w), [2]=root_pda (w),
            // [3..=6]=nullifiers (w), [7]=system_program, [8]=pq_buffer (w),
            // optional vault accounts: [9]=vault_pda, [10]=vault_ta, [11]=mint,
            // [12]=token_program, [13]=user_ta, [14]=opt relayer_ta.
            for i in 0..9 {
                require_idx(rt, i)?;
            }
            ensure_system_account(rt, 7)?;
            require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
            if !rt.is_signer(0)
                || !rt.is_writable(0)
                || !rt.is_writable(1)
                || !rt.is_writable(2)
                || !rt.is_writable(8)
            {
                return Err(RingError::InvalidInstructionData);
            }
            for i in 3..7 {
                if !rt.is_writable(i) {
                    return Err(RingError::InvalidInstructionData);
                }
            }
            let (ring_pda, _) = rt.find_pda(&[SEED_RING_STATE, program_id], program_id)?;
            let (root_pda, _) = rt.find_pda(&[SEED_ROOT_BUFFER, program_id], program_id)?;
            if rt.key(1) != ring_pda
                || rt.owner(1) != *program_id
                || rt.key(2) != root_pda
                || rt.owner(2) != *program_id
                || rt.owner(8) != *program_id
            {
                return Err(RingError::PdaMismatch);
            }
            let mut ring = rt.with_data(1, RingState::from_bytes_boxed)?;
            if ring.initialized == 0 || ring.discriminator != DISCRIMINATOR_RING_STATE {
                return Err(RingError::Uninitialized);
            }
            if ring.in_flight != 0 {
                return Err(RingError::ReentrancyDetected);
            }
            rt.with_data_mut(1, |d| d[10] = 1);
            ring.in_flight = 1;
            let res = handle_transact_pq_inner(rt, program_id, &mut ring, &compact);
            clear_in_flight(rt, 1);
            res
        }
        _ => Err(RingError::InvalidInstructionData),
    }
}

#[cfg(not(target_os = "solana"))]
fn handle_transact_pq_inner<R: SolanaRuntime>(
    rt: &mut R,
    program_id: &[u8; 32],
    ring: &mut RingState,
    data: &CompactTransactData,
) -> Result<(), RingError> {
    if ring.pq_verifier_active == 0 || ring.pq_vk_hash == [0u8; 32] {
        return Err(RingError::PqVerifierNotActive);
    }
    if data.is_shield > 1 {
        return Err(RingError::InvalidDirectionFlag);
    }
    if data.is_shield == 1 && data.relayer_fee != 0 {
        return Err(RingError::VaultInvariantViolation);
    }
    let mut pq_buf = rt.with_data(8, PqProofBufferAccount::from_bytes)?;
    if pq_buf.discriminator != DISCRIMINATOR_PQ_PROOF_BUFFER
        || pq_buf.ring_program_id != *program_id
        || pq_buf.tx_binding_hash != data.tx_binding_hash
    {
        return Err(RingError::InvalidProofBuffer);
    }
    pq_buf.verify_digest()?;

    let mut nf_bumps = [0u8; DEFAULT_N_IN];
    for i in 0..DEFAULT_N_IN {
        let nf_idx = 3 + i;
        let (expected_pda, bump) = rt.find_pda(
            &[SEED_NULLIFIER, program_id, &data.nullifiers[i]],
            program_id,
        )?;
        if rt.key(nf_idx) != expected_pda {
            return Err(RingError::PdaMismatch);
        }
        if !is_uncreated_pda(rt, nf_idx) {
            return Err(RingError::NullifierAccountNotUninitialized);
        }
        nf_bumps[i] = bump;
    }

    let uses_vault = data.public_delta_amount > 0 || data.relayer_fee > 0;
    let (vault_opt, decimals, relayer_pk_hash, unshield_recipient_hash) = if uses_vault {
        for i in 9..14 {
            require_idx(rt, i)?;
        }
        require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13])?;
        if !rt.is_writable(9) || !rt.is_writable(10) || !rt.is_writable(13) {
            return Err(RingError::InvalidInstructionData);
        }
        if rt.owner(9) != *program_id {
            return Err(RingError::PdaMismatch);
        }
        let vault = rt.with_data(9, VaultAccountingState::from_bytes)?;
        if vault.discriminator != DISCRIMINATOR_VAULT {
            return Err(RingError::Uninitialized);
        }
        if vault.ring_program_id != *program_id {
            return Err(RingError::ProgramIdMismatch);
        }
        let mint_key = rt.key(11);
        let token_program = rt.key(12);
        let (expected_vault, _) = rt.find_pda(&[SEED_VAULT, program_id, &mint_key], program_id)?;
        if rt.key(9) != expected_vault || vault.mint != mint_key {
            return Err(RingError::PdaMismatch);
        }
        if vault.token_program != token_program
            || (token_program != SPL_TOKEN_PROGRAM_ID && token_program != TOKEN_2022_PROGRAM_ID)
        {
            return Err(RingError::InvalidCpiProgram);
        }
        if rt.owner(11) != token_program
            || rt.owner(10) != token_program
            || rt.owner(13) != token_program
        {
            return Err(RingError::InvalidCpiProgram);
        }
        let (decimals, exts) =
            rt.with_data(11, |d| parse_spl_mint_and_extensions(&rt.owner(11), d))?;
        if token_program == TOKEN_2022_PROGRAM_ID {
            vault.validate_token2022_extensions(&exts)?;
        }
        let vault_ta = rt.with_data(10, |d| parse_spl_token_account(&rt.owner(10), d))?;
        let user_ta = rt.with_data(13, |d| parse_spl_token_account(&rt.owner(13), d))?;
        if rt.key(10) != vault.vault_token_account
            || vault_ta.mint != mint_key
            || vault_ta.owner != expected_vault
            || vault_ta.has_delegate
            || vault_ta.has_close_authority
        {
            return Err(RingError::VaultInvariantViolation);
        }
        if user_ta.mint != mint_key || rt.key(13) == rt.key(10) {
            return Err(RingError::VaultInvariantViolation);
        }
        if data.is_shield == 1 && data.public_delta_amount > 0 && user_ta.owner != rt.key(0) {
            return Err(RingError::UnauthorizedAuthority);
        }
        if vault.asset_id_fp != data.public_delta_asset {
            return Err(RingError::VaultInvariantViolation);
        }
        let unshield_recipient_hash = if data.is_shield == 0 && data.public_delta_amount > 0 {
            derive_pubkey_fr_via_rt(rt, &user_ta.owner)?
        } else {
            [0u8; 32]
        };
        let relayer_pk_hash = if data.relayer_fee > 0 {
            let rel_idx = if data.public_delta_amount == 0 {
                13
            } else {
                require_idx(rt, 14)?;
                require_distinct_accounts(rt, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14])?;
                if !rt.is_writable(14) || rt.owner(14) != token_program {
                    return Err(RingError::InvalidInstructionData);
                }
                14
            };
            let rel_ta =
                rt.with_data(rel_idx, |d| parse_spl_token_account(&rt.owner(rel_idx), d))?;
            if rel_ta.mint != mint_key {
                return Err(RingError::VaultInvariantViolation);
            }
            derive_pubkey_fr_via_rt(rt, &rel_ta.owner)?
        } else {
            [0u8; 32]
        };
        (
            Some(vault),
            decimals,
            relayer_pk_hash,
            unshield_recipient_hash,
        )
    } else {
        (None, 0, [0u8; 32], [0u8; 32])
    };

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
    let rpk =
        Fr::from_be_bytes_canonical(&relayer_pk_hash).ok_or(RingError::NonCanonicalFieldElement)?;
    let past = Fr::from_be_bytes_canonical(&data.public_delta_asset)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let recp = Fr::from_be_bytes_canonical(&unshield_recipient_hash)
        .ok_or(RingError::NonCanonicalFieldElement)?;
    let current_slot = rt.current_slot()?;
    if current_slot > data.expiry_slot {
        return Err(RingError::ProofExpired);
    }
    let root_ok = rt.with_data(2, |d| {
        MerkleRootRingBuffer::contains_root_in_slice(d, &data.merkle_root)
    })?;
    if !root_ok {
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
    if tx_binding_hash(&ctx) != bh {
        return Err(RingError::TxBindingMismatch);
    }
    let policy = ring.policy()?;
    if !policy.is_valid_delta(data.public_delta_amount) {
        return Err(RingError::DenominationBucketViolation);
    }

    let mut public_inputs = Vec::with_capacity(3 + DEFAULT_N_IN + data.out_commitments.len());
    public_inputs.push(data.merkle_root);
    public_inputs.push(ring.ring_program_id_fp);
    public_inputs.push(data.tx_binding_hash);
    public_inputs.extend_from_slice(&data.nullifiers);
    public_inputs.extend_from_slice(&data.out_commitments);
    rt.pq_backend()
        .verify_pq_proof(&ring.pq_vk_hash, &public_inputs, &pq_buf.data)?;

    let payer = rt.key(0);
    for i in 0..DEFAULT_N_IN {
        let nf_idx = 3 + i;
        let bump_arr = [nf_bumps[i]];
        let seeds: &[&[u8]] = &[SEED_NULLIFIER, program_id, &data.nullifiers[i], &bump_arr];
        create_pda_account(
            rt,
            program_id,
            0,
            nf_idx,
            7,
            NullifierMarker::SERIALIZED_LEN,
            seeds,
        )?;
        let marker = NullifierMarker {
            discriminator: DISCRIMINATOR_NULLIFIER,
            spent_slot: current_slot,
            bump: nf_bumps[i],
            _pad: [0u8; 7],
            nullifier_hash: data.nullifiers[i],
            ring_program_id: *program_id,
        };
        let marker_bytes = marker.to_bytes();
        rt.with_data_mut(nf_idx, |d| {
            d[..NullifierMarker::SERIALIZED_LEN].copy_from_slice(&marker_bytes);
        });
    }

    if let Some(mut vault) = vault_opt {
        let vault_before = rt
            .with_data(10, |d| parse_spl_token_account(&rt.owner(10), d))?
            .amount;
        let mint_key = rt.key(11);
        let token_program = rt.key(12);
        let vault_pda = rt.key(9);
        let vault_bump_arr = [vault.bump];
        let vault_seeds: &[&[u8]] = &[SEED_VAULT, program_id, &mint_key, &vault_bump_arr];
        if data.is_shield == 1 {
            let cpi = CpiInstruction {
                program_id: token_program,
                accounts: vec![
                    CpiAccountMeta {
                        pubkey: rt.key(13),
                        is_signer: false,
                        is_writable: true,
                    },
                    CpiAccountMeta {
                        pubkey: mint_key,
                        is_signer: false,
                        is_writable: false,
                    },
                    CpiAccountMeta {
                        pubkey: rt.key(10),
                        is_signer: false,
                        is_writable: true,
                    },
                    CpiAccountMeta {
                        pubkey: payer,
                        is_signer: true,
                        is_writable: false,
                    },
                ],
                data: build_spl_token_transfer_checked_ix(data.public_delta_amount, decimals)
                    .to_vec(),
            };
            rt.invoke_signed(&cpi, &[13, 11, 10, 0, 12], &[])?;
        } else {
            if data.public_delta_amount > 0 {
                let cpi = CpiInstruction {
                    program_id: token_program,
                    accounts: vec![
                        CpiAccountMeta {
                            pubkey: rt.key(10),
                            is_signer: false,
                            is_writable: true,
                        },
                        CpiAccountMeta {
                            pubkey: mint_key,
                            is_signer: false,
                            is_writable: false,
                        },
                        CpiAccountMeta {
                            pubkey: rt.key(13),
                            is_signer: false,
                            is_writable: true,
                        },
                        CpiAccountMeta {
                            pubkey: vault_pda,
                            is_signer: true,
                            is_writable: false,
                        },
                    ],
                    data: build_spl_token_transfer_checked_ix(data.public_delta_amount, decimals)
                        .to_vec(),
                };
                rt.invoke_signed(&cpi, &[10, 11, 13, 9, 12], &[vault_seeds])?;
            }
            if data.relayer_fee > 0 {
                let rel_idx = if data.public_delta_amount == 0 {
                    13
                } else {
                    14
                };
                let cpi = CpiInstruction {
                    program_id: token_program,
                    accounts: vec![
                        CpiAccountMeta {
                            pubkey: rt.key(10),
                            is_signer: false,
                            is_writable: true,
                        },
                        CpiAccountMeta {
                            pubkey: mint_key,
                            is_signer: false,
                            is_writable: false,
                        },
                        CpiAccountMeta {
                            pubkey: rt.key(rel_idx),
                            is_signer: false,
                            is_writable: true,
                        },
                        CpiAccountMeta {
                            pubkey: vault_pda,
                            is_signer: true,
                            is_writable: false,
                        },
                    ],
                    data: build_spl_token_transfer_checked_ix(data.relayer_fee, decimals).to_vec(),
                };
                rt.invoke_signed(&cpi, &[10, 11, rel_idx, 9, 12], &[vault_seeds])?;
            }
        }
        let vault_after = rt
            .with_data(10, |d| parse_spl_token_account(&rt.owner(10), d))?
            .amount;
        vault.apply_verified_transfer(
            data.is_shield == 1,
            data.public_delta_amount,
            data.relayer_fee,
            vault_before,
            vault_after,
        )?;
        let vb = vault.to_bytes();
        rt.with_data_mut(9, |d| {
            d[..VaultAccountingState::SERIALIZED_LEN].copy_from_slice(&vb)
        });
    }

    ring.total_nullifiers_spent = ring
        .total_nullifiers_spent
        .checked_add(DEFAULT_N_IN as u64)
        .ok_or(RingError::VaultInvariantViolation)?;
    let mut cm_frs = [Fr::ZERO; DEFAULT_N_OUT];
    for (i, cm) in data.out_commitments.iter().enumerate() {
        cm_frs[i] = Fr::from_be_bytes_canonical(cm).ok_or(RingError::NonCanonicalFieldElement)?;
    }
    let (_, new_root_fr) = ring.insert_leaves_4(cm_frs)?;
    let new_root = new_root_fr.to_be_bytes();
    rt.with_data_mut(2, |d| MerkleRootRingBuffer::push_root_in_slice(d, new_root))?;
    pq_buf.mark_consumed();
    rt.with_data_mut(8, |d| pq_buf.write_to_slice(d))?;
    ring.in_flight = 0;
    rt.with_data_mut(1, |d| ring.write_to_slice(d))?;
    Ok(())
}

/// Zero-`unsafe` host ABI simulator modeling exact Solana SBF serialized input buffers
/// and CPI semantics (System `CreateAccount`/`Transfer`, SPL Token & Token-2022 `TransferChecked`).
#[cfg(feature = "std")]
pub mod host_sim {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Clone, Debug)]
    pub struct SbfTestAccount {
        pub key: [u8; 32],
        pub owner: [u8; 32],
        pub lamports: u64,
        pub data: Vec<u8>,
        pub rent_epoch: u64,
        pub is_signer: bool,
        pub is_writable: bool,
        pub executable: bool,
    }

    impl SbfTestAccount {
        pub fn new_empty(key: [u8; 32], is_signer: bool, is_writable: bool) -> Self {
            Self {
                key,
                owner: SYSTEM_PROGRAM_ID,
                lamports: 0,
                data: Vec::new(),
                rent_epoch: 0,
                is_signer,
                is_writable,
                executable: false,
            }
        }
    }

    fn pad_align8(buf: &mut Vec<u8>) {
        while !buf.len().is_multiple_of(SBF_BPF_ALIGN_OF_U128) {
            buf.push(0);
        }
    }

    /// Serialize accounts, instruction data, and program ID in the exact Solana SBF input ABI.
    pub fn serialize_sbf_input_buffer(
        accounts: &[SbfTestAccount],
        ix_data: &[u8],
        program_id: &[u8; 32],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(accounts.len() as u64).to_le_bytes());
        let mut seen: BTreeMap<[u8; 32], u8> = BTreeMap::new();
        for (idx, acc) in accounts.iter().enumerate() {
            if let Some(&first_idx) = seen.get(&acc.key) {
                buf.push(first_idx);
                buf.extend_from_slice(&[0u8; 7]);
                continue;
            }
            seen.insert(acc.key, idx as u8);
            buf.push(SBF_NON_DUP_MARKER);
            buf.push(u8::from(acc.is_signer));
            buf.push(u8::from(acc.is_writable));
            buf.push(u8::from(acc.executable));
            buf.extend_from_slice(&acc.rent_epoch.to_le_bytes()[..4]);
            buf.extend_from_slice(&acc.key);
            buf.extend_from_slice(&acc.owner);
            buf.extend_from_slice(&acc.lamports.to_le_bytes());
            buf.extend_from_slice(&(acc.data.len() as u64).to_le_bytes());
            buf.extend_from_slice(&acc.data);
            buf.resize(buf.len() + SBF_MAX_PERMITTED_DATA_INCREASE, 0);
            pad_align8(&mut buf);
            buf.extend_from_slice(&acc.rent_epoch.to_le_bytes());
        }
        buf.extend_from_slice(&(ix_data.len() as u64).to_le_bytes());
        buf.extend_from_slice(ix_data);
        buf.extend_from_slice(program_id);
        buf
    }

    /// Parsed Solana SBF input buffer mirroring live SBF deserialization byte-for-byte.
    pub struct HostSbfRuntime<'a> {
        pub accounts: Vec<SbfTestAccount>,
        pub ix_data: Vec<u8>,
        pub program_id: [u8; 32],
        pub slot: u64,
        pub rent_sysvar: [u8; 17],
        /// Optional simulated transfer fee (in basis points) deducted inside SPL Token CPI
        /// for negative testing Token-2022 fee-on-transfer accounting rejections.
        pub simulated_fee_bps: u16,
        pub cpi_log: Vec<CpiInstruction>,
        bn254: &'a dyn Bn254Backend,
        pq: &'a dyn PqProofBackend,
    }

    impl<'a> HostSbfRuntime<'a> {
        /// Construct a `HostSbfRuntime` by decoding an exact SBF ABI serialized input buffer.
        pub fn from_sbf_input_buffer(
            input: &[u8],
            slot: u64,
            bn254: &'a dyn Bn254Backend,
            pq: &'a dyn PqProofBackend,
        ) -> Result<Self, RingError> {
            let mut off = 0usize;
            if input.len() < 8 {
                return Err(RingError::InvalidInstructionData);
            }
            let num_accounts = u64::from_le_bytes(input[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
            let mut accounts: Vec<SbfTestAccount> = Vec::with_capacity(num_accounts);
            for _ in 0..num_accounts {
                if off >= input.len() {
                    return Err(RingError::InvalidInstructionData);
                }
                let marker = input[off];
                if marker != SBF_NON_DUP_MARKER {
                    let dup_idx = marker as usize;
                    if dup_idx >= accounts.len() || off + 8 > input.len() {
                        return Err(RingError::InvalidInstructionData);
                    }
                    off += 8;
                    accounts.push(accounts[dup_idx].clone());
                    continue;
                }
                if off + 8 + 32 + 32 + 8 + 8 > input.len() {
                    return Err(RingError::InvalidInstructionData);
                }
                let is_signer = input[off + 1] != 0;
                let is_writable = input[off + 2] != 0;
                let executable = input[off + 3] != 0;
                off += 8;
                let mut key = [0u8; 32];
                key.copy_from_slice(&input[off..off + 32]);
                off += 32;
                let mut owner = [0u8; 32];
                owner.copy_from_slice(&input[off..off + 32]);
                off += 32;
                let lamports = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
                off += 8;
                let data_len = u64::from_le_bytes(input[off..off + 8].try_into().unwrap()) as usize;
                off += 8;
                if off + data_len + SBF_MAX_PERMITTED_DATA_INCREASE > input.len() {
                    return Err(RingError::InvalidInstructionData);
                }
                let data = input[off..off + data_len].to_vec();
                off += data_len + SBF_MAX_PERMITTED_DATA_INCREASE;
                let rem = off % SBF_BPF_ALIGN_OF_U128;
                if rem != 0 {
                    off += SBF_BPF_ALIGN_OF_U128 - rem;
                }
                if off + 8 > input.len() {
                    return Err(RingError::InvalidInstructionData);
                }
                let rent_epoch = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
                off += 8;
                accounts.push(SbfTestAccount {
                    key,
                    owner,
                    lamports,
                    data,
                    rent_epoch,
                    is_signer,
                    is_writable,
                    executable,
                });
            }
            if off + 8 > input.len() {
                return Err(RingError::InvalidInstructionData);
            }
            let ix_len = u64::from_le_bytes(input[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
            if off + ix_len + 32 > input.len() {
                return Err(RingError::InvalidInstructionData);
            }
            let ix_data = input[off..off + ix_len].to_vec();
            off += ix_len;
            let mut program_id = [0u8; 32];
            program_id.copy_from_slice(&input[off..off + 32]);

            // Default Solana Rent sysvar: lamports_per_byte_year=3480, threshold=2.0, burn_percent=50.
            let mut rent_sysvar = [0u8; 17];
            rent_sysvar[0..8].copy_from_slice(&3480u64.to_le_bytes());
            rent_sysvar[8..16].copy_from_slice(&2.0f64.to_le_bytes());
            rent_sysvar[16] = 50;

            Ok(Self {
                accounts,
                ix_data,
                program_id,
                slot,
                rent_sysvar,
                simulated_fee_bps: 0,
                cpi_log: Vec::new(),
                bn254,
                pq,
            })
        }

        fn verify_signer_auth(
            &self,
            meta: &CpiAccountMeta,
            account_idx: usize,
            pda_signers: &[[u8; 32]],
        ) -> Result<(), RingError> {
            if !meta.is_signer {
                return Ok(());
            }
            if self.accounts[account_idx].is_signer || pda_signers.contains(&meta.pubkey) {
                Ok(())
            } else {
                Err(RingError::UnauthorizedAuthority)
            }
        }
    }

    impl SolanaAccountStore for HostSbfRuntime<'_> {
        fn account_count(&self) -> usize {
            self.accounts.len()
        }
        fn key(&self, idx: usize) -> [u8; 32] {
            self.accounts[idx].key
        }
        fn owner(&self, idx: usize) -> [u8; 32] {
            self.accounts[idx].owner
        }
        fn lamports(&self, idx: usize) -> u64 {
            self.accounts[idx].lamports
        }
        fn is_signer(&self, idx: usize) -> bool {
            self.accounts[idx].is_signer
        }
        fn is_writable(&self, idx: usize) -> bool {
            self.accounts[idx].is_writable
        }
        fn data_len(&self, idx: usize) -> usize {
            self.accounts[idx].data.len()
        }
        fn read_data(&self, idx: usize, dst: &mut [u8]) -> Result<(), RingError> {
            if self.accounts[idx].data.len() < dst.len() {
                return Err(RingError::InvalidInstructionData);
            }
            dst.copy_from_slice(&self.accounts[idx].data[..dst.len()]);
            Ok(())
        }
        fn with_data<T>(&self, idx: usize, f: impl FnOnce(&[u8]) -> T) -> T {
            f(&self.accounts[idx].data)
        }
        fn with_data_mut<T>(&mut self, idx: usize, f: impl FnOnce(&mut [u8]) -> T) -> T {
            f(&mut self.accounts[idx].data)
        }
        fn realloc_zero(&mut self, idx: usize, new_len: usize) -> Result<(), RingError> {
            let cur = self.accounts[idx].data.len();
            if new_len > cur + SBF_MAX_PERMITTED_DATA_INCREASE {
                return Err(RingError::InvalidInstructionData);
            }
            self.accounts[idx].data.resize(new_len, 0);
            Ok(())
        }
    }

    impl SolanaRuntime for HostSbfRuntime<'_> {
        fn current_slot(&self) -> Result<u64, RingError> {
            Ok(self.slot)
        }
        fn rent_minimum_balance(&self, data_len: usize) -> Result<u64, RingError> {
            compute_rent_minimum_balance_from_sysvar(&self.rent_sysvar, data_len)
        }
        fn sha256(&self, data: &[u8]) -> Result<[u8; 32], RingError> {
            crate::pda::sha256_bytes(data)
        }
        fn find_pda(
            &self,
            seeds: &[&[u8]],
            program_id: &[u8; 32],
        ) -> Result<([u8; 32], u8), RingError> {
            crate::pda::find_program_address(seeds, program_id)
        }
        fn invoke_signed(
            &mut self,
            ix: &CpiInstruction,
            account_indices: &[usize],
            signer_seeds: &[&[&[u8]]],
        ) -> Result<(), RingError> {
            use sha2::{Digest, Sha256};

            let mut pda_signers = Vec::with_capacity(signer_seeds.len());
            for seeds in signer_seeds {
                let mut h = Sha256::new();
                for s in *seeds {
                    h.update(s);
                }
                h.update(self.program_id);
                h.update(b"ProgramDerivedAddress");
                let candidate: [u8; 32] = h.finalize().into();
                if curve25519_dalek::edwards::CompressedEdwardsY(candidate)
                    .decompress()
                    .is_some()
                {
                    return Err(RingError::PdaMismatch);
                }
                pda_signers.push(candidate);
            }

            if account_indices.len() < ix.accounts.len() {
                return Err(RingError::InvalidInstructionData);
            }
            for (pos, meta) in ix.accounts.iter().enumerate() {
                let idx = account_indices[pos];
                if self.accounts[idx].key != meta.pubkey {
                    return Err(RingError::PdaMismatch);
                }
                self.verify_signer_auth(meta, idx, &pda_signers)?;
                if meta.is_writable && !self.accounts[idx].is_writable {
                    return Err(RingError::InvalidInstructionData);
                }
            }
            self.cpi_log.push(ix.clone());

            if ix.program_id == SYSTEM_PROGRAM_ID {
                if ix.data.len() == 52 && ix.data[0..4] == SYSTEM_IX_CREATE_ACCOUNT.to_le_bytes() {
                    let lamports = u64::from_le_bytes(ix.data[4..12].try_into().unwrap());
                    let space = u64::from_le_bytes(ix.data[12..20].try_into().unwrap()) as usize;
                    let mut owner = [0u8; 32];
                    owner.copy_from_slice(&ix.data[20..52]);
                    let from_idx = account_indices[0];
                    let to_idx = account_indices[1];
                    if self.accounts[to_idx].lamports != 0
                        || !self.accounts[to_idx].data.is_empty()
                        || self.accounts[to_idx].owner != SYSTEM_PROGRAM_ID
                    {
                        return Err(RingError::AlreadyInitialized);
                    }
                    self.accounts[from_idx].lamports = self.accounts[from_idx]
                        .lamports
                        .checked_sub(lamports)
                        .ok_or(RingError::VaultInvariantViolation)?;
                    self.accounts[to_idx].lamports = lamports;
                    self.accounts[to_idx].data = vec![0u8; space];
                    self.accounts[to_idx].owner = owner;
                    return Ok(());
                }
                if ix.data.len() == 12 && ix.data[0..4] == SYSTEM_IX_TRANSFER.to_le_bytes() {
                    let lamports = u64::from_le_bytes(ix.data[4..12].try_into().unwrap());
                    let from_idx = account_indices[0];
                    let to_idx = account_indices[1];
                    self.accounts[from_idx].lamports = self.accounts[from_idx]
                        .lamports
                        .checked_sub(lamports)
                        .ok_or(RingError::VaultInvariantViolation)?;
                    self.accounts[to_idx].lamports = self.accounts[to_idx]
                        .lamports
                        .checked_add(lamports)
                        .ok_or(RingError::VaultInvariantViolation)?;
                    return Ok(());
                }
                if ix.data.len() == 12 && ix.data[0..4] == SYSTEM_IX_ALLOCATE.to_le_bytes() {
                    let space = u64::from_le_bytes(ix.data[4..12].try_into().unwrap()) as usize;
                    let acc = &mut self.accounts[account_indices[0]];
                    if !ix.accounts[0].is_signer
                        || !acc.data.is_empty()
                        || acc.owner != SYSTEM_PROGRAM_ID
                    {
                        return Err(RingError::AlreadyInitialized);
                    }
                    acc.data = vec![0u8; space];
                    return Ok(());
                }
                if ix.data.len() == 36 && ix.data[0..4] == SYSTEM_IX_ASSIGN.to_le_bytes() {
                    let acc = &mut self.accounts[account_indices[0]];
                    if !ix.accounts[0].is_signer || acc.owner != SYSTEM_PROGRAM_ID {
                        return Err(RingError::UnauthorizedAuthority);
                    }
                    acc.owner.copy_from_slice(&ix.data[4..36]);
                    return Ok(());
                }
                return Err(RingError::InvalidInstructionData);
            }

            if ix.program_id == SPL_TOKEN_PROGRAM_ID || ix.program_id == TOKEN_2022_PROGRAM_ID {
                if ix.data.len() == 10 && ix.data[0] == 12 {
                    let amount = u64::from_le_bytes(ix.data[1..9].try_into().unwrap());
                    let src_idx = account_indices[0];
                    let mint_idx = account_indices[1];
                    let dst_idx = account_indices[2];
                    let auth_idx = account_indices[3];
                    let src_view = parse_spl_token_account(
                        &self.accounts[src_idx].owner,
                        &self.accounts[src_idx].data,
                    )?;
                    let dst_view = parse_spl_token_account(
                        &self.accounts[dst_idx].owner,
                        &self.accounts[dst_idx].data,
                    )?;
                    let (decimals, _) = parse_spl_mint_and_extensions(
                        &self.accounts[mint_idx].owner,
                        &self.accounts[mint_idx].data,
                    )?;
                    if ix.data[9] != decimals
                        || self.accounts[src_idx].owner != ix.program_id
                        || self.accounts[dst_idx].owner != ix.program_id
                        || self.accounts[mint_idx].owner != ix.program_id
                        || src_view.mint != self.accounts[mint_idx].key
                        || dst_view.mint != self.accounts[mint_idx].key
                        || src_view.owner != self.accounts[auth_idx].key
                    {
                        return Err(RingError::VaultInvariantViolation);
                    }
                    let fee = if ix.program_id == TOKEN_2022_PROGRAM_ID {
                        (amount as u128 * self.simulated_fee_bps as u128 / 10_000) as u64
                    } else {
                        0
                    };
                    let new_src = src_view
                        .amount
                        .checked_sub(amount)
                        .ok_or(RingError::VaultInvariantViolation)?;
                    let new_dst = dst_view
                        .amount
                        .checked_add(amount.saturating_sub(fee))
                        .ok_or(RingError::VaultInvariantViolation)?;
                    self.accounts[src_idx].data[64..72].copy_from_slice(&new_src.to_le_bytes());
                    self.accounts[dst_idx].data[64..72].copy_from_slice(&new_dst.to_le_bytes());
                    return Ok(());
                }
                return Err(RingError::InvalidInstructionData);
            }

            Err(RingError::InvalidCpiProgram)
        }
        fn bn254_backend(&self) -> &dyn Bn254Backend {
            self.bn254
        }
        fn pq_backend(&self) -> &dyn PqProofBackend {
            self.pq
        }
    }
}

/// Live Solana SBF syscall & ABI entrypoint implementation (compiled only on `target_os = "solana"`).
#[cfg(target_os = "solana")]
mod solana_live {
    use super::*;
    use pipe_privacy_ring::{state::FailClosedPqBackend, verifier::SolanaAltBn128Backend};

    pipe_privacy_ring::solana_syscalls! {
        fn sol_get_clock_sysvar(addr: *mut u8) -> u64;
        fn sol_get_rent_sysvar(addr: *mut u8) -> u64;
        fn sol_sha256(vals: *const SolSignerSeedC, val_len: u64, hash_result: *mut u8) -> u64;
        fn sol_invoke_signed_c(
            instruction_addr: *const SolInstructionC,
            account_infos_addr: *const SolAccountInfoC,
            account_infos_len: u64,
            signers_seeds_addr: *const SolSignerSeedsC,
            signers_seeds_len: u64,
        ) -> u64;
    }

    struct LiveAccount {
        key_ptr: *const [u8; 32],
        owner_ptr: *const [u8; 32],
        lamports_ptr: *mut u64,
        data_ptr: *mut u8,
        original_data_len: usize,
        rent_epoch: u64,
        is_signer: bool,
        is_writable: bool,
        executable: bool,
    }

    impl LiveAccount {
        #[inline]
        fn cur_data_len(&self) -> usize {
            unsafe { core::ptr::read_unaligned(self.data_ptr.sub(8) as *const u64) as usize }
        }
    }

    struct LiveSbfRuntime {
        accounts: Vec<LiveAccount>,
        bn254: SolanaAltBn128Backend,
        pq: FailClosedPqBackend,
    }

    impl SolanaAccountStore for LiveSbfRuntime {
        fn account_count(&self) -> usize {
            self.accounts.len()
        }
        fn key(&self, idx: usize) -> [u8; 32] {
            unsafe { core::ptr::read_unaligned(self.accounts[idx].key_ptr) }
        }
        fn owner(&self, idx: usize) -> [u8; 32] {
            unsafe { core::ptr::read_unaligned(self.accounts[idx].owner_ptr) }
        }
        fn lamports(&self, idx: usize) -> u64 {
            unsafe { core::ptr::read_unaligned(self.accounts[idx].lamports_ptr) }
        }
        fn is_signer(&self, idx: usize) -> bool {
            self.accounts[idx].is_signer
        }
        fn is_writable(&self, idx: usize) -> bool {
            self.accounts[idx].is_writable
        }
        fn data_len(&self, idx: usize) -> usize {
            self.accounts[idx].cur_data_len()
        }
        fn read_data(&self, idx: usize, dst: &mut [u8]) -> Result<(), RingError> {
            let a = &self.accounts[idx];
            let len = a.cur_data_len();
            if len < dst.len() {
                return Err(RingError::InvalidInstructionData);
            }
            let slice = unsafe { core::slice::from_raw_parts(a.data_ptr, len) };
            dst.copy_from_slice(&slice[..dst.len()]);
            Ok(())
        }
        fn with_data<T>(&self, idx: usize, f: impl FnOnce(&[u8]) -> T) -> T {
            let a = &self.accounts[idx];
            let len = a.cur_data_len();
            let slice = unsafe { core::slice::from_raw_parts(a.data_ptr, len) };
            f(slice)
        }
        fn with_data_mut<T>(&mut self, idx: usize, f: impl FnOnce(&mut [u8]) -> T) -> T {
            let a = &mut self.accounts[idx];
            let len = a.cur_data_len();
            let slice = unsafe { core::slice::from_raw_parts_mut(a.data_ptr, len) };
            f(slice)
        }
        fn realloc_zero(&mut self, idx: usize, new_len: usize) -> Result<(), RingError> {
            let a = &mut self.accounts[idx];
            if new_len > a.original_data_len + SBF_MAX_PERMITTED_DATA_INCREASE {
                return Err(RingError::InvalidInstructionData);
            }
            let cur_len = a.cur_data_len();
            if new_len > cur_len {
                unsafe {
                    core::ptr::write_bytes(a.data_ptr.add(cur_len), 0, new_len - cur_len);
                }
            }
            let len_ptr = unsafe { a.data_ptr.sub(8) as *mut u64 };
            unsafe {
                core::ptr::write_unaligned(len_ptr, new_len as u64);
            }
            Ok(())
        }
    }

    impl SolanaRuntime for LiveSbfRuntime {
        fn current_slot(&self) -> Result<u64, RingError> {
            let mut clock = [0u64; 5]; // `Clock`: five fields of 8 bytes, the slot first
            let rc = unsafe { sol_get_clock_sysvar(clock.as_mut_ptr().cast()) };
            if rc != 0 {
                return Err(RingError::InvalidInstructionData);
            }
            Ok(clock[0])
        }
        fn rent_minimum_balance(&self, data_len: usize) -> Result<u64, RingError> {
            // The runtime writes a whole `Rent`: 17 bytes of fields and 7 of padding, aligned to 8.
            let mut rent = [0u64; 3];
            let rc = unsafe { sol_get_rent_sysvar(rent.as_mut_ptr().cast()) };
            if rc != 0 {
                return Err(RingError::InvalidInstructionData);
            }
            let mut fields = [0u8; 17];
            fields[..8].copy_from_slice(&rent[0].to_le_bytes());
            fields[8..16].copy_from_slice(&rent[1].to_le_bytes());
            fields[16] = rent[2].to_le_bytes()[0];
            compute_rent_minimum_balance_from_sysvar(&fields, data_len)
        }
        fn sha256(&self, data: &[u8]) -> Result<[u8; 32], RingError> {
            let s = SolSignerSeedC {
                addr: data.as_ptr(),
                len: data.len() as u64,
            };
            let mut out = [0u8; 32];
            let rc = unsafe { sol_sha256(&s, 1, out.as_mut_ptr()) };
            if rc != 0 {
                return Err(RingError::InvalidInstructionData);
            }
            Ok(out)
        }
        fn find_pda(
            &self,
            seeds: &[&[u8]],
            program_id: &[u8; 32],
        ) -> Result<([u8; 32], u8), RingError> {
            crate::pda::find_program_address(seeds, program_id)
        }
        fn invoke_signed(
            &mut self,
            ix: &CpiInstruction,
            account_indices: &[usize],
            signer_seeds: &[&[&[u8]]],
        ) -> Result<(), RingError> {
            let metas: Vec<SolAccountMetaC> = ix
                .accounts
                .iter()
                .map(|m| SolAccountMetaC {
                    pubkey: m.pubkey.as_ptr() as *mut u8,
                    is_writable: m.is_writable,
                    is_signer: m.is_signer,
                })
                .collect();
            let infos: Vec<SolAccountInfoC> = account_indices
                .iter()
                .map(|&idx| {
                    let a = &self.accounts[idx];
                    SolAccountInfoC {
                        key: a.key_ptr as *const u8,
                        lamports: a.lamports_ptr,
                        data_len: a.cur_data_len() as u64,
                        data: a.data_ptr,
                        owner: a.owner_ptr as *const u8,
                        rent_epoch: a.rent_epoch,
                        is_signer: a.is_signer,
                        is_writable: a.is_writable,
                        executable: a.executable,
                    }
                })
                .collect();
            let c_ix = SolInstructionC {
                program_id: ix.program_id.as_ptr(),
                accounts: metas.as_ptr(),
                account_len: metas.len() as u64,
                data: ix.data.as_ptr(),
                data_len: ix.data.len() as u64,
            };
            let seed_vecs: Vec<Vec<SolSignerSeedC>> = signer_seeds
                .iter()
                .map(|group| {
                    group
                        .iter()
                        .map(|s| SolSignerSeedC {
                            addr: s.as_ptr(),
                            len: s.len() as u64,
                        })
                        .collect()
                })
                .collect();
            let outer_seeds: Vec<SolSignerSeedsC> = seed_vecs
                .iter()
                .map(|v| SolSignerSeedsC {
                    addr: v.as_ptr(),
                    len: v.len() as u64,
                })
                .collect();
            let rc = unsafe {
                sol_invoke_signed_c(
                    &c_ix,
                    infos.as_ptr(),
                    infos.len() as u64,
                    outer_seeds.as_ptr(),
                    outer_seeds.len() as u64,
                )
            };
            if rc != 0 {
                return Err(RingError::InvalidCpiProgram);
            }
            Ok(())
        }
        fn bn254_backend(&self) -> &dyn Bn254Backend {
            &self.bn254
        }
        fn pq_backend(&self) -> &dyn PqProofBackend {
            &self.pq
        }
    }

    pub unsafe fn solana_entrypoint(input: *mut u8) -> u64 {
        if input.is_null() {
            return RingError::InvalidInstructionData as u64;
        }
        let mut offset: usize = 0;
        let num_accounts = core::ptr::read_unaligned(input.add(offset) as *const u64) as usize;
        offset += 8;
        let mut accounts: Vec<LiveAccount> = Vec::with_capacity(num_accounts);
        for _ in 0..num_accounts {
            let dup_info = *input.add(offset);
            if dup_info != SBF_NON_DUP_MARKER {
                let dup_idx = dup_info as usize;
                offset += 8;
                if dup_idx >= accounts.len() {
                    return RingError::InvalidInstructionData as u64;
                }
                let src = &accounts[dup_idx];
                accounts.push(LiveAccount {
                    key_ptr: src.key_ptr,
                    owner_ptr: src.owner_ptr,
                    lamports_ptr: src.lamports_ptr,
                    data_ptr: src.data_ptr,
                    original_data_len: src.original_data_len,
                    rent_epoch: src.rent_epoch,
                    is_signer: src.is_signer,
                    is_writable: src.is_writable,
                    executable: src.executable,
                });
                continue;
            }
            let is_signer = *input.add(offset + 1) != 0;
            let is_writable = *input.add(offset + 2) != 0;
            let executable = *input.add(offset + 3) != 0;
            offset += 8;
            let key_ptr = input.add(offset) as *const [u8; 32];
            offset += 32;
            let owner_ptr = input.add(offset) as *const [u8; 32];
            offset += 32;
            let lamports_ptr = input.add(offset) as *mut u64;
            offset += 8;
            let data_len = core::ptr::read_unaligned(input.add(offset) as *const u64) as usize;
            offset += 8;
            let data_ptr = input.add(offset);
            offset += data_len + SBF_MAX_PERMITTED_DATA_INCREASE;
            let rem = offset % SBF_BPF_ALIGN_OF_U128;
            if rem != 0 {
                offset += SBF_BPF_ALIGN_OF_U128 - rem;
            }
            let rent_epoch = core::ptr::read_unaligned(input.add(offset) as *const u64);
            offset += 8;
            accounts.push(LiveAccount {
                key_ptr,
                owner_ptr,
                lamports_ptr,
                data_ptr,
                original_data_len: data_len,
                rent_epoch,
                is_signer,
                is_writable,
                executable,
            });
        }
        let ix_len = core::ptr::read_unaligned(input.add(offset) as *const u64) as usize;
        offset += 8;
        let ix_data = core::slice::from_raw_parts(input.add(offset), ix_len);
        offset += ix_len;
        let program_id = &*(input.add(offset) as *const [u8; 32]);

        let mut rt = LiveSbfRuntime {
            accounts,
            bn254: SolanaAltBn128Backend,
            pq: FailClosedPqBackend,
        };
        match execute_solana_instruction(&mut rt, program_id, ix_data) {
            Ok(()) => 0,
            Err(e) => e as u64,
        }
    }
}

#[cfg(target_os = "solana")]
pub unsafe fn solana_entrypoint(input: *mut u8) -> u64 {
    solana_live::solana_entrypoint(input)
}

/// Solana SBF heap start virtual address (32 KiB default runtime heap).
pub const SBF_HEAP_START_ADDRESS: usize = 0x300000000;
/// Solana SBF default heap size (32 KiB).
pub const SBF_HEAP_LENGTH: usize = 32 * 1024;

/// Pure-safe, host-testable bump allocator cursor advance helper.
/// Returns `Some((aligned_ptr, next_cursor))` if the allocation fits inside `[heap_start, heap_start + heap_len)`.
#[inline]
pub fn bump_alloc_advance(
    cursor: usize,
    size: usize,
    align: usize,
    heap_start: usize,
    heap_len: usize,
) -> Option<(usize, usize)> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let heap_end = heap_start.checked_add(heap_len)?;
    let base = cursor.max(heap_start);
    if base > heap_end {
        return None;
    }
    let rem = base & (align - 1);
    let aligned = if rem == 0 {
        base
    } else {
        base.checked_add(align - rem)?
    };
    let next = aligned.checked_add(size)?;
    if next > heap_end {
        return None;
    }
    Some((aligned, next))
}

#[cfg(all(not(feature = "std"), target_os = "solana"))]
mod solana_global_rt {
    use super::{bump_alloc_advance, SBF_HEAP_LENGTH, SBF_HEAP_START_ADDRESS};
    use core::alloc::{GlobalAlloc, Layout};
    use core::panic::PanicInfo;

    struct SolanaBumpAllocator;

    unsafe impl GlobalAlloc for SolanaBumpAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let pos_ptr = SBF_HEAP_START_ADDRESS as *mut usize;
            let header = core::mem::size_of::<usize>();
            let usable_start = SBF_HEAP_START_ADDRESS + header;
            let usable_len = SBF_HEAP_LENGTH - header;
            let mut pos = *pos_ptr;
            if pos == 0 {
                pos = usable_start;
            }
            match bump_alloc_advance(pos, layout.size(), layout.align(), usable_start, usable_len) {
                Some((aligned, next)) => {
                    *pos_ptr = next;
                    aligned as *mut u8
                }
                None => core::ptr::null_mut(),
            }
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static GLOBAL_ALLOCATOR: SolanaBumpAllocator = SolanaBumpAllocator;

    pipe_privacy_ring::solana_syscalls! {
        fn sol_panic_(file: *const u8, len: u64, line: u64, column: u64) -> !;
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo<'_>) -> ! {
        let msg = b"pipe-privacy-ring-program panic";
        unsafe { sol_panic_(msg.as_ptr(), msg.len() as u64, 0, 0) }
    }
}
