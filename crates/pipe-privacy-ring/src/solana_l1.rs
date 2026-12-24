//! Live Solana L1 wire transaction builder, Ed25519 signer, canonical PDA derivation,
//! note publication, and zero-`unsafe` account state decoders.
//!
//! Compact `Transact` instruction layout (`634` bytes, fits comfortably inside Solana's `1232`-byte MTU):
//!   `tag(1=2) || proof(256) || merkle_root(32) || nullifiers(128) || out_commitments(128)`
//!   `|| tx_binding_hash(32) || relayer_fee(8) || public_delta_amount(8) || public_delta_asset(32)`
//!   `|| expiry_slot(8) || is_shield(1)`

use crate::encryption::{ENCRYPTED_NOTE_WIRE_LEN, HYBRID_NOTE_WIRE_LEN};
use crate::error::RingError;
use crate::field::Fr;
use crate::state::{
    DepositLimits, Groth16ProofBytes, MerkleRootRingBuffer, NullifierMarker, RingState,
    ShieldedTransferInstruction, VaultAccountingState, BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
    DISCRIMINATOR_NULLIFIER, DISCRIMINATOR_RING_STATE, DISCRIMINATOR_ROOT_BUFFER,
    DISCRIMINATOR_VAULT, MAX_NOTE_CHUNK_BYTES, SEED_NOTE_BOARD, SEED_NULLIFIER, SEED_RING_STATE,
    SEED_ROOT_BUFFER, SEED_VAULT, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID,
};
use crate::utxo::{DEFAULT_N_IN, DEFAULT_N_OUT, MERKLE_DEPTH, ROOT_HISTORY_SIZE};
use crate::verifier::Groth16VerifyingKey;
use curve25519_dalek::edwards::CompressedEdwardsY;
pub use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Maximum Solana UDP/QUIC serialized transaction wire length.
pub const SOLANA_WIRE_MAX_BYTES: usize = 1232;

/// Compute limit requested for one `PublishNotes` transaction (it costs a few hundred units).
pub const PUBLISH_NOTES_COMPUTE_UNITS: u32 = 5_000;

/// Well-known Solana ComputeBudget program ID (`ComputeBudget111111111111111111111111111111`).
pub const COMPUTE_BUDGET_PROGRAM_ID: [u8; 32] = [
    0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32, 0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b, 0xe7,
    0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b, 0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00, 0x00, 0x00,
];
/// Well-known Solana Associated Token Account program ID (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
pub const ASSOCIATED_TOKEN_PROGRAM_ID: [u8; 32] = [
    0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83,
    0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
];

pub const IX_TAG_INITIALIZE: u8 = 0;
pub const IX_TAG_INITIALIZE_VAULT: u8 = 1;
pub const IX_TAG_TRANSACT: u8 = 2;
pub const IX_TAG_PUBLISH_NOTES: u8 = 3;
pub const IX_TAG_SET_DEPOSIT_LIMITS: u8 = 4;
pub const IX_TAG_PROPOSE_PQ_VERIFIER: u8 = 5;
pub const IX_TAG_SUNSET_CLASSICAL: u8 = 6;
pub const IX_TAG_TRANSACT_PQ: u8 = 10;
pub const IX_TAG_ACTIVATE_PQ_VERIFIER: u8 = 11;
pub const IX_TAG_TRANSACT_VAULT: u8 = 12;
pub const IX_TAG_UPLOAD_VK_CHUNK: u8 = 13;
pub const IX_TAG_EXPAND_ROOT_BUFFER: u8 = 14;
pub const IX_TAG_SET_DEPOSITS_PAUSED: u8 = 15;
pub const IX_TAG_PROPOSE_AUTHORITY: u8 = 16;
pub const IX_TAG_ACCEPT_AUTHORITY: u8 = 17;

/// Compact on-chain `Transact` instruction payload (633 bytes + 1-byte tag = 634 bytes).
pub const COMPACT_TRANSACT_DATA_BYTES: usize = 256 + 32 + 128 + 128 + 32 + 8 + 8 + 32 + 8 + 1;
/// Ultra-compact vault-bound `TransactVault` payload (569 bytes + 1-byte tag = 570 bytes):
/// omits `tx_binding_hash` & `public_delta_asset` because the live SBF program derives both
/// from `VaultAccountingState.asset_id_fp` and token-account owners, fitting 14 accounts + 2
/// ComputeBudget instructions inside Solana's `1232`-byte MTU.
pub const COMPACT_TRANSACT_VAULT_DATA_BYTES: usize = 256 + 32 + 128 + 128 + 8 + 8 + 8 + 1;
/// `TransactPq` payload: the compact `Transact` payload without its 256-byte Groth16 proof.
pub const COMPACT_TRANSACT_PQ_DATA_BYTES: usize = COMPACT_TRANSACT_DATA_BYTES - 256;
/// Maximum VK chunk payload per `UploadVkChunk` transaction (fits inside 1232-byte MTU).
pub const MAX_VK_CHUNK_BYTES: usize = 960;
#[derive(Debug, thiserror::Error)]
pub enum SolanaTxError {
    #[error("could not derive off-curve Solana PDA")]
    PdaDerivationFailed,
    #[error("serialized Solana transaction ({0} bytes) exceeds 1232-byte MTU")]
    TransactionTooLarge(usize),
    #[error("invalid Solana account data: {0}")]
    InvalidAccount(&'static str),
    #[error("invalid instruction field: {0}")]
    InvalidField(&'static str),
}

/// Canonical Solana `Pubkey::find_program_address` (SHA-256 + Ed25519 off-curve check).
pub fn find_program_address(
    seeds: &[&[u8]],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), SolanaTxError> {
    for bump in (0..=255u8).rev() {
        let mut h = Sha256::new();
        for seed in seeds {
            h.update(seed);
        }
        h.update([bump]);
        h.update(program_id);
        h.update(b"ProgramDerivedAddress");
        let candidate: [u8; 32] = h.finalize().into();
        if CompressedEdwardsY(candidate).decompress().is_none() {
            return Ok((candidate, bump));
        }
    }
    Err(SolanaTxError::PdaDerivationFailed)
}

pub fn ring_state_pda(program_id: &[u8; 32]) -> Result<([u8; 32], u8), SolanaTxError> {
    find_program_address(&[SEED_RING_STATE, program_id], program_id)
}

pub fn root_buffer_pda(program_id: &[u8; 32]) -> Result<([u8; 32], u8), SolanaTxError> {
    find_program_address(&[SEED_ROOT_BUFFER, program_id], program_id)
}

pub fn nullifier_pda(
    program_id: &[u8; 32],
    nullifier_hash: &[u8; 32],
) -> Result<([u8; 32], u8), SolanaTxError> {
    find_program_address(&[SEED_NULLIFIER, program_id, nullifier_hash], program_id)
}

pub fn vault_pda(program_id: &[u8; 32], mint: &[u8; 32]) -> Result<([u8; 32], u8), SolanaTxError> {
    find_program_address(&[SEED_VAULT, program_id, mint], program_id)
}

/// `ProgramData` account of an upgradeable program; it records the upgrade authority.
pub fn program_data_address(program_id: &[u8; 32]) -> Result<[u8; 32], SolanaTxError> {
    Ok(find_program_address(&[program_id], &BPF_LOADER_UPGRADEABLE_PROGRAM_ID)?.0)
}

pub fn associated_token_address(
    owner: &[u8; 32],
    mint: &[u8; 32],
) -> Result<[u8; 32], SolanaTxError> {
    associated_token_address_for_program(owner, mint, &SPL_TOKEN_PROGRAM_ID)
}

pub fn associated_token_address_for_program(
    owner: &[u8; 32],
    mint: &[u8; 32],
    token_program: &[u8; 32],
) -> Result<[u8; 32], SolanaTxError> {
    let (pda, _) =
        find_program_address(&[owner, token_program, mint], &ASSOCIATED_TOKEN_PROGRAM_ID)?;
    Ok(pda)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolanaAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolanaInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<SolanaAccountMeta>,
    pub data: Vec<u8>,
}

fn push_shortvec(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

/// Build and Ed25519-sign a canonical Solana legacy wire transaction (strictly `<= 1232` bytes).
pub fn build_and_sign_legacy_tx(
    fee_payer: &SigningKey,
    recent_blockhash: [u8; 32],
    instructions: &[SolanaInstruction],
) -> Result<Vec<u8>, SolanaTxError> {
    let fee_payer_pk = fee_payer.verifying_key().to_bytes();

    // Aggregate unique account metas with highest privilege flags.
    let mut metas: Vec<SolanaAccountMeta> = vec![SolanaAccountMeta {
        pubkey: fee_payer_pk,
        is_signer: true,
        is_writable: true,
    }];
    let mut upsert = |pubkey: [u8; 32], is_signer: bool, is_writable: bool| {
        if let Some(m) = metas.iter_mut().find(|m| m.pubkey == pubkey) {
            m.is_signer |= is_signer;
            m.is_writable |= is_writable;
        } else {
            metas.push(SolanaAccountMeta {
                pubkey,
                is_signer,
                is_writable,
            });
        }
    };
    for ix in instructions {
        for acc in &ix.accounts {
            upsert(acc.pubkey, acc.is_signer, acc.is_writable);
        }
        upsert(ix.program_id, false, false);
    }

    // Canonical Solana ordering: fee_payer first, then writable signers, readonly signers,
    // writable non-signers, readonly non-signers.
    let mut ordered = Vec::with_capacity(metas.len());
    ordered.push(metas.remove(0));
    let mut rest = metas;
    rest.sort_by_key(|m| match (m.is_signer, m.is_writable) {
        (true, true) => 0u8,
        (true, false) => 1u8,
        (false, true) => 2u8,
        (false, false) => 3u8,
    });
    ordered.extend(rest);

    let num_required_signatures = ordered.iter().filter(|m| m.is_signer).count() as u8;
    let num_readonly_signed = ordered
        .iter()
        .filter(|m| m.is_signer && !m.is_writable)
        .count() as u8;
    let num_readonly_unsigned = ordered
        .iter()
        .filter(|m| !m.is_signer && !m.is_writable)
        .count() as u8;

    let key_index =
        |pk: &[u8; 32]| -> u8 { ordered.iter().position(|m| &m.pubkey == pk).unwrap() as u8 };

    let mut msg = Vec::with_capacity(512);
    msg.push(num_required_signatures);
    msg.push(num_readonly_signed);
    msg.push(num_readonly_unsigned);
    push_shortvec(&mut msg, ordered.len());
    for m in &ordered {
        msg.extend_from_slice(&m.pubkey);
    }
    msg.extend_from_slice(&recent_blockhash);
    push_shortvec(&mut msg, instructions.len());
    for ix in instructions {
        msg.push(key_index(&ix.program_id));
        push_shortvec(&mut msg, ix.accounts.len());
        for acc in &ix.accounts {
            msg.push(key_index(&acc.pubkey));
        }
        push_shortvec(&mut msg, ix.data.len());
        msg.extend_from_slice(&ix.data);
    }

    let sig = fee_payer.sign(&msg).to_bytes();
    let mut wire = Vec::with_capacity(1 + 64 + msg.len());
    push_shortvec(&mut wire, 1);
    wire.extend_from_slice(&sig);
    wire.extend_from_slice(&msg);

    if wire.len() > SOLANA_WIRE_MAX_BYTES {
        return Err(SolanaTxError::TransactionTooLarge(wire.len()));
    }
    Ok(wire)
}

/// Encode `ShieldedTransferInstruction` into compact 634-byte `Transact` instruction data.
pub fn encode_compact_transact_ix_data(
    ix: &ShieldedTransferInstruction,
) -> Result<Vec<u8>, SolanaTxError> {
    let fee = Fr::from_be_bytes_canonical(&ix.relayer_fee)
        .and_then(|f| f.to_u64_checked())
        .ok_or(SolanaTxError::InvalidField("relayer_fee must fit u64"))?;
    let pamt = Fr::from_be_bytes_canonical(&ix.public_delta_amount)
        .and_then(|f| f.to_u64_checked())
        .ok_or(SolanaTxError::InvalidField(
            "public_delta_amount must fit u64",
        ))?;
    let exp = Fr::from_be_bytes_canonical(&ix.expiry_slot)
        .and_then(|f| f.to_u64_checked())
        .ok_or(SolanaTxError::InvalidField("expiry_slot must fit u64"))?;
    let is_shield = Fr::from_be_bytes_canonical(&ix.is_shield)
        .and_then(|f| f.to_u64_checked())
        .filter(|&v| v <= 1)
        .ok_or(SolanaTxError::InvalidField("is_shield must be 0 or 1"))? as u8;

    let mut data = Vec::with_capacity(1 + COMPACT_TRANSACT_DATA_BYTES);
    data.push(IX_TAG_TRANSACT);
    data.extend_from_slice(&ix.proof.a);
    data.extend_from_slice(&ix.proof.b);
    data.extend_from_slice(&ix.proof.c);
    data.extend_from_slice(&ix.merkle_root);
    for nf in &ix.nullifiers {
        data.extend_from_slice(nf);
    }
    for cm in &ix.out_commitments {
        data.extend_from_slice(cm);
    }
    data.extend_from_slice(&ix.tx_binding_hash);
    data.extend_from_slice(&fee.to_le_bytes());
    data.extend_from_slice(&pamt.to_le_bytes());
    data.extend_from_slice(&ix.public_delta_asset);
    data.extend_from_slice(&exp.to_le_bytes());
    data.push(is_shield);
    debug_assert_eq!(data.len(), 1 + COMPACT_TRANSACT_DATA_BYTES);
    Ok(data)
}

/// What a successful ring instruction did to shielded state, read back from its instruction data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactEffects {
    pub nullifiers: [[u8; 32]; DEFAULT_N_IN],
    pub out_commitments: [[u8; 32]; DEFAULT_N_OUT],
}

/// Decode the nullifiers and output commitments of any `Transact*` instruction.
/// Returns `None` for every other instruction. Only meaningful for instructions that succeeded.
pub fn decode_transact_effects(ix_data: &[u8]) -> Option<TransactEffects> {
    let (&tag, body) = ix_data.split_first()?;
    let nullifiers_at = match tag {
        IX_TAG_TRANSACT if body.len() == COMPACT_TRANSACT_DATA_BYTES => 256 + 32,
        IX_TAG_TRANSACT_VAULT if body.len() == COMPACT_TRANSACT_VAULT_DATA_BYTES => 256 + 32,
        IX_TAG_TRANSACT_PQ if body.len() == COMPACT_TRANSACT_PQ_DATA_BYTES => 32,
        _ => return None,
    };
    let word = |i: usize| -> [u8; 32] {
        let at = nullifiers_at + i * 32;
        body[at..at + 32].try_into().unwrap()
    };
    Some(TransactEffects {
        nullifiers: core::array::from_fn(word),
        out_commitments: core::array::from_fn(|i| word(DEFAULT_N_IN + i)),
    })
}

/// Token accounts required for a vault-bound `TransactVault` SPL Token / Token-2022 transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactVaultAccounts {
    pub mint: [u8; 32],
    pub token_program: [u8; 32],
    pub vault_token_account: [u8; 32],
    pub user_token_account: [u8; 32],
    pub relayer_token_account: Option<[u8; 32]>,
}

/// Encode `ShieldedTransferInstruction` into ultra-compact 570-byte `TransactVault` instruction data.
pub fn encode_compact_transact_vault_ix_data(
    ix: &ShieldedTransferInstruction,
) -> Result<Vec<u8>, SolanaTxError> {
    let fee = Fr::from_be_bytes_canonical(&ix.relayer_fee)
        .and_then(|f| f.to_u64_checked())
        .ok_or(SolanaTxError::InvalidField("relayer_fee must fit u64"))?;
    let pamt = Fr::from_be_bytes_canonical(&ix.public_delta_amount)
        .and_then(|f| f.to_u64_checked())
        .ok_or(SolanaTxError::InvalidField(
            "public_delta_amount must fit u64",
        ))?;
    let exp = Fr::from_be_bytes_canonical(&ix.expiry_slot)
        .and_then(|f| f.to_u64_checked())
        .ok_or(SolanaTxError::InvalidField("expiry_slot must fit u64"))?;
    let is_shield = Fr::from_be_bytes_canonical(&ix.is_shield)
        .and_then(|f| f.to_u64_checked())
        .filter(|&v| v <= 1)
        .ok_or(SolanaTxError::InvalidField("is_shield must be 0 or 1"))? as u8;

    let mut data = Vec::with_capacity(1 + COMPACT_TRANSACT_VAULT_DATA_BYTES);
    data.push(IX_TAG_TRANSACT_VAULT);
    data.extend_from_slice(&ix.proof.a);
    data.extend_from_slice(&ix.proof.b);
    data.extend_from_slice(&ix.proof.c);
    data.extend_from_slice(&ix.merkle_root);
    for nf in &ix.nullifiers {
        data.extend_from_slice(nf);
    }
    for cm in &ix.out_commitments {
        data.extend_from_slice(cm);
    }
    data.extend_from_slice(&fee.to_le_bytes());
    data.extend_from_slice(&pamt.to_le_bytes());
    data.extend_from_slice(&exp.to_le_bytes());
    data.push(is_shield);
    debug_assert_eq!(data.len(), 1 + COMPACT_TRANSACT_VAULT_DATA_BYTES);
    Ok(data)
}

/// Build and sign a complete `<= 1232`-byte Solana pure-transfer `Transact` transaction
/// (with ComputeBudget). Accounts match live SBF `TAG_TRANSACT`:
/// `[fee_payer, ring_state, root_buf, nf0..nf3, system_program]`.
pub fn build_transact_solana_tx(
    fee_payer: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    _unshield_recipient: [u8; 32],
    compute_unit_limit: u32,
    compute_unit_price_micro_lamports: u64,
    ix: &ShieldedTransferInstruction,
) -> Result<Vec<u8>, SolanaTxError> {
    let fee_payer_pk = fee_payer.verifying_key().to_bytes();
    let (ring_state, _) = ring_state_pda(&program_id)?;
    let (root_buf, _) = root_buffer_pda(&program_id)?;
    let mut accounts = vec![
        SolanaAccountMeta {
            pubkey: fee_payer_pk,
            is_signer: true,
            is_writable: true,
        },
        SolanaAccountMeta {
            pubkey: ring_state,
            is_signer: false,
            is_writable: true,
        },
        SolanaAccountMeta {
            pubkey: root_buf,
            is_signer: false,
            is_writable: true,
        },
    ];
    for nf in &ix.nullifiers {
        let (nf_pda, _) = nullifier_pda(&program_id, nf)?;
        accounts.push(SolanaAccountMeta {
            pubkey: nf_pda,
            is_signer: false,
            is_writable: true,
        });
    }
    accounts.push(SolanaAccountMeta {
        pubkey: SYSTEM_PROGRAM_ID,
        is_signer: false,
        is_writable: false,
    });

    let mut limit_data = Vec::with_capacity(5);
    limit_data.push(2u8); // SetComputeUnitLimit
    limit_data.extend_from_slice(&compute_unit_limit.to_le_bytes());

    let mut price_data = Vec::with_capacity(9);
    price_data.push(3u8); // SetComputeUnitPrice
    price_data.extend_from_slice(&compute_unit_price_micro_lamports.to_le_bytes());

    let tx_data = encode_compact_transact_ix_data(ix)?;
    let instructions = vec![
        SolanaInstruction {
            program_id: COMPUTE_BUDGET_PROGRAM_ID,
            accounts: vec![],
            data: limit_data,
        },
        SolanaInstruction {
            program_id: COMPUTE_BUDGET_PROGRAM_ID,
            accounts: vec![],
            data: price_data,
        },
        SolanaInstruction {
            program_id,
            accounts,
            data: tx_data,
        },
    ];
    build_and_sign_legacy_tx(fee_payer, recent_blockhash, &instructions)
}

/// Build and sign a complete `<= 1232`-byte Solana vault-bound `TransactVault` transaction
/// (shield, unshield, or fee-bearing transfer with SPL Token / Token-2022 `TransferChecked` CPIs).
pub fn build_transact_vault_solana_tx(
    fee_payer: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    vault_accounts: &TransactVaultAccounts,
    compute_unit_limit: u32,
    compute_unit_price_micro_lamports: u64,
    ix: &ShieldedTransferInstruction,
) -> Result<Vec<u8>, SolanaTxError> {
    let fee_payer_pk = fee_payer.verifying_key().to_bytes();
    let (ring_state, _) = ring_state_pda(&program_id)?;
    let (root_buf, _) = root_buffer_pda(&program_id)?;
    let (vault_addr, _) = vault_pda(&program_id, &vault_accounts.mint)?;
    let mut accounts = vec![
        SolanaAccountMeta {
            pubkey: fee_payer_pk,
            is_signer: true,
            is_writable: true,
        },
        SolanaAccountMeta {
            pubkey: ring_state,
            is_signer: false,
            is_writable: true,
        },
        SolanaAccountMeta {
            pubkey: root_buf,
            is_signer: false,
            is_writable: true,
        },
    ];
    for nf in &ix.nullifiers {
        let (nf_pda, _) = nullifier_pda(&program_id, nf)?;
        accounts.push(SolanaAccountMeta {
            pubkey: nf_pda,
            is_signer: false,
            is_writable: true,
        });
    }
    accounts.extend_from_slice(&[
        SolanaAccountMeta {
            pubkey: SYSTEM_PROGRAM_ID,
            is_signer: false,
            is_writable: false,
        },
        SolanaAccountMeta {
            pubkey: vault_addr,
            is_signer: false,
            is_writable: true,
        },
        SolanaAccountMeta {
            pubkey: vault_accounts.vault_token_account,
            is_signer: false,
            is_writable: true,
        },
        SolanaAccountMeta {
            pubkey: vault_accounts.mint,
            is_signer: false,
            is_writable: false,
        },
        SolanaAccountMeta {
            pubkey: vault_accounts.token_program,
            is_signer: false,
            is_writable: false,
        },
        SolanaAccountMeta {
            pubkey: vault_accounts.user_token_account,
            is_signer: false,
            is_writable: true,
        },
    ]);
    if let Some(relayer_ta) = vault_accounts.relayer_token_account {
        accounts.push(SolanaAccountMeta {
            pubkey: relayer_ta,
            is_signer: false,
            is_writable: true,
        });
    }

    let mut limit_data = Vec::with_capacity(5);
    limit_data.push(2u8); // SetComputeUnitLimit
    limit_data.extend_from_slice(&compute_unit_limit.to_le_bytes());

    let mut price_data = Vec::with_capacity(9);
    price_data.push(3u8); // SetComputeUnitPrice
    price_data.extend_from_slice(&compute_unit_price_micro_lamports.to_le_bytes());

    let tx_data = encode_compact_transact_vault_ix_data(ix)?;
    let instructions = vec![
        SolanaInstruction {
            program_id: COMPUTE_BUDGET_PROGRAM_ID,
            accounts: vec![],
            data: limit_data,
        },
        SolanaInstruction {
            program_id: COMPUTE_BUDGET_PROGRAM_ID,
            accounts: vec![],
            data: price_data,
        },
        SolanaInstruction {
            program_id,
            accounts,
            data: tx_data,
        },
    ];
    build_and_sign_legacy_tx(fee_payer, recent_blockhash, &instructions)
}

/// Build and sign an `ExpandRootBuffer` setup transaction (grows `root_buffer` PDA in 10 KiB steps
/// up to `32,800` bytes).
pub fn build_expand_root_buffer_solana_tx(
    payer: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
) -> Result<Vec<u8>, SolanaTxError> {
    let payer_pk = payer.verifying_key().to_bytes();
    let (root_buf, _) = root_buffer_pda(&program_id)?;
    let ix = SolanaInstruction {
        program_id,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: payer_pk,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: root_buf,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: SYSTEM_PROGRAM_ID,
                is_signer: false,
                is_writable: false,
            },
        ],
        data: vec![IX_TAG_EXPAND_ROOT_BUFFER],
    };
    build_and_sign_legacy_tx(payer, recent_blockhash, &[ix])
}

/// Build and sign an `ExpandRootBuffer` setup transaction tagged with a distinct
/// `ComputeBudget::SetComputeUnitLimit(200_000 + step)` instruction so all 4 expand
/// transactions carry pairwise-distinct Solana signatures even under one `recent_blockhash`.
pub fn build_expand_root_buffer_solana_tx_step(
    payer: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    step: u8,
) -> Result<Vec<u8>, SolanaTxError> {
    let payer_pk = payer.verifying_key().to_bytes();
    let (root_buf, _) = root_buffer_pda(&program_id)?;
    let mut limit_data = Vec::with_capacity(5);
    limit_data.push(2u8); // SetComputeUnitLimit
    limit_data.extend_from_slice(&(200_000u32 + u32::from(step)).to_le_bytes());
    let cb_ix = SolanaInstruction {
        program_id: COMPUTE_BUDGET_PROGRAM_ID,
        accounts: vec![],
        data: limit_data,
    };
    let ix = SolanaInstruction {
        program_id,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: payer_pk,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: root_buf,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: SYSTEM_PROGRAM_ID,
                is_signer: false,
                is_writable: false,
            },
        ],
        data: vec![IX_TAG_EXPAND_ROOT_BUFFER],
    };
    build_and_sign_legacy_tx(payer, recent_blockhash, &[cb_ix, ix])
}

/// Build and sign an `Initialize` setup transaction (`ring_state` PDA + expanded `root_buffer`).
/// `payer_authority` must be the program's current upgrade authority.
pub fn build_initialize_solana_tx(
    payer_authority: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    vk_hash: [u8; 32],
    upgrade_authority: [u8; 32],
    min_migration_slots: u64,
    denomination_policy: u8,
) -> Result<Vec<u8>, SolanaTxError> {
    let payer_pk = payer_authority.verifying_key().to_bytes();
    let (ring_state, _) = ring_state_pda(&program_id)?;
    let (root_buf, _) = root_buffer_pda(&program_id)?;
    let mut data = Vec::with_capacity(74);
    data.push(IX_TAG_INITIALIZE);
    data.extend_from_slice(&vk_hash);
    data.extend_from_slice(&upgrade_authority);
    data.extend_from_slice(&min_migration_slots.to_le_bytes());
    data.push(denomination_policy);
    let ix = SolanaInstruction {
        program_id,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: payer_pk,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: ring_state,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: root_buf,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: SYSTEM_PROGRAM_ID,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: program_data_address(&program_id)?,
                is_signer: false,
                is_writable: false,
            },
        ],
        data,
    };
    build_and_sign_legacy_tx(payer_authority, recent_blockhash, &[ix])
}

/// Build and sign chunked `UploadVkChunk` transactions uploading a `1216`-byte `(4, 4)` VK into `ring_state`.
pub fn build_upload_vk_chunk_solana_txs(
    authority: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    vk: &Groth16VerifyingKey,
) -> Result<Vec<Vec<u8>>, SolanaTxError> {
    let wire = vk
        .to_wire_bytes_4x4()
        .map_err(|_| SolanaTxError::InvalidField("invalid 4x4 verifying key"))?;
    let auth_pk = authority.verifying_key().to_bytes();
    let (ring_state, _) = ring_state_pda(&program_id)?;
    let mut txs = Vec::new();
    let mut offset = 0usize;
    while offset < wire.len() {
        let end = (offset + MAX_VK_CHUNK_BYTES).min(wire.len());
        let mut data = Vec::with_capacity(3 + (end - offset));
        data.push(IX_TAG_UPLOAD_VK_CHUNK);
        data.extend_from_slice(&(offset as u16).to_le_bytes());
        data.extend_from_slice(&wire[offset..end]);
        let ix = SolanaInstruction {
            program_id,
            accounts: vec![
                SolanaAccountMeta {
                    pubkey: auth_pk,
                    is_signer: true,
                    is_writable: true,
                },
                SolanaAccountMeta {
                    pubkey: ring_state,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data,
        };
        txs.push(build_and_sign_legacy_tx(
            authority,
            recent_blockhash,
            &[ix],
        )?);
        offset = end;
    }
    Ok(txs)
}

/// Build and sign an `InitializeVault` setup transaction for an SPL Token or Token-2022 mint.
#[allow(clippy::too_many_arguments)]
pub fn build_initialize_vault_solana_tx(
    authority_payer: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    mint: [u8; 32],
    vault_token_account: [u8; 32],
    token_program: [u8; 32],
    allow_verified_fee_delta: bool,
    limits: &DepositLimits,
) -> Result<Vec<u8>, SolanaTxError> {
    let payer_pk = authority_payer.verifying_key().to_bytes();
    let (ring_state, _) = ring_state_pda(&program_id)?;
    let (vault_addr, _) = vault_pda(&program_id, &mint)?;
    let mut data = Vec::with_capacity(66 + DepositLimits::WIRE_LEN);
    data.push(IX_TAG_INITIALIZE_VAULT);
    data.extend_from_slice(&mint);
    data.extend_from_slice(&token_program);
    data.push(u8::from(allow_verified_fee_delta));
    data.extend_from_slice(&limits.to_bytes());
    let ix = SolanaInstruction {
        program_id,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: payer_pk,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: ring_state,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: vault_addr,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: vault_token_account,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: token_program,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: SYSTEM_PROGRAM_ID,
                is_signer: false,
                is_writable: false,
            },
        ],
        data,
    };
    build_and_sign_legacy_tx(authority_payer, recent_blockhash, &[ix])
}

/// Instructions reserved to the ring authority. (The guardian may pause, the pending authority
/// accepts.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminAction {
    SetDepositLimits {
        mint: [u8; 32],
        limits: DepositLimits,
    },
    SetDepositsPaused {
        mint: [u8; 32],
        paused: bool,
    },
    /// Offer control of the ring to another key; all zeros withdraws the offer.
    ProposeAuthority([u8; 32]),
    AcceptAuthority,
}

impl AdminAction {
    /// The instruction for `signer`, e.g. to propose it to a multisig.
    pub fn instruction(
        &self,
        program_id: &[u8; 32],
        signer: &[u8; 32],
    ) -> Result<SolanaInstruction, SolanaTxError> {
        let ring = ring_state_pda(program_id)?.0;
        let (vault_mint, data) = match self {
            Self::SetDepositLimits { mint, limits } => (
                Some(mint),
                [&[IX_TAG_SET_DEPOSIT_LIMITS][..], &limits.to_bytes()].concat(),
            ),
            Self::SetDepositsPaused { mint, paused } => (
                Some(mint),
                vec![IX_TAG_SET_DEPOSITS_PAUSED, u8::from(*paused)],
            ),
            Self::ProposeAuthority(key) => (None, [&[IX_TAG_PROPOSE_AUTHORITY][..], key].concat()),
            Self::AcceptAuthority => (None, vec![IX_TAG_ACCEPT_AUTHORITY]),
        };
        let meta = |pubkey, is_signer, is_writable| SolanaAccountMeta {
            pubkey,
            is_signer,
            is_writable,
        };
        let mut accounts = vec![
            meta(*signer, true, false),
            meta(ring, false, vault_mint.is_none()),
        ];
        if let Some(mint) = vault_mint {
            accounts.push(meta(vault_pda(program_id, mint)?.0, false, true));
        }
        Ok(SolanaInstruction {
            program_id: *program_id,
            accounts,
            data,
        })
    }
}

/// Address under which `PublishNotes` transactions can be listed.
pub fn note_board_address(program_id: &[u8; 32]) -> Result<[u8; 32], SolanaTxError> {
    Ok(find_program_address(&[SEED_NOTE_BOARD, program_id], program_id)?.0)
}

/// The encrypted notes of one transfer: `DEFAULT_N_OUT` equally long ciphertexts in output order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteBundle {
    /// First nullifier of the transfer. Unique per successful transfer.
    pub first_nullifier: [u8; 32],
    /// `1`: X25519 (`EncryptedNotePayload`), `2`: hybrid (`HybridEncryptedNotePayload`).
    pub note_version: u8,
    pub bytes: Vec<u8>,
}

impl NoteBundle {
    fn note_len(note_version: u8) -> Option<usize> {
        match note_version {
            1 => Some(ENCRYPTED_NOTE_WIRE_LEN),
            2 => Some(HYBRID_NOTE_WIRE_LEN),
            _ => None,
        }
    }

    /// Wire bytes of the ciphertext for output `i`.
    pub fn note(&self, i: usize) -> Option<&[u8]> {
        let len = Self::note_len(self.note_version)?;
        self.bytes.get(i * len..(i + 1) * len)
    }
}

/// Collects `PublishNotes` chunks until a bundle is complete.
///
/// Anybody can publish chunks for any transfer, so chunks of different fee payers are never mixed
/// and a bundle proves nothing by itself: only decryption against the commitment does.
#[derive(Default)]
pub struct NoteBundleAssembler {
    partial: HashMap<BundleKey, BTreeMap<u8, Vec<u8>>>,
    order: VecDeque<BundleKey>,
}

/// `(fee payer, first nullifier, note version)`.
type BundleKey = ([u8; 32], [u8; 32], u8);

impl NoteBundleAssembler {
    /// Bound on incomplete bundles kept. The oldest is dropped first.
    pub const MAX_PARTIAL: usize = 16_384;

    /// Add one instruction. Returns the bundle when this was its last missing chunk.
    pub fn push(&mut self, fee_payer: &[u8; 32], ix_data: &[u8]) -> Option<NoteBundle> {
        let body = ix_data.strip_prefix(&[IX_TAG_PUBLISH_NOTES])?;
        let first_nullifier: [u8; 32] = body.get(..32)?.try_into().ok()?;
        let (&note_version, &index) = (body.get(32)?, body.get(33)?);
        let chunk = &body[34..];
        let total = NoteBundle::note_len(note_version)? * DEFAULT_N_OUT;
        let start = usize::from(index) * MAX_NOTE_CHUNK_BYTES;
        if start >= total || chunk.len() != MAX_NOTE_CHUNK_BYTES.min(total - start) {
            return None;
        }
        let key = (*fee_payer, first_nullifier, note_version);
        if !self.partial.contains_key(&key) {
            self.order.push_back(key);
            while self.order.len() > Self::MAX_PARTIAL {
                if let Some(old) = self.order.pop_front() {
                    self.partial.remove(&old);
                }
            }
        }
        let chunks = self.partial.entry(key).or_default();
        chunks.insert(index, chunk.to_vec());
        if chunks.len() != total.div_ceil(MAX_NOTE_CHUNK_BYTES) {
            return None;
        }
        let bytes = self.partial.remove(&key)?.into_values().flatten().collect();
        self.order.retain(|k| *k != key);
        Some(NoteBundle {
            first_nullifier,
            note_version,
            bytes,
        })
    }
}

/// Build the transactions that put a transfer's encrypted notes on chain. They are independent of
/// each other and may land in any order.
pub fn build_publish_notes_solana_txs(
    fee_payer: &SigningKey,
    recent_blockhash: [u8; 32],
    program_id: [u8; 32],
    bundle: &NoteBundle,
    compute_unit_price_micro_lamports: u64,
) -> Result<Vec<Vec<u8>>, SolanaTxError> {
    let expected = NoteBundle::note_len(bundle.note_version).map(|n| n * DEFAULT_N_OUT);
    if expected != Some(bundle.bytes.len()) {
        return Err(SolanaTxError::InvalidField("note bundle length"));
    }
    let board = note_board_address(&program_id)?;
    let mut price = vec![3u8]; // SetComputeUnitPrice
    price.extend_from_slice(&compute_unit_price_micro_lamports.to_le_bytes());
    let mut limit = vec![2u8]; // SetComputeUnitLimit
    limit.extend_from_slice(&PUBLISH_NOTES_COMPUTE_UNITS.to_le_bytes());
    let compute_budget = |data| SolanaInstruction {
        program_id: COMPUTE_BUDGET_PROGRAM_ID,
        accounts: Vec::new(),
        data,
    };
    let budget = [compute_budget(limit), compute_budget(price)];
    bundle
        .bytes
        .chunks(MAX_NOTE_CHUNK_BYTES)
        .enumerate()
        .map(|(index, chunk)| {
            let mut data = Vec::with_capacity(35 + chunk.len());
            data.push(IX_TAG_PUBLISH_NOTES);
            data.extend_from_slice(&bundle.first_nullifier);
            data.push(bundle.note_version);
            data.push(index as u8);
            data.extend_from_slice(chunk);
            let publish = SolanaInstruction {
                program_id,
                accounts: vec![SolanaAccountMeta {
                    pubkey: board,
                    is_signer: false,
                    is_writable: false,
                }],
                data,
            };
            let [limit, price] = budget.clone();
            build_and_sign_legacy_tx(fee_payer, recent_blockhash, &[limit, price, publish])
        })
        .collect()
}

/// Decode a vault account.
pub fn decode_vault_account(bytes: &[u8]) -> Result<VaultAccountingState, SolanaTxError> {
    VaultAccountingState::from_bytes(bytes)
        .ok()
        .filter(|v| v.discriminator == DISCRIMINATOR_VAULT)
        .ok_or(SolanaTxError::InvalidAccount("vault account"))
}

/// Decode on-chain `MerkleRootRingBuffer` account bytes (zero `unsafe`).
pub fn decode_root_buffer_account(bytes: &[u8]) -> Result<MerkleRootRingBuffer, SolanaTxError> {
    const EXPECTED: usize = 8 + 4 + 4 + 16 + 32 * ROOT_HISTORY_SIZE;
    if bytes.len() < EXPECTED {
        return Err(SolanaTxError::InvalidAccount("root buffer truncated"));
    }
    if bytes[0..8] != DISCRIMINATOR_ROOT_BUFFER {
        return Err(SolanaTxError::InvalidAccount(
            "root buffer discriminator mismatch",
        ));
    }
    let mut buf = MerkleRootRingBuffer {
        discriminator: DISCRIMINATOR_ROOT_BUFFER,
        head_index: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        count: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        _pad: bytes[16..32].try_into().unwrap(),
        roots: [[0u8; 32]; ROOT_HISTORY_SIZE],
    };
    let mut off = 32;
    for slot in &mut buf.roots {
        slot.copy_from_slice(&bytes[off..off + 32]);
        off += 32;
    }
    Ok(buf)
}

/// Decode on-chain `NullifierMarker` account bytes (zero `unsafe`).
pub fn decode_nullifier_marker_account(bytes: &[u8]) -> Result<NullifierMarker, SolanaTxError> {
    if bytes.len() < NullifierMarker::SERIALIZED_LEN {
        return Err(SolanaTxError::InvalidAccount("nullifier marker truncated"));
    }
    if bytes[0..8] != DISCRIMINATOR_NULLIFIER {
        return Err(SolanaTxError::InvalidAccount(
            "nullifier discriminator mismatch",
        ));
    }
    NullifierMarker::from_bytes(&bytes[..NullifierMarker::SERIALIZED_LEN])
        .map_err(|_| SolanaTxError::InvalidAccount("malformed nullifier marker"))
}

/// Decode key metadata fields from an on-chain `RingState` account (`next_leaf_index`, `current_root`, `vk_hash`, `pq_vk_hash`, `upgrade_authority`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedRingStateSummary {
    pub version: u8,
    pub denomination_policy: u8,
    pub initialized: u8,
    pub verifier_mode: u8,
    pub classical_sunset: u8,
    pub pq_verifier_active: u8,
    pub ring_program_id: [u8; 32],
    pub ring_program_id_fp: [u8; 32],
    pub vk_hash: [u8; 32],
    pub pq_vk_hash: [u8; 32],
    pub pending_pq_vk_hash: [u8; 32],
    pub upgrade_authority: [u8; 32],
    pub pq_proposal_slot: u64,
    pub pq_upgrade_slot: u64,
    pub min_migration_slots: u64,
    pub next_leaf_index: u64,
    pub total_nullifiers_spent: u64,
    pub current_root: [u8; 32],
    pub pending_authority: [u8; 32],
}

pub fn decode_ring_state_account(bytes: &[u8]) -> Result<DecodedRingStateSummary, SolanaTxError> {
    if bytes.len() < RingState::SERIALIZED_LEN {
        return Err(SolanaTxError::InvalidAccount("ring state truncated"));
    }
    if bytes[0..8] != DISCRIMINATOR_RING_STATE {
        return Err(SolanaTxError::InvalidAccount(
            "ring state discriminator mismatch",
        ));
    }
    let read32 = |off: usize| -> [u8; 32] { bytes[off..off + 32].try_into().unwrap() };
    let read64 =
        |off: usize| -> u64 { u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) };
    Ok(DecodedRingStateSummary {
        version: bytes[8],
        denomination_policy: bytes[9],
        initialized: bytes[12],
        verifier_mode: bytes[13],
        classical_sunset: bytes[14],
        pq_verifier_active: bytes[15],
        ring_program_id: read32(16),
        ring_program_id_fp: read32(48),
        vk_hash: read32(80),
        pq_vk_hash: read32(112),
        pending_pq_vk_hash: read32(144),
        upgrade_authority: read32(176),
        pq_proposal_slot: read64(208),
        pq_upgrade_slot: read64(216),
        min_migration_slots: read64(224),
        next_leaf_index: read64(232),
        total_nullifiers_spent: read64(240),
        current_root: read32(248 + 32 * MERKLE_DEPTH),
        pending_authority: read32(280 + 32 * MERKLE_DEPTH),
    })
}

/// Parse a `Groth16ProofBytes` helper from raw slice.
pub fn parse_proof_256(bytes: &[u8]) -> Result<Groth16ProofBytes, RingError> {
    if bytes.len() != 256 {
        return Err(RingError::InvalidInstructionData);
    }
    let arr: [u8; 256] = bytes.try_into().unwrap();
    Ok(Groth16ProofBytes::from_bytes(&arr))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedLegacyInstruction {
    pub program_id_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedLegacyTx {
    pub signatures: Vec<[u8; 64]>,
    pub num_required_signatures: u8,
    pub num_readonly_signed: u8,
    pub num_readonly_unsigned: u8,
    pub account_keys: Vec<[u8; 32]>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<DecodedLegacyInstruction>,
}

impl DecodedLegacyTx {
    pub fn is_signer(&self, key_index: usize) -> bool {
        key_index < self.num_required_signatures as usize
    }

    pub fn is_writable(&self, key_index: usize) -> bool {
        let req = self.num_required_signatures as usize;
        let ro_signed = self.num_readonly_signed as usize;
        let ro_unsigned = self.num_readonly_unsigned as usize;
        let total = self.account_keys.len();
        if key_index >= total {
            return false;
        }
        if key_index < req {
            key_index < req.saturating_sub(ro_signed)
        } else {
            key_index < total.saturating_sub(ro_unsigned)
        }
    }
}

fn read_shortvec(data: &[u8], off: &mut usize) -> Result<usize, SolanaTxError> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        if *off >= data.len() || shift > 21 {
            return Err(SolanaTxError::InvalidAccount("truncated shortvec"));
        }
        let b = data[*off];
        *off += 1;
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Zero-`unsafe` legacy Solana wire transaction decoder that verifies every required Ed25519 signature.
pub fn decode_legacy_solana_tx(wire: &[u8]) -> Result<DecodedLegacyTx, SolanaTxError> {
    if wire.len() > SOLANA_WIRE_MAX_BYTES {
        return Err(SolanaTxError::TransactionTooLarge(wire.len()));
    }
    let mut off = 0usize;
    let sig_count = read_shortvec(wire, &mut off)?;
    if sig_count == 0 {
        return Err(SolanaTxError::InvalidField("missing signatures"));
    }
    let mut signatures = Vec::with_capacity(sig_count);
    for _ in 0..sig_count {
        if off + 64 > wire.len() {
            return Err(SolanaTxError::InvalidAccount("truncated signature"));
        }
        let sig: [u8; 64] = wire[off..off + 64].try_into().unwrap();
        signatures.push(sig);
        off += 64;
    }
    let msg = &wire[off..];
    if msg.len() < 3 {
        return Err(SolanaTxError::InvalidAccount("truncated tx message header"));
    }
    let mut moff = 0usize;
    let num_required_signatures = msg[moff];
    let num_readonly_signed = msg[moff + 1];
    let num_readonly_unsigned = msg[moff + 2];
    moff += 3;
    if num_required_signatures as usize != sig_count {
        return Err(SolanaTxError::InvalidField(
            "signature count does not match header",
        ));
    }
    let key_count = read_shortvec(msg, &mut moff)?;
    if key_count < sig_count {
        return Err(SolanaTxError::InvalidField(
            "fewer account keys than signers",
        ));
    }
    if num_readonly_signed > num_required_signatures {
        return Err(SolanaTxError::InvalidField(
            "num_readonly_signed exceeds num_required_signatures",
        ));
    }
    if num_readonly_unsigned as usize > key_count.saturating_sub(num_required_signatures as usize) {
        return Err(SolanaTxError::InvalidField(
            "num_readonly_unsigned exceeds unsigned account count",
        ));
    }
    let mut account_keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        if moff + 32 > msg.len() {
            return Err(SolanaTxError::InvalidAccount("truncated account key"));
        }
        let pk: [u8; 32] = msg[moff..moff + 32].try_into().unwrap();
        if account_keys.contains(&pk) {
            return Err(SolanaTxError::InvalidField(
                "duplicate account key in legacy tx",
            ));
        }
        account_keys.push(pk);
        moff += 32;
    }
    for (i, sig_bytes) in signatures.iter().enumerate() {
        let vk = VerifyingKey::from_bytes(&account_keys[i])
            .map_err(|_| SolanaTxError::InvalidField("invalid signer ed25519 pubkey"))?;
        vk.verify(msg, &Signature::from_bytes(sig_bytes))
            .map_err(|_| SolanaTxError::InvalidField("ed25519 tx signature verification failed"))?;
    }
    if moff + 32 > msg.len() {
        return Err(SolanaTxError::InvalidAccount("truncated recent blockhash"));
    }
    let recent_blockhash: [u8; 32] = msg[moff..moff + 32].try_into().unwrap();
    moff += 32;
    let ix_count = read_shortvec(msg, &mut moff)?;
    let mut instructions = Vec::with_capacity(ix_count);
    for _ in 0..ix_count {
        if moff >= msg.len() {
            return Err(SolanaTxError::InvalidAccount("truncated ix program index"));
        }
        let program_id_index = msg[moff];
        moff += 1;
        if program_id_index as usize >= key_count {
            return Err(SolanaTxError::InvalidField(
                "ix program index out of bounds",
            ));
        }
        let acc_count = read_shortvec(msg, &mut moff)?;
        if moff + acc_count > msg.len() {
            return Err(SolanaTxError::InvalidAccount("truncated ix accounts"));
        }
        let accounts = msg[moff..moff + acc_count].to_vec();
        moff += acc_count;
        if accounts.iter().any(|&idx| idx as usize >= key_count) {
            return Err(SolanaTxError::InvalidField(
                "ix account index out of bounds",
            ));
        }
        let data_len = read_shortvec(msg, &mut moff)?;
        if moff + data_len > msg.len() {
            return Err(SolanaTxError::InvalidAccount("truncated ix data"));
        }
        let data = msg[moff..moff + data_len].to_vec();
        moff += data_len;
        instructions.push(DecodedLegacyInstruction {
            program_id_index,
            accounts,
            data,
        });
    }
    if moff != msg.len() {
        return Err(SolanaTxError::InvalidField("trailing bytes in tx message"));
    }
    Ok(DecodedLegacyTx {
        signatures,
        num_required_signatures,
        num_readonly_signed,
        num_readonly_unsigned,
        account_keys,
        recent_blockhash,
        instructions,
    })
}
