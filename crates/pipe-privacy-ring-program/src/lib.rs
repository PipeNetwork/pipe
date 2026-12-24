//! Hardened `no_std`-compatible Solana SVM / SBF program crate for the Anonymous Privacy Ring.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod instruction;
pub mod pda;
pub mod processor;
pub mod sbf_entry;
pub mod sbf_runtime;

pub use instruction::{
    CompactTransactData, CompactTransactVaultData, PrivacyProgramInstruction,
    COMPACT_TRANSACT_BYTES, COMPACT_TRANSACT_PQ_BYTES, COMPACT_TRANSACT_VAULT_BYTES,
    MAX_VK_CHUNK_BYTES, TAG_ACCEPT_AUTHORITY, TAG_ACTIVATE_PQ_VERIFIER,
    TAG_EMERGENCY_TRIPWIRE_SUNSET, TAG_EXPAND_ROOT_BUFFER, TAG_INITIALIZE, TAG_INITIALIZE_VAULT,
    TAG_INIT_PQ_PROOF_BUFFER, TAG_PROPOSE_AUTHORITY, TAG_PROPOSE_PQ_VERIFIER, TAG_PUBLISH_NOTES,
    TAG_SET_DEPOSITS_PAUSED, TAG_SET_DEPOSIT_LIMITS, TAG_SUNSET_CLASSICAL, TAG_TRANSACT,
    TAG_TRANSACT_PQ, TAG_TRANSACT_VAULT, TAG_UPLOAD_PQ_PROOF_CHUNK, TAG_UPLOAD_VK_CHUNK,
    UPGRADE_PATHS_ENABLED,
};
pub use pda::{
    derive_mint_asset_id_fp, derive_nullifier_pda, derive_pubkey_fr, derive_ring_state_pda,
    derive_root_buffer_pda, derive_vault_pda, find_program_address, sha256_bytes,
};
pub use processor::{
    process_activate_pq_verifier, process_emergency_tripwire_sunset,
    process_emergency_tripwire_sunset_with_challenge, process_init_pq_proof_buffer,
    process_initialize, process_initialize_vault, process_propose_pq_verifier,
    process_sunset_classical, process_transact, process_transact_pq, process_upload_pq_proof_chunk,
    verify_tripwire_witness, NullifierAccountSlot, TransactEnv, TransactReceipt,
    BN254_G1_GENERATOR, BN254_TRIPWIRE_CHALLENGE_G1,
};
pub use sbf_entry::{
    build_spl_token_transfer_checked_ix, dispatch_sbf_instruction,
    verify_transact_account_privileges, SbfAccountMeta, SbfDispatchContext, SbfDispatchOutcome,
};
pub use sbf_runtime::{
    bump_alloc_advance, execute_solana_instruction, parse_spl_mint_and_extensions,
    parse_spl_token_account, CpiAccountMeta, CpiInstruction, SolanaAccountStore, SolanaRuntime,
    SBF_HEAP_LENGTH, SBF_HEAP_START_ADDRESS,
};

#[cfg(target_os = "solana")]
#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
    crate::sbf_runtime::solana_entrypoint(input)
}
