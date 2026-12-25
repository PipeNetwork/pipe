//! Formally verified Anonymous Solana Privacy Ring crate (`no_std` core + `std` node/client).

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod epoch_nullifier;
pub mod error;
pub mod field;
pub mod poseidon;
pub mod poseidon_constants;
pub mod pq_sponge;
pub mod proto_wire;
pub mod r1cs;
pub mod state;
pub mod syscalls;
pub mod utxo;
pub mod verifier;

#[cfg(feature = "std")]
pub mod ceremony;
#[cfg(feature = "std")]
pub mod encryption;
#[cfg(feature = "std")]
pub mod groth16;
#[cfg(feature = "std")]
pub mod onion;
#[cfg(feature = "std")]
pub mod privacy_pass;
#[cfg(feature = "std")]
pub mod prover;
#[cfg(feature = "std")]
pub mod quorum;
#[cfg(feature = "std")]
pub mod sbpf_preverify;
#[cfg(feature = "std")]
pub mod solana_l1;
#[cfg(feature = "std")]
pub mod store;
#[cfg(feature = "std")]
pub mod vrf_route;

/// Fixed note sync bucket size to prevent single-leaf offset fingerprinting.
pub const NOTE_SYNC_BUCKET_SIZE: usize = 64;

pub use error::RingError;
pub use field::{
    is_canonical_fq_be, is_canonical_fr_be, neg_fq_be, Fr, FQ_MODULUS_BE, FR_MODULUS_BE,
};
pub use poseidon::{
    hash_pair, poseidon_perm, poseidon_sponge, DOMAIN_BINDING, DOMAIN_DUMMY_NULLIFIER,
    DOMAIN_MERKLE, DOMAIN_NULLIFIER, DOMAIN_OWNER_PK, DOMAIN_UTXO,
};
pub use state::{
    Groth16ProofBytes, MerkleRootRingBuffer, NullifierMarker, RingState,
    ShieldedTransferInstruction, Token2022Extension, VaultAccountingState,
    SHIELDED_TX_INSTRUCTION_BYTES,
};
pub use utxo::{
    compute_nullifier, dummy_nullifier, owner_pk_hash, real_nullifier, tx_binding_hash, utxo_hash,
    zero_hashes, DenominationPolicy, MerklePath, MerkleTree, PublicInputs, TxContext, Utxo,
    DEFAULT_N_IN, DEFAULT_N_OUT, MAX_N_IN, MAX_N_OUT, MERKLE_DEPTH, ROOT_HISTORY_SIZE,
};
pub use verifier::{
    verify_groth16_proof, verify_shielded_transfer, Bn254Backend, Groth16VerifyingKey,
};
