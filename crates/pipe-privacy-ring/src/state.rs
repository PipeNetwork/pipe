//! `#[repr(C)]` zero-copy account layouts for Solana SVM with ZERO `unsafe` code.
//!
//! Every struct has explicit padding bytes verified by compile-time `size_of` / `align_of`
//! assertions, matching Lean 4 `AnonRing.SbpfBridge` byte-for-byte.

use crate::error::RingError;
use crate::field::Fr;
use crate::poseidon::hash_pair;
use crate::utxo::{
    zero_hashes, DenominationPolicy, DEFAULT_N_IN, DEFAULT_N_OUT, MERKLE_DEPTH, ROOT_HISTORY_SIZE,
};
use subtle::ConstantTimeEq;

#[cfg(feature = "std")]
use sha2::{Digest, Sha256};

/// Account type discriminators (8-byte domain-separated tags).
pub const DISCRIMINATOR_RING_STATE: [u8; 8] = *b"ARNGSTAT";
pub const DISCRIMINATOR_ROOT_BUFFER: [u8; 8] = *b"ARNGROOT";
pub const DISCRIMINATOR_NULLIFIER: [u8; 8] = *b"ARNGNULL";
pub const DISCRIMINATOR_VAULT: [u8; 8] = *b"ARNGVULT";
pub const DISCRIMINATOR_PQ_PROOF_BUFFER: [u8; 8] = *b"ARNGPQBF";

/// Default minimum slots that `DUAL_MIGRATION` must remain active before ordinary sunset (~1 day on Solana).
pub const DEFAULT_MIN_MIGRATION_SLOTS: u64 = 216_000;
/// Maximum size of a chunked post-quantum proof buffer account (STARK/WHIR/lattice proofs).
pub const MAX_PQ_PROOF_BYTES: usize = 65_536;
/// Maximum chunk payload bytes per Solana `<= 1232`-byte transaction.
pub const MAX_PQ_CHUNK_BYTES: usize = 960;

/// PDA seed prefixes.
pub const SEED_RING_STATE: &[u8] = b"ring_state";
pub const SEED_ROOT_BUFFER: &[u8] = b"root_buffer";
pub const SEED_NULLIFIER: &[u8] = b"nullifier";
pub const SEED_VAULT: &[u8] = b"vault";
/// Encrypted-note bytes carried by one `PublishNotes` instruction (fits a 1232-byte transaction).
pub const MAX_NOTE_CHUNK_BYTES: usize = 900;
/// Address that `PublishNotes` transactions mention, so they can be listed. Never created.
pub const SEED_NOTE_BOARD: &[u8] = b"note_board";

/// Upgradeable BPF loader program ID (`BPFLoaderUpgradeab1e11111111111111111111111`).
pub const BPF_LOADER_UPGRADEABLE_PROGRAM_ID: [u8; 32] = [
    0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0xb0, 0xe2, 0x10, 0x15, 0x3e, 0xf7, 0x63, 0xae, 0x2b,
    0x00, 0xc2, 0xb9, 0x3d, 0x16, 0xc1, 0x24, 0xd2, 0xc0, 0x53, 0x7a, 0x10, 0x04, 0x80, 0x00, 0x00,
];
/// Well-known Solana System Program ID (placeholder for host simulation).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
/// Standard SPL Token Program ID bytes (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_ID: [u8; 32] = [
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
];
/// SPL Token-2022 Program ID bytes (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const TOKEN_2022_PROGRAM_ID: [u8; 32] = [
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xca, 0x9b,
    0xda, 0xb3, 0x90, 0x6c, 0xe1, 0x8c, 0xf9, 0x97, 0x0c, 0xd7, 0xd9, 0xbe, 0x99, 0x00, 0x00, 0x01,
];

/// Verifier lifecycle modes supporting clean post-quantum migration & classical sunset.
/// From this many leaves on, three quarters of the tree, the program accepts only withdrawals: after
/// 12.6 million transactions, with room for 4.2 million more.
pub const WITHDRAWALS_ONLY_FROM_LEAF: u64 = 3 << (MERKLE_DEPTH - 2);

pub const VERIFIER_MODE_V1_GROTH16_ONLY: u8 = 1;
pub const VERIFIER_MODE_DUAL_MIGRATION: u8 = 2;
pub const VERIFIER_MODE_V2_PQ_ONLY: u8 = 3;

/// Global zero-copy Privacy Ring state (`PDA: ["ring_state", ring_program_id]`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RingState {
    pub discriminator: [u8; 8],
    pub version: u8,
    pub denomination_policy: u8,
    /// Explicit CPI reentrancy guard (`0` = idle, `1` = executing).
    pub in_flight: u8,
    pub bump: u8,
    pub initialized: u8,
    /// Active verifier mode (`VERIFIER_MODE_*`).
    pub verifier_mode: u8,
    /// Irreversible classical Groth16 sunset flag (`1` = v1 Groth16 permanently disabled).
    pub classical_sunset: u8,
    /// `1` once a real v2 PQ verifier key has been registered and activated.
    pub pq_verifier_active: u8,
    pub ring_program_id: [u8; 32],
    /// Canonical `Fr` representation of `ring_program_id` checked inside every proof.
    pub ring_program_id_fp: [u8; 32],
    /// SHA-256 hash of the immutable v1 Groth16 verifying key.
    pub vk_hash: [u8; 32],
    /// SHA-256 hash of the active v2 post-quantum verifying key (all-zero until activated).
    pub pq_vk_hash: [u8; 32],
    /// SHA-256 hash of a proposed v2 PQ verifying key waiting out `min_migration_slots` timelock.
    pub pending_pq_vk_hash: [u8; 32],
    /// Governance authority (ideally threshold ML-DSA / multisig PDA) allowed to manage migration.
    pub upgrade_authority: [u8; 32],
    /// Slot at which `propose_pq_verifier_upgrade` queued `pending_pq_vk_hash`.
    pub pq_proposal_slot: u64,
    /// Slot at which `activate_pq_verifier_migration` entered dual mode.
    pub pq_upgrade_slot: u64,
    /// Minimum grace period slots required before ordinary `sunset_classical_groth16`.
    pub min_migration_slots: u64,
    /// Next Merkle leaf index (`< 2^26`).
    pub next_leaf_index: u64,
    pub total_nullifiers_spent: u64,
    /// Incremental depth-26 Poseidon Merkle frontier subtrees.
    pub filled_subtrees: [[u8; 32]; MERKLE_DEPTH],
    /// Current tip Merkle root (canonical BE `< p`).
    pub current_root: [u8; 32],
    /// Key that may take over `upgrade_authority` by signing `AcceptAuthority` (zero: none).
    pub pending_authority: [u8; 32],
}

impl Default for RingState {
    fn default() -> Self {
        Self {
            discriminator: [0u8; 8],
            version: 0,
            denomination_policy: 0,
            in_flight: 0,
            bump: 0,
            initialized: 0,
            verifier_mode: 0,
            classical_sunset: 0,
            pq_verifier_active: 0,
            ring_program_id: [0u8; 32],
            ring_program_id_fp: [0u8; 32],
            vk_hash: [0u8; 32],
            pq_vk_hash: [0u8; 32],
            pending_pq_vk_hash: [0u8; 32],
            upgrade_authority: [0u8; 32],
            pq_proposal_slot: 0,
            pq_upgrade_slot: 0,
            min_migration_slots: DEFAULT_MIN_MIGRATION_SLOTS,
            next_leaf_index: 0,
            total_nullifiers_spent: 0,
            filled_subtrees: [[0u8; 32]; MERKLE_DEPTH],
            current_root: [0u8; 32],
            pending_authority: [0u8; 32],
        }
    }
}

/// Circular ring buffer storing the last `1024` valid Merkle roots (`PDA: ["root_buffer", ring_program_id]`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MerkleRootRingBuffer {
    pub discriminator: [u8; 8],
    pub head_index: u32,
    pub count: u32,
    pub _pad: [u8; 16],
    pub roots: [[u8; 32]; ROOT_HISTORY_SIZE],
}

impl Default for MerkleRootRingBuffer {
    fn default() -> Self {
        Self {
            discriminator: [0u8; 8],
            head_index: 0,
            count: 0,
            _pad: [0u8; 16],
            roots: [[0u8; 32]; ROOT_HISTORY_SIZE],
        }
    }
}

/// Deterministic nullifier marker account (`PDA: ["nullifier", ring_program_id, nullifier_hash]`).
/// MUST be initialized via strict `init` (never `init_if_needed`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NullifierMarker {
    pub discriminator: [u8; 8],
    pub spent_slot: u64,
    pub bump: u8,
    pub _pad: [u8; 7],
    pub nullifier_hash: [u8; 32],
    pub ring_program_id: [u8; 32],
}

/// Per-mint vault accounting state (`PDA: ["vault", ring_program_id, mint]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaultAccountingState {
    pub discriminator: [u8; 8],
    pub ring_program_id: [u8; 32],
    pub mint: [u8; 32],
    pub asset_id_fp: [u8; 32],
    pub token_program: [u8; 32],
    pub vault_token_account: [u8; 32],
    pub tracked_balance: u64,
    pub total_shielded: u64,
    pub total_unshielded: u64,
    pub allow_verified_fee_delta: u8,
    pub bump: u8,
    /// `1` stops new deposits. Withdrawals and private transfers never look at it.
    pub deposits_paused: u8,
    pub _pad: [u8; 5],
    /// Largest single deposit, in base units.
    pub max_deposit: u64,
    /// Deposits may not take `tracked_balance` above this.
    pub max_total: u64,
    /// Key that may pause deposits but nothing else, not even unpause (zero: none).
    pub guardian: [u8; 32],
}

/// Deposit limits of one vault, set by the ring authority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DepositLimits {
    pub max_deposit: u64,
    pub max_total: u64,
    pub guardian: [u8; 32],
}

impl DepositLimits {
    pub const WIRE_LEN: usize = 8 + 8 + 32;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..8].copy_from_slice(&self.max_deposit.to_le_bytes());
        out[8..16].copy_from_slice(&self.max_total.to_le_bytes());
        out[16..48].copy_from_slice(&self.guardian);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::WIRE_LEN] = bytes.try_into().ok()?;
        Some(Self {
            max_deposit: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            max_total: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            guardian: bytes[16..48].try_into().unwrap(),
        })
    }
}

/// Canonical BN254 Groth16 proof bytes (256 B total, EIP-197 big-endian encoding).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Groth16ProofBytes {
    pub a: [u8; 64],
    pub b: [u8; 128],
    pub c: [u8; 64],
}

impl Default for Groth16ProofBytes {
    fn default() -> Self {
        Self {
            a: [0u8; 64],
            b: [0u8; 128],
            c: [0u8; 64],
        }
    }
}

/// Fixed-size binary serialized `TxContext` (7 * 32 = 224 bytes, canonical BE `< p`).
pub const TX_CONTEXT_BYTES: usize = 7 * 32;

/// Fixed-size binary serialized `PublicInputs` for `(DEFAULT_N_IN = 4, DEFAULT_N_OUT = 4)`
/// including `ring_program_id_fp` (`merkle_root + ring_program_id_fp + tx_binding_hash + 4 nf + 4 cm`).
pub const PUBLIC_INPUTS_BYTES: usize = (3 + DEFAULT_N_IN + DEFAULT_N_OUT) * 32; // 352 bytes

/// Fixed-size serialized shielded transfer instruction (256 proof + 352 public inputs + 224 tx_ctx = 832 B).
pub const SHIELDED_TX_INSTRUCTION_BYTES: usize = 256 + PUBLIC_INPUTS_BYTES + TX_CONTEXT_BYTES;

/// Fixed-layout instruction passed into the verifier entrypoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldedTransferInstruction {
    pub proof: Groth16ProofBytes,
    pub merkle_root: [u8; 32],
    pub ring_program_id_fp: [u8; 32],
    pub nullifiers: [[u8; 32]; DEFAULT_N_IN],
    pub out_commitments: [[u8; 32]; DEFAULT_N_OUT],
    pub tx_binding_hash: [u8; 32],
    pub relayer_pk_hash: [u8; 32],
    pub relayer_fee: [u8; 32],
    pub public_delta_amount: [u8; 32],
    pub public_delta_asset: [u8; 32],
    pub unshield_recipient_hash: [u8; 32],
    pub expiry_slot: [u8; 32],
    pub is_shield: [u8; 32],
}

impl ShieldedTransferInstruction {
    pub fn to_bytes(&self) -> [u8; SHIELDED_TX_INSTRUCTION_BYTES] {
        let mut out = [0u8; SHIELDED_TX_INSTRUCTION_BYTES];
        let mut off = 0;
        out[off..off + 64].copy_from_slice(&self.proof.a);
        off += 64;
        out[off..off + 128].copy_from_slice(&self.proof.b);
        off += 128;
        out[off..off + 64].copy_from_slice(&self.proof.c);
        off += 64;
        out[off..off + 32].copy_from_slice(&self.merkle_root);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.ring_program_id_fp);
        off += 32;
        for nf in &self.nullifiers {
            out[off..off + 32].copy_from_slice(nf);
            off += 32;
        }
        for cm in &self.out_commitments {
            out[off..off + 32].copy_from_slice(cm);
            off += 32;
        }
        out[off..off + 32].copy_from_slice(&self.tx_binding_hash);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.relayer_pk_hash);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.relayer_fee);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.public_delta_amount);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.public_delta_asset);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.unshield_recipient_hash);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.expiry_slot);
        off += 32;
        out[off..off + 32].copy_from_slice(&self.is_shield);
        off += 32;
        debug_assert_eq!(off, SHIELDED_TX_INSTRUCTION_BYTES);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() != SHIELDED_TX_INSTRUCTION_BYTES {
            return Err(RingError::InvalidInstructionData);
        }
        let mut off = 0;
        let mut a = [0u8; 64];
        a.copy_from_slice(&bytes[off..off + 64]);
        off += 64;
        let mut b = [0u8; 128];
        b.copy_from_slice(&bytes[off..off + 128]);
        off += 128;
        let mut c = [0u8; 64];
        c.copy_from_slice(&bytes[off..off + 64]);
        off += 64;
        let mut read32 = || -> [u8; 32] {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
            buf
        };
        let merkle_root = read32();
        let ring_program_id_fp = read32();
        let nullifiers = [read32(), read32(), read32(), read32()];
        let out_commitments = [read32(), read32(), read32(), read32()];
        let tx_binding_hash = read32();
        let relayer_pk_hash = read32();
        let relayer_fee = read32();
        let public_delta_amount = read32();
        let public_delta_asset = read32();
        let unshield_recipient_hash = read32();
        let expiry_slot = read32();
        let is_shield = read32();
        debug_assert_eq!(off, SHIELDED_TX_INSTRUCTION_BYTES);
        Ok(Self {
            proof: Groth16ProofBytes { a, b, c },
            merkle_root,
            ring_program_id_fp,
            nullifiers,
            out_commitments,
            tx_binding_hash,
            relayer_pk_hash,
            relayer_fee,
            public_delta_amount,
            public_delta_asset,
            unshield_recipient_hash,
            expiry_slot,
            is_shield,
        })
    }
}

/// Compile-time zero-copy layout assertions.
const _: () = {
    assert!(core::mem::size_of::<RingState>() == 8 + 8 + 32 * 7 + 8 * 5 + 32 * (MERKLE_DEPTH + 1));
    assert!(
        core::mem::size_of::<MerkleRootRingBuffer>() == 8 + 4 + 4 + 16 + 32 * ROOT_HISTORY_SIZE
    );
    assert!(core::mem::size_of::<NullifierMarker>() == 8 + 8 + 8 + 32 + 32);
    assert!(core::mem::size_of::<VaultAccountingState>() == 8 + 32 * 6 + 8 * 5 + 8);
    assert!(core::mem::size_of::<Groth16ProofBytes>() == 256);
    assert!(core::mem::align_of::<RingState>() == 8);
    assert!(core::mem::align_of::<MerkleRootRingBuffer>() == 4);
    assert!(core::mem::align_of::<NullifierMarker>() == 8);
    assert!(core::mem::align_of::<VaultAccountingState>() == 8);
};

impl NullifierMarker {
    pub const SERIALIZED_LEN: usize = 8 + 8 + 1 + 7 + 32 + 32; // 88 bytes

    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut out = [0u8; Self::SERIALIZED_LEN];
        out[0..8].copy_from_slice(&self.discriminator);
        out[8..16].copy_from_slice(&self.spent_slot.to_le_bytes());
        out[16] = self.bump;
        out[17..24].copy_from_slice(&self._pad);
        out[24..56].copy_from_slice(&self.nullifier_hash);
        out[56..88].copy_from_slice(&self.ring_program_id);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() != Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        let mut discriminator = [0u8; 8];
        discriminator.copy_from_slice(&bytes[0..8]);
        let mut slot_b = [0u8; 8];
        slot_b.copy_from_slice(&bytes[8..16]);
        let mut _pad = [0u8; 7];
        _pad.copy_from_slice(&bytes[17..24]);
        let mut nullifier_hash = [0u8; 32];
        nullifier_hash.copy_from_slice(&bytes[24..56]);
        let mut ring_program_id = [0u8; 32];
        ring_program_id.copy_from_slice(&bytes[56..88]);
        Ok(Self {
            discriminator,
            spent_slot: u64::from_le_bytes(slot_b),
            bump: bytes[16],
            _pad,
            nullifier_hash,
            ring_program_id,
        })
    }
}

/// Total on-chain `RingState` PDA size including inline 1216-byte `(4, 4)` Groth16 VK.
pub const RING_STATE_WITH_VK_ACCOUNT_LEN: usize =
    RingState::SERIALIZED_LEN + crate::verifier::VK_4X4_WIRE_BYTES;

impl RingState {
    pub const SERIALIZED_LEN: usize = 8 + 8 + 32 * 7 + 8 * 5 + 32 * (MERKLE_DEPTH + 1); // 1136 B

    /// Serialize `RingState` directly into a caller-provided slice (zero `unsafe`, SBF-stack-safe).
    pub fn write_to_slice(&self, out: &mut [u8]) -> Result<(), RingError> {
        if out.len() < Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        out[0..8].copy_from_slice(&self.discriminator);
        out[8] = self.version;
        out[9] = self.denomination_policy;
        out[10] = self.in_flight;
        out[11] = self.bump;
        out[12] = self.initialized;
        out[13] = self.verifier_mode;
        out[14] = self.classical_sunset;
        out[15] = self.pq_verifier_active;
        out[16..48].copy_from_slice(&self.ring_program_id);
        out[48..80].copy_from_slice(&self.ring_program_id_fp);
        out[80..112].copy_from_slice(&self.vk_hash);
        out[112..144].copy_from_slice(&self.pq_vk_hash);
        out[144..176].copy_from_slice(&self.pending_pq_vk_hash);
        out[176..208].copy_from_slice(&self.upgrade_authority);
        out[208..216].copy_from_slice(&self.pq_proposal_slot.to_le_bytes());
        out[216..224].copy_from_slice(&self.pq_upgrade_slot.to_le_bytes());
        out[224..232].copy_from_slice(&self.min_migration_slots.to_le_bytes());
        out[232..240].copy_from_slice(&self.next_leaf_index.to_le_bytes());
        out[240..248].copy_from_slice(&self.total_nullifiers_spent.to_le_bytes());
        let mut off = 248;
        for subtree in &self.filled_subtrees {
            out[off..off + 32].copy_from_slice(subtree);
            off += 32;
        }
        out[off..off + 32].copy_from_slice(&self.current_root);
        out[off + 32..off + 64].copy_from_slice(&self.pending_authority);
        debug_assert_eq!(off + 64, Self::SERIALIZED_LEN);
        Ok(())
    }

    /// Deserialize `RingState` onto the heap (safe under Solana's 4 KiB SBF stack frame limit).
    pub fn from_bytes_boxed(bytes: &[u8]) -> Result<alloc::boxed::Box<Self>, RingError> {
        if bytes.len() < Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        let mut st = alloc::boxed::Box::new(Self::default());
        st.discriminator.copy_from_slice(&bytes[0..8]);
        st.version = bytes[8];
        st.denomination_policy = bytes[9];
        st.in_flight = bytes[10];
        st.bump = bytes[11];
        st.initialized = bytes[12];
        st.verifier_mode = bytes[13];
        st.classical_sunset = bytes[14];
        st.pq_verifier_active = bytes[15];
        st.ring_program_id.copy_from_slice(&bytes[16..48]);
        st.ring_program_id_fp.copy_from_slice(&bytes[48..80]);
        st.vk_hash.copy_from_slice(&bytes[80..112]);
        st.pq_vk_hash.copy_from_slice(&bytes[112..144]);
        st.pending_pq_vk_hash.copy_from_slice(&bytes[144..176]);
        st.upgrade_authority.copy_from_slice(&bytes[176..208]);
        st.pq_proposal_slot = u64::from_le_bytes(bytes[208..216].try_into().unwrap());
        st.pq_upgrade_slot = u64::from_le_bytes(bytes[216..224].try_into().unwrap());
        st.min_migration_slots = u64::from_le_bytes(bytes[224..232].try_into().unwrap());
        st.next_leaf_index = u64::from_le_bytes(bytes[232..240].try_into().unwrap());
        st.total_nullifiers_spent = u64::from_le_bytes(bytes[240..248].try_into().unwrap());
        let mut off = 248;
        for subtree in &mut st.filled_subtrees {
            subtree.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
        }
        st.current_root.copy_from_slice(&bytes[off..off + 32]);
        st.pending_authority
            .copy_from_slice(&bytes[off + 32..off + 64]);
        debug_assert_eq!(off + 64, Self::SERIALIZED_LEN);
        Ok(st)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn initialize(
        &mut self,
        ring_program_id: [u8; 32],
        ring_program_id_fp: Fr,
        vk_hash: [u8; 32],
        upgrade_authority: [u8; 32],
        min_migration_slots: u64,
        policy: DenominationPolicy,
        bump: u8,
    ) -> Result<(), RingError> {
        if self.initialized != 0 {
            return Err(RingError::AlreadyInitialized);
        }
        if upgrade_authority == [0u8; 32] {
            return Err(RingError::UnauthorizedAuthority);
        }
        let zeros = zero_hashes();
        self.discriminator = DISCRIMINATOR_RING_STATE;
        self.version = 1;
        self.denomination_policy = policy as u8;
        self.in_flight = 0;
        self.bump = bump;
        self.initialized = 1;
        self.verifier_mode = VERIFIER_MODE_V1_GROTH16_ONLY;
        self.classical_sunset = 0;
        self.pq_verifier_active = 0;
        self.ring_program_id = ring_program_id;
        self.ring_program_id_fp = ring_program_id_fp.to_be_bytes();
        self.vk_hash = vk_hash;
        self.pq_vk_hash = [0u8; 32];
        self.pending_pq_vk_hash = [0u8; 32];
        self.upgrade_authority = upgrade_authority;
        self.pq_proposal_slot = 0;
        self.pq_upgrade_slot = 0;
        self.min_migration_slots = min_migration_slots;
        self.next_leaf_index = 0;
        self.total_nullifiers_spent = 0;
        for (level, slot) in self.filled_subtrees.iter_mut().enumerate() {
            *slot = zeros[level].to_be_bytes();
        }
        self.current_root = zeros[MERKLE_DEPTH].to_be_bytes();
        self.pending_authority = [0u8; 32];
        Ok(())
    }

    fn require_authority(&self, signer: &[u8; 32]) -> Result<(), RingError> {
        if self.initialized == 0 {
            return Err(RingError::Uninitialized);
        }
        if *signer != self.upgrade_authority || self.upgrade_authority == [0u8; 32] {
            return Err(RingError::UnauthorizedAuthority);
        }
        Ok(())
    }

    /// Step 1 of handing over control: name the next authority. Zero withdraws the offer.
    pub fn propose_authority(
        &mut self,
        signer: &[u8; 32],
        new_authority: [u8; 32],
    ) -> Result<(), RingError> {
        self.require_authority(signer)?;
        self.pending_authority = new_authority;
        Ok(())
    }

    /// Step 2: the named key signs. A mistyped key therefore cannot lock everybody out.
    pub fn accept_authority(&mut self, signer: &[u8; 32]) -> Result<(), RingError> {
        if self.initialized == 0 {
            return Err(RingError::Uninitialized);
        }
        if self.pending_authority == [0u8; 32] || *signer != self.pending_authority {
            return Err(RingError::UnauthorizedAuthority);
        }
        self.upgrade_authority = self.pending_authority;
        self.pending_authority = [0u8; 32];
        Ok(())
    }

    /// Step 1 of timelocked PQ verifier migration (authority-gated): queue `pq_vk_hash`
    /// for activation after `min_migration_slots` so users can inspect and exit before any switch.
    pub fn propose_pq_verifier_upgrade(
        &mut self,
        signer: &[u8; 32],
        pq_vk_hash: [u8; 32],
        current_slot: u64,
    ) -> Result<(), RingError> {
        self.require_authority(signer)?;
        if pq_vk_hash == [0u8; 32] || self.classical_sunset != 0 {
            return Err(RingError::InvalidVerifierUpgrade);
        }
        self.pending_pq_vk_hash = pq_vk_hash;
        self.pq_proposal_slot = current_slot;
        Ok(())
    }

    /// Step 2 of timelocked PQ verifier migration (authority-gated): promote the previously
    /// proposed `pending_pq_vk_hash` into `DUAL_MIGRATION` once `min_migration_slots` have elapsed.
    pub fn activate_pq_verifier_migration(
        &mut self,
        signer: &[u8; 32],
        current_slot: u64,
    ) -> Result<(), RingError> {
        self.require_authority(signer)?;
        if self.classical_sunset != 0 || self.pending_pq_vk_hash == [0u8; 32] {
            return Err(RingError::InvalidVerifierUpgrade);
        }
        let earliest = self
            .pq_proposal_slot
            .saturating_add(self.min_migration_slots);
        if current_slot < earliest {
            return Err(RingError::MigrationGracePeriodActive);
        }
        self.pq_vk_hash = self.pending_pq_vk_hash;
        self.pending_pq_vk_hash = [0u8; 32];
        self.pq_verifier_active = 1;
        self.pq_upgrade_slot = current_slot;
        self.verifier_mode = VERIFIER_MODE_DUAL_MIGRATION;
        self.version = 2;
        Ok(())
    }

    /// Irreversibly disable classical BN254 Groth16 verification after the grace period
    /// (`000011-bitcoin-upgrade` Ch. 2), authorized by `upgrade_authority`.
    pub fn sunset_classical_groth16(
        &mut self,
        signer: &[u8; 32],
        current_slot: u64,
    ) -> Result<(), RingError> {
        self.require_authority(signer)?;
        if self.pq_verifier_active == 0
            || self.verifier_mode != VERIFIER_MODE_DUAL_MIGRATION
            || self.pq_vk_hash == [0u8; 32]
        {
            return Err(RingError::PqVerifierNotActive);
        }
        let earliest = self
            .pq_upgrade_slot
            .saturating_add(self.min_migration_slots);
        if current_slot < earliest {
            return Err(RingError::MigrationGracePeriodActive);
        }
        self.classical_sunset = 1;
        self.verifier_mode = VERIFIER_MODE_V2_PQ_ONLY;
        Ok(())
    }

    /// Permissionless emergency sunset invoked only after a valid cryptographic BN254 break
    /// tripwire witness is verified (`000011-bitcoin-upgrade` Ch. 3). Still requires an active
    /// v2 PQ verifier so funds are NEVER frozen.
    pub fn emergency_tripwire_sunset(&mut self) -> Result<(), RingError> {
        if self.initialized == 0 {
            return Err(RingError::Uninitialized);
        }
        if self.pq_verifier_active == 0 || self.pq_vk_hash == [0u8; 32] {
            return Err(RingError::PqVerifierNotActive);
        }
        self.classical_sunset = 1;
        self.verifier_mode = VERIFIER_MODE_V2_PQ_ONLY;
        Ok(())
    }

    pub fn policy(&self) -> Result<DenominationPolicy, RingError> {
        DenominationPolicy::from_u8(self.denomination_policy)
            .ok_or(RingError::InvalidInstructionData)
    }

    /// Whether only withdrawals are accepted: the last quarter of the tree is kept for them. A tree
    /// that anybody can fill to the end would lock everybody's money in.
    pub fn only_withdrawals_left(&self) -> bool {
        self.next_leaf_index >= WITHDRAWALS_ONLY_FROM_LEAF
    }

    pub fn insert_leaf(&mut self, leaf: Fr) -> Result<(u64, Fr), RingError> {
        if self.next_leaf_index >= (1u64 << MERKLE_DEPTH) {
            return Err(RingError::MerkleTreeFull);
        }
        let zeros = zero_hashes();
        let idx = self.next_leaf_index;
        let mut cur_idx = idx;
        let mut cur_hash = leaf;

        for (level, subtree) in self.filled_subtrees.iter_mut().enumerate() {
            let (left, right) = if cur_idx & 1 == 0 {
                *subtree = cur_hash.to_be_bytes();
                (cur_hash, zeros[level])
            } else {
                let left_fr = Fr::from_be_bytes_canonical(subtree)
                    .ok_or(RingError::NonCanonicalFieldElement)?;
                (left_fr, cur_hash)
            };
            cur_hash = hash_pair(left, right);
            cur_idx >>= 1;
        }

        self.next_leaf_index += 1;
        self.current_root = cur_hash.to_be_bytes();
        Ok((idx, cur_hash))
    }

    /// Insert a full batch of `DEFAULT_N_OUT` (4) output commitments into the depth-26 Merkle tree.
    /// When `next_leaf_index` is 4-aligned, computes the subtree in 27 Poseidon permutations instead
    /// of 104 (bit-for-bit identical `filled_subtrees` and `current_root` to 4x `insert_leaf`).
    pub fn insert_leaves_4(&mut self, leaves: [Fr; DEFAULT_N_OUT]) -> Result<(u64, Fr), RingError> {
        let max_leaves = 1u64 << MERKLE_DEPTH;
        let end_idx = self
            .next_leaf_index
            .checked_add(DEFAULT_N_OUT as u64)
            .ok_or(RingError::MerkleTreeFull)?;
        if end_idx > max_leaves {
            return Err(RingError::MerkleTreeFull);
        }
        let first_idx = self.next_leaf_index;
        if first_idx.is_multiple_of(4) {
            let zeros = zero_hashes();
            let p01 = hash_pair(leaves[0], leaves[1]);
            let p23 = hash_pair(leaves[2], leaves[3]);
            let mut cur_hash = hash_pair(p01, p23);
            // Matches sequential insert_leaf x4 frontier state exactly:
            // leaf[2] is left child of level-0 pair (2,3); p01 is left child of level-1 pair (01,23).
            self.filled_subtrees[0] = leaves[2].to_be_bytes();
            self.filled_subtrees[1] = p01.to_be_bytes();
            let mut cur_idx = first_idx >> 2;
            for (level, subtree) in self.filled_subtrees.iter_mut().enumerate().skip(2) {
                let (left, right) = if cur_idx & 1 == 0 {
                    *subtree = cur_hash.to_be_bytes();
                    (cur_hash, zeros[level])
                } else {
                    let left_fr = Fr::from_be_bytes_canonical(subtree)
                        .ok_or(RingError::NonCanonicalFieldElement)?;
                    (left_fr, cur_hash)
                };
                cur_hash = hash_pair(left, right);
                cur_idx >>= 1;
            }
            self.next_leaf_index = end_idx;
            self.current_root = cur_hash.to_be_bytes();
            return Ok((first_idx, cur_hash));
        }

        let mut last_root = Fr::ZERO;
        for leaf in leaves {
            let (_, r) = self.insert_leaf(leaf)?;
            last_root = r;
        }
        Ok((first_idx, last_root))
    }
}

impl MerkleRootRingBuffer {
    pub const SERIALIZED_LEN: usize = 8 + 4 + 4 + 16 + 32 * ROOT_HISTORY_SIZE; // 32800 B

    /// Initialize a `MerkleRootRingBuffer` directly in-place inside an account data slice
    /// (zero 32 KiB stack/heap copy — safe on Solana SBF).
    pub fn init_in_slice(buf: &mut [u8], initial_root: [u8; 32]) -> Result<(), RingError> {
        if buf.len() < Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        buf[..Self::SERIALIZED_LEN].fill(0);
        buf[0..8].copy_from_slice(&DISCRIMINATOR_ROOT_BUFFER);
        buf[8..12].copy_from_slice(&0u32.to_le_bytes());
        buf[12..16].copy_from_slice(&1u32.to_le_bytes());
        buf[32..64].copy_from_slice(&initial_root);
        Ok(())
    }

    /// Root membership check directly over an account data slice (zero 32 KiB copy — safe on
    /// Solana SBF). Rejects `[0u8; 32]` unconditionally.
    ///
    /// Searches from the newest root and stops at a match. The root and the buffer are public, so
    /// there is nothing to hide, and a constant-time scan of all 1024 roots costs 580k CU.
    pub fn contains_root_in_slice(buf: &[u8], target: &[u8; 32]) -> Result<bool, RingError> {
        if buf.len() < Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        if buf[0..8] != DISCRIMINATOR_ROOT_BUFFER {
            return Err(RingError::Uninitialized);
        }
        let head =
            (u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize) % ROOT_HISTORY_SIZE;
        let valid_count =
            (u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize).min(ROOT_HISTORY_SIZE);
        if *target == [0u8; 32] {
            return Ok(false);
        }
        let first = u64::from_le_bytes(target[..8].try_into().unwrap());
        // Slots from newest to oldest: head, head-1, .., 0, then the last slot downwards.
        let (newer, older) = (
            valid_count.min(head + 1),
            valid_count.saturating_sub(head + 1),
        );
        let slots = (head + 1 - newer..=head)
            .rev()
            .chain((ROOT_HISTORY_SIZE - older..ROOT_HISTORY_SIZE).rev());
        for slot in slots {
            let root = &buf[32 + slot * 32..64 + slot * 32];
            if u64::from_le_bytes(root[..8].try_into().unwrap()) == first && root == target {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Append a Merkle root directly in-place inside an account data slice.
    pub fn push_root_in_slice(buf: &mut [u8], root: [u8; 32]) -> Result<(), RingError> {
        if buf.len() < Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        if buf[0..8] != DISCRIMINATOR_ROOT_BUFFER {
            return Err(RingError::Uninitialized);
        }
        let head = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
        let next = (head + 1) % ROOT_HISTORY_SIZE;
        let off = 32 + next * 32;
        buf[off..off + 32].copy_from_slice(&root);
        buf[8..12].copy_from_slice(&(next as u32).to_le_bytes());
        if count < ROOT_HISTORY_SIZE {
            buf[12..16].copy_from_slice(&((count + 1) as u32).to_le_bytes());
        }
        Ok(())
    }

    pub fn initialize(&mut self, initial_root: [u8; 32]) {
        self.discriminator = DISCRIMINATOR_ROOT_BUFFER;
        self.head_index = 0;
        self.count = 1;
        self._pad = [0u8; 16];
        self.roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
        self.roots[0] = initial_root;
    }

    pub fn push_root(&mut self, root: [u8; 32]) {
        let next = ((self.head_index as usize) + 1) % ROOT_HISTORY_SIZE;
        self.roots[next] = root;
        self.head_index = next as u32;
        if (self.count as usize) < ROOT_HISTORY_SIZE {
            self.count += 1;
        }
    }

    /// Constant-time, uniform-CU membership scan across all `1024` ring buffer slots.
    /// Rejects all-zero roots unconditionally.
    pub fn contains_root(&self, target: &[u8; 32]) -> bool {
        let is_zero = target.ct_eq(&[0u8; 32]).unwrap_u8();
        let valid_count = (self.count as usize).min(ROOT_HISTORY_SIZE);
        let head = (self.head_index as usize) % ROOT_HISTORY_SIZE;
        let mut found: u8 = 0;
        for (slot, root) in self.roots.iter().enumerate() {
            let eq = root.ct_eq(target).unwrap_u8();
            let age = (head + ROOT_HISTORY_SIZE - slot) % ROOT_HISTORY_SIZE;
            let in_range = ((age < valid_count) as u8) & ((valid_count > 0) as u8);
            found |= eq & in_range;
        }
        (found == 1) && (is_zero == 0)
    }

    /// Return valid roots newest-first (bounded to `count`).
    #[cfg(feature = "std")]
    pub fn recent_roots(&self) -> Vec<[u8; 32]> {
        let n = (self.count as usize).min(ROOT_HISTORY_SIZE);
        let head = (self.head_index as usize) % ROOT_HISTORY_SIZE;
        let mut out = Vec::with_capacity(n);
        for age in 0..n {
            let slot = (head + ROOT_HISTORY_SIZE - age) % ROOT_HISTORY_SIZE;
            out.push(self.roots[slot]);
        }
        out
    }
}

/// Deterministic nullifier PDA seed parts: `["nullifier", ring_program_id, nullifier_hash]`.
pub fn nullifier_pda_seeds<'a>(
    ring_program_id: &'a [u8; 32],
    nullifier_hash: &'a [u8; 32],
) -> [&'a [u8]; 3] {
    [SEED_NULLIFIER, ring_program_id, nullifier_hash]
}

/// Deterministic PDA address derivation helper matching Solana's PDA formula.
#[cfg(feature = "std")]
pub fn derive_nullifier_pda(
    ring_program_id: &[u8; 32],
    nullifier_hash: &[u8; 32],
    bump: u8,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SEED_NULLIFIER);
    hasher.update(ring_program_id);
    hasher.update(nullifier_hash);
    hasher.update([bump]);
    hasher.update(ring_program_id);
    hasher.update(b"ProgramDerivedAddress");
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Token-2022 extension type tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Token2022Extension {
    TransferFeeConfig = 1,
    ConfidentialTransferMint = 3,
    DefaultAccountState = 6,
    DefaultAccountStateFrozen = 7,
    NonTransferable = 9,
    InterestBearingConfig = 10,
    PermanentDelegate = 12,
    TransferHook = 14,
    MetadataPointer = 18,
    TokenMetadata = 19,
    GroupPointer = 20,
    GroupMemberPointer = 22,
}

impl VaultAccountingState {
    pub const SERIALIZED_LEN: usize = 8 + 32 * 6 + 8 * 5 + 8; // 248 B

    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_LEN] {
        let mut out = [0u8; Self::SERIALIZED_LEN];
        out[0..8].copy_from_slice(&self.discriminator);
        out[8..40].copy_from_slice(&self.ring_program_id);
        out[40..72].copy_from_slice(&self.mint);
        out[72..104].copy_from_slice(&self.asset_id_fp);
        out[104..136].copy_from_slice(&self.token_program);
        out[136..168].copy_from_slice(&self.vault_token_account);
        out[168..176].copy_from_slice(&self.tracked_balance.to_le_bytes());
        out[176..184].copy_from_slice(&self.total_shielded.to_le_bytes());
        out[184..192].copy_from_slice(&self.total_unshielded.to_le_bytes());
        out[192] = self.allow_verified_fee_delta;
        out[193] = self.bump;
        out[194] = self.deposits_paused;
        out[195..200].copy_from_slice(&self._pad);
        out[200..208].copy_from_slice(&self.max_deposit.to_le_bytes());
        out[208..216].copy_from_slice(&self.max_total.to_le_bytes());
        out[216..248].copy_from_slice(&self.guardian);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() < Self::SERIALIZED_LEN {
            return Err(RingError::InvalidInstructionData);
        }
        let read32 = |off: usize| -> [u8; 32] { bytes[off..off + 32].try_into().unwrap() };
        Ok(Self {
            discriminator: bytes[0..8].try_into().unwrap(),
            ring_program_id: read32(8),
            mint: read32(40),
            asset_id_fp: read32(72),
            token_program: read32(104),
            vault_token_account: read32(136),
            tracked_balance: u64::from_le_bytes(bytes[168..176].try_into().unwrap()),
            total_shielded: u64::from_le_bytes(bytes[176..184].try_into().unwrap()),
            total_unshielded: u64::from_le_bytes(bytes[184..192].try_into().unwrap()),
            allow_verified_fee_delta: bytes[192],
            bump: bytes[193],
            deposits_paused: bytes[194],
            _pad: bytes[195..200].try_into().unwrap(),
            max_deposit: u64::from_le_bytes(bytes[200..208].try_into().unwrap()),
            max_total: u64::from_le_bytes(bytes[208..216].try_into().unwrap()),
            guardian: read32(216),
        })
    }

    /// Rejects dangerous Token-2022 extensions that could break vault accounting invariants.
    pub fn validate_token2022_extensions(
        &self,
        extensions: &[Token2022Extension],
    ) -> Result<(), RingError> {
        for ext in extensions {
            match ext {
                Token2022Extension::TransferHook
                | Token2022Extension::PermanentDelegate
                | Token2022Extension::NonTransferable
                | Token2022Extension::ConfidentialTransferMint
                | Token2022Extension::DefaultAccountStateFrozen => {
                    return Err(RingError::UnsupportedToken2022Extension);
                }
                Token2022Extension::TransferFeeConfig => {
                    if self.allow_verified_fee_delta == 0 {
                        return Err(RingError::UnsupportedToken2022Extension);
                    }
                }
                Token2022Extension::DefaultAccountState
                | Token2022Extension::InterestBearingConfig
                | Token2022Extension::MetadataPointer
                | Token2022Extension::TokenMetadata
                | Token2022Extension::GroupPointer
                | Token2022Extension::GroupMemberPointer => {}
            }
        }
        Ok(())
    }

    pub fn set_deposit_limits(&mut self, limits: &DepositLimits) {
        self.max_deposit = limits.max_deposit;
        self.max_total = limits.max_total;
        self.guardian = limits.guardian;
    }

    /// The ring authority may pause and unpause; the guardian may only pause.
    pub fn set_deposits_paused(
        &mut self,
        signer: &[u8; 32],
        ring_authority: &[u8; 32],
        paused: bool,
    ) -> Result<(), RingError> {
        let is_authority = signer == ring_authority && *ring_authority != [0u8; 32];
        let is_guardian = *signer == self.guardian && self.guardian != [0u8; 32];
        if !(is_authority || (is_guardian && paused)) {
            return Err(RingError::UnauthorizedAuthority);
        }
        self.deposits_paused = u8::from(paused);
        Ok(())
    }

    /// Enforce exact pre/post vault token balance delta, and the deposit limits.
    pub fn apply_verified_transfer(
        &mut self,
        is_shield: bool,
        public_delta_amount: u64,
        relayer_fee: u64,
        vault_balance_before: u64,
        vault_balance_after: u64,
    ) -> Result<(), RingError> {
        if vault_balance_before < self.tracked_balance {
            return Err(RingError::VaultInvariantViolation);
        }
        if is_shield {
            if relayer_fee != 0 {
                return Err(RingError::VaultInvariantViolation);
            }
            if self.deposits_paused != 0 {
                return Err(RingError::DepositsPaused);
            }
            if public_delta_amount > self.max_deposit
                || public_delta_amount > self.max_total.saturating_sub(self.tracked_balance)
            {
                return Err(RingError::DepositLimitExceeded);
            }
            let actual_in = vault_balance_after
                .checked_sub(vault_balance_before)
                .ok_or(RingError::VaultBalanceDeltaMismatch)?;
            if actual_in != public_delta_amount {
                return Err(RingError::VaultBalanceDeltaMismatch);
            }
            let next_tracked = self
                .tracked_balance
                .checked_add(public_delta_amount)
                .ok_or(RingError::VaultInvariantViolation)?;
            if vault_balance_after < next_tracked {
                return Err(RingError::VaultInvariantViolation);
            }
            self.tracked_balance = next_tracked;
            // Statistics. Moving the same tokens in and out often enough must not end deposits, so
            // these wrap around. Their difference stays what the vault owes.
            self.total_shielded = self.total_shielded.wrapping_add(public_delta_amount);
        } else {
            let expected_out = public_delta_amount
                .checked_add(relayer_fee)
                .ok_or(RingError::VaultInvariantViolation)?;
            let actual_out = vault_balance_before
                .checked_sub(vault_balance_after)
                .ok_or(RingError::VaultBalanceDeltaMismatch)?;
            if actual_out != expected_out {
                return Err(RingError::VaultBalanceDeltaMismatch);
            }
            let next_tracked = self
                .tracked_balance
                .checked_sub(expected_out)
                .ok_or(RingError::VaultInvariantViolation)?;
            if vault_balance_after < next_tracked {
                return Err(RingError::VaultInvariantViolation);
            }
            self.tracked_balance = next_tracked;
            self.total_unshielded = self.total_unshielded.wrapping_add(expected_out);
        }
        Ok(())
    }
}

/// Chunked post-quantum proof buffer account (`no_std`-compatible) allowing 15–64 KB
/// STARK/WHIR/lattice proofs to be uploaded across multiple `<= 1232`-byte Solana transactions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqProofBufferAccount {
    pub discriminator: [u8; 8],
    pub ring_program_id: [u8; 32],
    pub authority: [u8; 32],
    pub tx_binding_hash: [u8; 32],
    pub expected_digest: [u8; 32],
    pub total_len: u32,
    pub bytes_written: u32,
    pub finalized: u8,
    pub consumed: u8,
    pub data: alloc::vec::Vec<u8>,
}

impl PqProofBufferAccount {
    pub const HEADER_LEN: usize = 8 + 32 * 4 + 4 + 4 + 1 + 1; // 146 B

    pub fn write_to_slice(&self, out: &mut [u8]) -> Result<(), RingError> {
        let total = self.data.len();
        let needed = Self::HEADER_LEN
            .checked_add(total)
            .ok_or(RingError::InvalidProofBuffer)?;
        if out.len() < needed {
            return Err(RingError::InvalidProofBuffer);
        }
        out[0..8].copy_from_slice(&self.discriminator);
        out[8..40].copy_from_slice(&self.ring_program_id);
        out[40..72].copy_from_slice(&self.authority);
        out[72..104].copy_from_slice(&self.tx_binding_hash);
        out[104..136].copy_from_slice(&self.expected_digest);
        out[136..140].copy_from_slice(&self.total_len.to_le_bytes());
        out[140..144].copy_from_slice(&self.bytes_written.to_le_bytes());
        out[144] = self.finalized;
        out[145] = self.consumed;
        out[Self::HEADER_LEN..needed].copy_from_slice(&self.data);
        Ok(())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(RingError::InvalidProofBuffer);
        }
        let total_len = u32::from_le_bytes(bytes[136..140].try_into().unwrap());
        let bytes_written = u32::from_le_bytes(bytes[140..144].try_into().unwrap());
        if (total_len as usize) > MAX_PQ_PROOF_BYTES || bytes_written > total_len {
            return Err(RingError::InvalidProofBuffer);
        }
        let needed = Self::HEADER_LEN
            .checked_add(total_len as usize)
            .ok_or(RingError::InvalidProofBuffer)?;
        if bytes.len() < needed {
            return Err(RingError::InvalidProofBuffer);
        }
        let read32 = |off: usize| -> [u8; 32] { bytes[off..off + 32].try_into().unwrap() };
        Ok(Self {
            discriminator: bytes[0..8].try_into().unwrap(),
            ring_program_id: read32(8),
            authority: read32(40),
            tx_binding_hash: read32(72),
            expected_digest: read32(104),
            total_len,
            bytes_written,
            finalized: bytes[144],
            consumed: bytes[145],
            data: bytes[Self::HEADER_LEN..needed].to_vec(),
        })
    }

    pub fn init(
        &mut self,
        ring_program_id: [u8; 32],
        authority: [u8; 32],
        total_len: u32,
        expected_digest: [u8; 32],
        tx_binding_hash: [u8; 32],
    ) -> Result<(), RingError> {
        let len = total_len as usize;
        if !(32..=MAX_PQ_PROOF_BYTES).contains(&len) || authority == [0u8; 32] {
            return Err(RingError::InvalidProofBuffer);
        }
        self.discriminator = DISCRIMINATOR_PQ_PROOF_BUFFER;
        self.ring_program_id = ring_program_id;
        self.authority = authority;
        self.tx_binding_hash = tx_binding_hash;
        self.expected_digest = expected_digest;
        self.total_len = total_len;
        self.bytes_written = 0;
        self.finalized = 0;
        self.consumed = 0;
        self.data = alloc::vec![0u8; len];
        Ok(())
    }

    pub fn write_chunk(
        &mut self,
        signer: &[u8; 32],
        offset: u32,
        chunk: &[u8],
    ) -> Result<(), RingError> {
        if self.discriminator != DISCRIMINATOR_PQ_PROOF_BUFFER
            || self.finalized != 0
            || self.consumed != 0
        {
            return Err(RingError::InvalidProofBuffer);
        }
        if *signer != self.authority {
            return Err(RingError::UnauthorizedAuthority);
        }
        if chunk.is_empty() || chunk.len() > MAX_PQ_CHUNK_BYTES {
            return Err(RingError::InvalidProofBuffer);
        }
        // Require strictly sequential chunks so overlapping writes cannot inflate `bytes_written`.
        if offset != self.bytes_written {
            return Err(RingError::InvalidProofBuffer);
        }
        let start = offset as usize;
        let end = start
            .checked_add(chunk.len())
            .ok_or(RingError::InvalidProofBuffer)?;
        if end > self.data.len() {
            return Err(RingError::InvalidProofBuffer);
        }
        self.data[start..end].copy_from_slice(chunk);
        self.bytes_written = end as u32;
        if self.bytes_written == self.total_len {
            self.finalized = 1;
        }
        Ok(())
    }

    pub fn compute_digest(data: &[u8]) -> [u8; 32] {
        let mut blocks: alloc::vec::Vec<[u8; 32]> = alloc::vec::Vec::new();
        for chunk in data.chunks(32) {
            let mut b = [0u8; 32];
            b[..chunk.len()].copy_from_slice(chunk);
            blocks.push(b);
        }
        crate::pq_sponge::pq_sponge_hash(crate::pq_sponge::PQ_DOMAIN_BINDING, &blocks)
    }

    pub fn is_complete(&self) -> bool {
        self.discriminator == DISCRIMINATOR_PQ_PROOF_BUFFER
            && self.consumed == 0
            && self.data.len() == self.total_len as usize
            && self.bytes_written == self.total_len
            && self.finalized == 1
    }

    pub fn verify_digest(&self) -> Result<(), RingError> {
        if !self.is_complete() {
            return Err(RingError::InvalidProofBuffer);
        }
        if Self::compute_digest(&self.data) != self.expected_digest {
            return Err(RingError::InvalidProofBuffer);
        }
        Ok(())
    }

    /// Zeroize and mark this proof buffer consumed after atomic `process_transact_pq` commit.
    pub fn mark_consumed(&mut self) {
        use zeroize::Zeroize;
        self.data.zeroize();
        self.data.clear();
        self.bytes_written = 0;
        self.finalized = 0;
        self.consumed = 1;
    }
}

/// Pluggable post-quantum proof verification backend (`STARK`/`WHIR`/lattice) used by `process_transact_pq`.
pub trait PqProofBackend {
    fn verify_pq_proof(
        &self,
        pq_vk_hash: &[u8; 32],
        public_inputs: &[[u8; 32]],
        proof_bytes: &[u8],
    ) -> Result<(), RingError>;
}

/// Production fail-closed placeholder backend until an audited STARK/WHIR/lattice verifier is integrated.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedPqBackend;

impl PqProofBackend for FailClosedPqBackend {
    fn verify_pq_proof(
        &self,
        _pq_vk_hash: &[u8; 32],
        _public_inputs: &[[u8; 32]],
        _proof_bytes: &[u8],
    ) -> Result<(), RingError> {
        Err(RingError::PqVerifierNotActive)
    }
}

/// TEST-ONLY `c = 512`-bit `SHAKE256` Fiat-Shamir transcript helper.
/// NOT zero-knowledge and NOT cryptographically sound — gated strictly behind `#[cfg(test)]`
/// so it can never be wired into a production binary.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PqTranscriptProofBackend;

#[cfg(test)]
impl PqTranscriptProofBackend {
    pub fn expected_challenge(
        pq_vk_hash: &[u8; 32],
        public_inputs: &[[u8; 32]],
        body: &[u8],
    ) -> [u8; 32] {
        let mut items = alloc::vec::Vec::with_capacity(public_inputs.len() + 2);
        items.push(*pq_vk_hash);
        items.extend_from_slice(public_inputs);
        items.push(PqProofBufferAccount::compute_digest(body));
        crate::pq_sponge::pq_sponge_hash(crate::pq_sponge::PQ_DOMAIN_BINDING, &items)
    }

    pub fn build_transcript_proof(
        pq_vk_hash: &[u8; 32],
        public_inputs: &[[u8; 32]],
        body: &[u8],
    ) -> alloc::vec::Vec<u8> {
        let chal = Self::expected_challenge(pq_vk_hash, public_inputs, body);
        let mut out = alloc::vec::Vec::with_capacity(32 + body.len());
        out.extend_from_slice(&chal);
        out.extend_from_slice(body);
        out
    }
}

#[cfg(test)]
impl PqProofBackend for PqTranscriptProofBackend {
    fn verify_pq_proof(
        &self,
        pq_vk_hash: &[u8; 32],
        public_inputs: &[[u8; 32]],
        proof_bytes: &[u8],
    ) -> Result<(), RingError> {
        if proof_bytes.len() < 32 {
            return Err(RingError::InvalidProofBuffer);
        }
        let (chal_bytes, body) = proof_bytes.split_at(32);
        let expected = Self::expected_challenge(pq_vk_hash, public_inputs, body);
        if bool::from(chal_bytes.ct_eq(&expected)) {
            Ok(())
        } else {
            Err(RingError::InvalidGroth16Proof)
        }
    }
}

#[cfg(test)]
mod root_lookup_tests {
    use super::*;

    /// The on-chain lookup must agree with `contains_root` for every head, count and slot.
    #[test]
    fn slice_lookup_matches_struct_lookup() {
        let n = ROOT_HISTORY_SIZE;
        let root = |slot: usize| {
            let mut r = [7u8; 32]; // equal first 8 bytes: the full comparison must decide
            r[24..].copy_from_slice(&(slot as u64 + 1).to_be_bytes());
            r
        };
        let mut buf = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
        MerkleRootRingBuffer::init_in_slice(&mut buf, root(0)).unwrap();
        let mut full = MerkleRootRingBuffer::default();
        for slot in 0..n {
            buf[32 + slot * 32..64 + slot * 32].copy_from_slice(&root(slot));
            full.roots[slot] = root(slot);
        }
        for head in [0, 1, 511, n - 2, n - 1] {
            for count in [0, 1, 2, 512, n - 1, n] {
                buf[8..12].copy_from_slice(&(head as u32).to_le_bytes());
                buf[12..16].copy_from_slice(&(count as u32).to_le_bytes());
                full.head_index = head as _;
                full.count = count as _;
                for slot in (0..n).step_by(17).chain([head, (head + 1) % n, n - 1]) {
                    assert_eq!(
                        MerkleRootRingBuffer::contains_root_in_slice(&buf, &root(slot)).unwrap(),
                        full.contains_root(&root(slot)),
                        "head {head} count {count} slot {slot}"
                    );
                }
                assert!(!MerkleRootRingBuffer::contains_root_in_slice(&buf, &[7; 32]).unwrap());
                assert!(!MerkleRootRingBuffer::contains_root_in_slice(&buf, &[0; 32]).unwrap());
            }
        }
    }
}
