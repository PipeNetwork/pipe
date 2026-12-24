//! Compact Solana SVM wire instructions (strictly `<= 1232`-byte MTU).

extern crate alloc;

use alloc::boxed::Box;
use pipe_privacy_ring::{
    error::RingError,
    field::Fr,
    state::{
        DepositLimits, Groth16ProofBytes, ShieldedTransferInstruction, MAX_NOTE_CHUNK_BYTES,
        MAX_PQ_CHUNK_BYTES,
    },
    utxo::{DEFAULT_N_IN, DEFAULT_N_OUT},
};

pub const COMPACT_TRANSACT_BYTES: usize = 256 + 32 + 128 + 128 + 32 + 8 + 8 + 32 + 8 + 1; // 633 B
pub const COMPACT_TRANSACT_PQ_BYTES: usize = 32 + 128 + 128 + 32 + 8 + 8 + 32 + 8 + 1; // 377 B
pub const COMPACT_TRANSACT_VAULT_BYTES: usize = 256 + 32 + 128 + 128 + 8 + 8 + 8 + 1; // 569 B
pub const MAX_VK_CHUNK_BYTES: usize = 960;
/// `first_nullifier(32) || note_version(1) || chunk_index(1)` before the chunk itself.
pub const PUBLISH_NOTES_HEADER_BYTES: usize = 32 + 1 + 1;

pub const TAG_INITIALIZE: u8 = 0;
pub const TAG_INITIALIZE_VAULT: u8 = 1;
pub const TAG_TRANSACT: u8 = 2;
pub const TAG_PUBLISH_NOTES: u8 = 3;
pub const TAG_SET_DEPOSIT_LIMITS: u8 = 4;
pub const TAG_PROPOSE_PQ_VERIFIER: u8 = 5;
pub const TAG_SUNSET_CLASSICAL: u8 = 6;
pub const TAG_EMERGENCY_TRIPWIRE_SUNSET: u8 = 7;
pub const TAG_INIT_PQ_PROOF_BUFFER: u8 = 8;
pub const TAG_UPLOAD_PQ_PROOF_CHUNK: u8 = 9;
pub const TAG_TRANSACT_PQ: u8 = 10;
pub const TAG_ACTIVATE_PQ_VERIFIER: u8 = 11;
pub const TAG_TRANSACT_VAULT: u8 = 12;
pub const TAG_UPLOAD_VK_CHUNK: u8 = 13;
pub const TAG_EXPAND_ROOT_BUFFER: u8 = 14;
pub const TAG_SET_DEPOSITS_PAUSED: u8 = 15;
pub const TAG_PROPOSE_AUTHORITY: u8 = 16;
pub const TAG_ACCEPT_AUTHORITY: u8 = 17;

/// Whether this build accepts the post-quantum upgrade path and Token-2022 mints.
///
/// The on-chain build does not. No post-quantum verifier exists yet, so activating one and then
/// sunsetting Groth16 would lock every deposit in the vault for good; and Token-2022 mints can
/// change their rules after deposits were made. Host builds keep both for simulation and tests.
pub const UPGRADE_PATHS_ENABLED: bool = cfg!(not(target_os = "solana"));

const fn is_post_quantum_tag(tag: u8) -> bool {
    matches!(
        tag,
        TAG_PROPOSE_PQ_VERIFIER
            | TAG_ACTIVATE_PQ_VERIFIER
            | TAG_SUNSET_CLASSICAL
            | TAG_EMERGENCY_TRIPWIRE_SUNSET
            | TAG_INIT_PQ_PROOF_BUFFER
            | TAG_UPLOAD_PQ_PROOF_CHUNK
            | TAG_TRANSACT_PQ
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactTransactData {
    pub proof: Groth16ProofBytes,
    pub merkle_root: [u8; 32],
    pub nullifiers: [[u8; 32]; DEFAULT_N_IN],
    pub out_commitments: [[u8; 32]; DEFAULT_N_OUT],
    pub tx_binding_hash: [u8; 32],
    pub relayer_fee: u64,
    pub public_delta_amount: u64,
    pub public_delta_asset: [u8; 32],
    pub expiry_slot: u64,
    pub is_shield: u8,
}

impl CompactTransactData {
    pub fn encode(&self) -> [u8; 1 + COMPACT_TRANSACT_BYTES] {
        let mut out = [0u8; 1 + COMPACT_TRANSACT_BYTES];
        let mut off = 0;
        out[off] = TAG_TRANSACT;
        off += 1;
        out[off..off + 64].copy_from_slice(&self.proof.a);
        off += 64;
        out[off..off + 128].copy_from_slice(&self.proof.b);
        off += 128;
        out[off..off + 64].copy_from_slice(&self.proof.c);
        off += 64;
        out[off..off + 32].copy_from_slice(&self.merkle_root);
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
        out[off..off + 8].copy_from_slice(&self.relayer_fee.to_le_bytes());
        off += 8;
        out[off..off + 8].copy_from_slice(&self.public_delta_amount.to_le_bytes());
        off += 8;
        out[off..off + 32].copy_from_slice(&self.public_delta_asset);
        off += 32;
        out[off..off + 8].copy_from_slice(&self.expiry_slot.to_le_bytes());
        off += 8;
        out[off] = self.is_shield;
        off += 1;
        debug_assert_eq!(off, out.len());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() != COMPACT_TRANSACT_BYTES {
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
        let read32 = |off: &mut usize| -> [u8; 32] {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes[*off..*off + 32]);
            *off += 32;
            buf
        };
        let read_u64 = |off: &mut usize| -> u64 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[*off..*off + 8]);
            *off += 8;
            u64::from_le_bytes(buf)
        };
        let merkle_root = read32(&mut off);
        let nullifiers = [
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
        ];
        let out_commitments = [
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
        ];
        let tx_binding_hash = read32(&mut off);
        let relayer_fee = read_u64(&mut off);
        let public_delta_amount = read_u64(&mut off);
        let public_delta_asset = read32(&mut off);
        let expiry_slot = read_u64(&mut off);
        let is_shield = bytes[off];
        if is_shield > 1 {
            return Err(RingError::InvalidDirectionFlag);
        }
        Ok(Self {
            proof: Groth16ProofBytes { a, b, c },
            merkle_root,
            nullifiers,
            out_commitments,
            tx_binding_hash,
            relayer_fee,
            public_delta_amount,
            public_delta_asset,
            expiry_slot,
            is_shield,
        })
    }

    pub fn to_full_instruction(
        &self,
        ring_program_id_fp: [u8; 32],
        relayer_pk_hash: [u8; 32],
        unshield_recipient_hash: [u8; 32],
    ) -> ShieldedTransferInstruction {
        ShieldedTransferInstruction {
            proof: self.proof,
            merkle_root: self.merkle_root,
            ring_program_id_fp,
            nullifiers: self.nullifiers,
            out_commitments: self.out_commitments,
            tx_binding_hash: self.tx_binding_hash,
            relayer_pk_hash,
            relayer_fee: Fr::from_u64(self.relayer_fee).to_be_bytes(),
            public_delta_amount: Fr::from_u64(self.public_delta_amount).to_be_bytes(),
            public_delta_asset: self.public_delta_asset,
            unshield_recipient_hash,
            expiry_slot: Fr::from_u64(self.expiry_slot).to_be_bytes(),
            is_shield: Fr::from_u64(self.is_shield as u64).to_be_bytes(),
        }
    }
}

/// Ultra-compact vault-bound `TransactVault` payload (`569` bytes + 1-byte tag = `570` B).
/// Omits `tx_binding_hash` and `public_delta_asset` because the live SBF runtime derives both
/// deterministically from `VaultAccountingState.asset_id_fp` and token-account owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactTransactVaultData {
    pub proof: Groth16ProofBytes,
    pub merkle_root: [u8; 32],
    pub nullifiers: [[u8; 32]; DEFAULT_N_IN],
    pub out_commitments: [[u8; 32]; DEFAULT_N_OUT],
    pub relayer_fee: u64,
    pub public_delta_amount: u64,
    pub expiry_slot: u64,
    pub is_shield: u8,
}

impl CompactTransactVaultData {
    pub fn encode(&self) -> [u8; 1 + COMPACT_TRANSACT_VAULT_BYTES] {
        let mut out = [0u8; 1 + COMPACT_TRANSACT_VAULT_BYTES];
        let mut off = 0;
        out[off] = TAG_TRANSACT_VAULT;
        off += 1;
        out[off..off + 64].copy_from_slice(&self.proof.a);
        off += 64;
        out[off..off + 128].copy_from_slice(&self.proof.b);
        off += 128;
        out[off..off + 64].copy_from_slice(&self.proof.c);
        off += 64;
        out[off..off + 32].copy_from_slice(&self.merkle_root);
        off += 32;
        for nf in &self.nullifiers {
            out[off..off + 32].copy_from_slice(nf);
            off += 32;
        }
        for cm in &self.out_commitments {
            out[off..off + 32].copy_from_slice(cm);
            off += 32;
        }
        out[off..off + 8].copy_from_slice(&self.relayer_fee.to_le_bytes());
        off += 8;
        out[off..off + 8].copy_from_slice(&self.public_delta_amount.to_le_bytes());
        off += 8;
        out[off..off + 8].copy_from_slice(&self.expiry_slot.to_le_bytes());
        off += 8;
        out[off] = self.is_shield;
        off += 1;
        debug_assert_eq!(off, out.len());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RingError> {
        if bytes.len() != COMPACT_TRANSACT_VAULT_BYTES {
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
        let read32 = |off: &mut usize| -> [u8; 32] {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes[*off..*off + 32]);
            *off += 32;
            buf
        };
        let read_u64 = |off: &mut usize| -> u64 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[*off..*off + 8]);
            *off += 8;
            u64::from_le_bytes(buf)
        };
        let merkle_root = read32(&mut off);
        let nullifiers = [
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
        ];
        let out_commitments = [
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
            read32(&mut off),
        ];
        let relayer_fee = read_u64(&mut off);
        let public_delta_amount = read_u64(&mut off);
        let expiry_slot = read_u64(&mut off);
        let is_shield = bytes[off];
        if is_shield > 1 {
            return Err(RingError::InvalidDirectionFlag);
        }
        Ok(Self {
            proof: Groth16ProofBytes { a, b, c },
            merkle_root,
            nullifiers,
            out_commitments,
            relayer_fee,
            public_delta_amount,
            expiry_slot,
            is_shield,
        })
    }

    pub fn into_compact_transact(
        &self,
        public_delta_asset: [u8; 32],
        tx_binding_hash: [u8; 32],
    ) -> CompactTransactData {
        CompactTransactData {
            proof: self.proof,
            merkle_root: self.merkle_root,
            nullifiers: self.nullifiers,
            out_commitments: self.out_commitments,
            tx_binding_hash,
            relayer_fee: self.relayer_fee,
            public_delta_amount: self.public_delta_amount,
            public_delta_asset,
            expiry_slot: self.expiry_slot,
            is_shield: self.is_shield,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivacyProgramInstruction {
    Initialize {
        vk_hash: [u8; 32],
        upgrade_authority: [u8; 32],
        min_migration_slots: u64,
        denomination_policy: u8,
    },
    InitializeVault {
        mint: [u8; 32],
        token_program: [u8; 32],
        allow_verified_fee_delta: u8,
        limits: DepositLimits,
    },
    Transact(Box<CompactTransactData>),
    TransactVault(Box<CompactTransactVaultData>),
    UploadVkChunk {
        offset: u16,
        chunk: alloc::vec::Vec<u8>,
    },
    ExpandRootBuffer,
    /// Part of the encrypted notes of a transfer. Changes no state: it puts the ciphertexts on
    /// chain so a wallet can be rebuilt from its seed. Wallets authenticate by decrypting.
    PublishNotes,
    SetDepositLimits(DepositLimits),
    SetDepositsPaused(bool),
    ProposeAuthority {
        new_authority: [u8; 32],
    },
    AcceptAuthority,
    ProposePqVerifier {
        pq_vk_hash: [u8; 32],
    },
    ActivatePqVerifier,
    SunsetClassical,
    EmergencyTripwireSunset {
        witness_scalar_be: [u8; 32],
    },
    InitPqProofBuffer {
        total_len: u32,
        expected_digest: [u8; 32],
        tx_binding_hash: [u8; 32],
    },
    UploadPqProofChunk {
        offset: u32,
        chunk: alloc::vec::Vec<u8>,
    },
    TransactPq(Box<CompactTransactData>),
}

impl PrivacyProgramInstruction {
    pub fn decode(data: &[u8]) -> Result<Self, RingError> {
        let (&tag, rest) = data
            .split_first()
            .ok_or(RingError::InvalidInstructionData)?;
        if !UPGRADE_PATHS_ENABLED && is_post_quantum_tag(tag) {
            return Err(RingError::PqVerifierNotActive);
        }
        match tag {
            TAG_INITIALIZE => {
                if rest.len() != 73 {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut vk_hash = [0u8; 32];
                vk_hash.copy_from_slice(&rest[0..32]);
                let mut upgrade_authority = [0u8; 32];
                upgrade_authority.copy_from_slice(&rest[32..64]);
                let mut slots_b = [0u8; 8];
                slots_b.copy_from_slice(&rest[64..72]);
                Ok(Self::Initialize {
                    vk_hash,
                    upgrade_authority,
                    min_migration_slots: u64::from_le_bytes(slots_b),
                    denomination_policy: rest[72],
                })
            }
            TAG_INITIALIZE_VAULT => {
                if rest.len() != 65 + DepositLimits::WIRE_LEN {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut mint = [0u8; 32];
                mint.copy_from_slice(&rest[0..32]);
                let mut token_program = [0u8; 32];
                token_program.copy_from_slice(&rest[32..64]);
                Ok(Self::InitializeVault {
                    mint,
                    token_program,
                    allow_verified_fee_delta: rest[64],
                    limits: DepositLimits::from_bytes(&rest[65..])
                        .ok_or(RingError::InvalidInstructionData)?,
                })
            }
            TAG_TRANSACT => Ok(Self::Transact(Box::new(CompactTransactData::decode(rest)?))),
            TAG_PUBLISH_NOTES => {
                let chunk_len = rest.len().saturating_sub(PUBLISH_NOTES_HEADER_BYTES);
                if chunk_len == 0 || chunk_len > MAX_NOTE_CHUNK_BYTES {
                    return Err(RingError::InvalidInstructionData);
                }
                Ok(Self::PublishNotes)
            }
            TAG_SET_DEPOSIT_LIMITS => DepositLimits::from_bytes(rest)
                .map(Self::SetDepositLimits)
                .ok_or(RingError::InvalidInstructionData),
            TAG_SET_DEPOSITS_PAUSED => match rest {
                [0] => Ok(Self::SetDepositsPaused(false)),
                [1] => Ok(Self::SetDepositsPaused(true)),
                _ => Err(RingError::InvalidInstructionData),
            },
            TAG_PROPOSE_AUTHORITY => Ok(Self::ProposeAuthority {
                new_authority: rest
                    .try_into()
                    .map_err(|_| RingError::InvalidInstructionData)?,
            }),
            TAG_ACCEPT_AUTHORITY => {
                if !rest.is_empty() {
                    return Err(RingError::InvalidInstructionData);
                }
                Ok(Self::AcceptAuthority)
            }
            TAG_PROPOSE_PQ_VERIFIER => {
                if rest.len() != 32 {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut pq_vk_hash = [0u8; 32];
                pq_vk_hash.copy_from_slice(rest);
                Ok(Self::ProposePqVerifier { pq_vk_hash })
            }
            TAG_ACTIVATE_PQ_VERIFIER => {
                if !rest.is_empty() {
                    return Err(RingError::InvalidInstructionData);
                }
                Ok(Self::ActivatePqVerifier)
            }
            TAG_SUNSET_CLASSICAL => {
                if !rest.is_empty() {
                    return Err(RingError::InvalidInstructionData);
                }
                Ok(Self::SunsetClassical)
            }
            TAG_EMERGENCY_TRIPWIRE_SUNSET => {
                if rest.len() != 32 {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut witness_scalar_be = [0u8; 32];
                witness_scalar_be.copy_from_slice(rest);
                Ok(Self::EmergencyTripwireSunset { witness_scalar_be })
            }
            TAG_INIT_PQ_PROOF_BUFFER => {
                if rest.len() != 68 {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut len_b = [0u8; 4];
                len_b.copy_from_slice(&rest[0..4]);
                let mut expected_digest = [0u8; 32];
                expected_digest.copy_from_slice(&rest[4..36]);
                let mut tx_binding_hash = [0u8; 32];
                tx_binding_hash.copy_from_slice(&rest[36..68]);
                Ok(Self::InitPqProofBuffer {
                    total_len: u32::from_le_bytes(len_b),
                    expected_digest,
                    tx_binding_hash,
                })
            }
            TAG_UPLOAD_PQ_PROOF_CHUNK => {
                if rest.len() < 5 || rest.len() - 4 > MAX_PQ_CHUNK_BYTES {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut off_b = [0u8; 4];
                off_b.copy_from_slice(&rest[0..4]);
                Ok(Self::UploadPqProofChunk {
                    offset: u32::from_le_bytes(off_b),
                    chunk: rest[4..].to_vec(),
                })
            }
            TAG_TRANSACT_PQ => {
                if rest.len() != COMPACT_TRANSACT_PQ_BYTES {
                    return Err(RingError::InvalidInstructionData);
                }
                let mut full = alloc::vec![0u8; COMPACT_TRANSACT_BYTES];
                full[256..].copy_from_slice(rest);
                Ok(Self::TransactPq(Box::new(CompactTransactData::decode(
                    &full,
                )?)))
            }
            TAG_TRANSACT_VAULT => Ok(Self::TransactVault(Box::new(
                CompactTransactVaultData::decode(rest)?,
            ))),
            TAG_UPLOAD_VK_CHUNK => {
                if rest.len() < 3 || rest.len() - 2 > MAX_VK_CHUNK_BYTES {
                    return Err(RingError::InvalidInstructionData);
                }
                let offset = u16::from_le_bytes([rest[0], rest[1]]);
                Ok(Self::UploadVkChunk {
                    offset,
                    chunk: rest[2..].to_vec(),
                })
            }
            TAG_EXPAND_ROOT_BUFFER => {
                if !rest.is_empty() {
                    return Err(RingError::InvalidInstructionData);
                }
                Ok(Self::ExpandRootBuffer)
            }
            _ => Err(RingError::InvalidInstructionData),
        }
    }
}
