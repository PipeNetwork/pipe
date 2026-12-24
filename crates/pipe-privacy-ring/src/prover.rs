//! Client-side local prover, shielded key derivation, denomination bucket splitting,
//! constant-shape `(4, 4)` dummy-UTXO padding, and fixed-size `4096`-byte proof envelopes.
//!
//! Witness generation (`nullifier_sk`, spending keys, plaintext amounts, blinding factors)
//! executes EXCLUSIVELY on the local client device.

use crate::encryption::{
    encrypt_note_checked, EncryptedNotePayload, ENCRYPTED_NOTE_WIRE_LEN, NOTE_MEMO_LEN,
};
use crate::error::RingError;
use crate::field::Fr;
use crate::r1cs::verify_r1cs_witness;
use crate::state::{Groth16ProofBytes, ShieldedTransferInstruction, SHIELDED_TX_INSTRUCTION_BYTES};
use crate::utxo::{
    compute_nullifier, owner_pk_hash, owner_pk_hash_diversified, tx_binding_hash, utxo_hash,
    DenominationPolicy, InputWitness, MerklePath, PublicInputs, TransitionWitness, TxContext, Utxo,
    DEFAULT_N_IN, DEFAULT_N_OUT,
};
use crate::verifier::{verify_groth16_proof, Groth16VerifyingKey};
use ark_bn254::Bn254;
use ark_groth16::ProvingKey;
pub use ml_kem::DecapsulationKey768;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ENVELOPE_MAGIC: [u8; 4] = *b"PRV1";
pub const ENVELOPE_VERSION: u32 = 1;
/// Uniform padded proof envelope size to defeat transaction-size fingerprinting.
pub const PADDED_ENVELOPE_BYTES: usize = 4_096;
/// Serialized inner payload before padding: `magic(4) + version(4) + ix(832) + 4*note(944) = 1784`.
pub const ENVELOPE_INNER_BYTES: usize =
    4 + 4 + SHIELDED_TX_INSTRUCTION_BYTES + DEFAULT_N_OUT * ENCRYPTED_NOTE_WIRE_LEN;

/// v2 Hybrid PQ proof envelope carrying `ML-KEM-768 + X25519` encrypted notes (`1324 B` each).
pub const ENVELOPE_V2_MAGIC: [u8; 4] = *b"PRV2";
pub const ENVELOPE_V2_VERSION: u32 = 2;
/// Fixed uniform v2 envelope size (fits cleanly inside the existing `16384 B` 3-hop onion packet).
pub const PADDED_ENVELOPE_V2_BYTES: usize = 6_656;
pub const ENVELOPE_V2_INNER_BYTES: usize =
    4 + 4 + SHIELDED_TX_INSTRUCTION_BYTES + DEFAULT_N_OUT * crate::encryption::HYBRID_NOTE_WIRE_LEN;

/// Convert arbitrary 32-byte key/mint into a canonical BN254 `Fr` element (domain-hashed).
pub fn bytes_to_fr_domain(domain: &[u8], bytes: &[u8; 32]) -> Fr {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(bytes);
    let digest: [u8; 32] = h.finalize().into();
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    Fr::from_be_bytes_canonical(&truncated).unwrap_or(Fr::ZERO)
}

/// Convert a Solana pubkey/address to its canonical domain-separated `Fr` hash.
pub fn pubkey_to_fr(pubkey: &[u8; 32]) -> Fr {
    crate::utxo::pubkey_to_fr(pubkey)
}

/// Convert a mint pubkey to its canonical `Fr` asset ID.
pub fn mint_to_asset_fr(mint: &[u8; 32]) -> Fr {
    bytes_to_fr_domain(b"pipe-privacy-asset-v1\n", mint)
}

/// Secret shielded identity (`ZeroizeOnDrop`). Never leaves the client device.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShieldedKeypair {
    pub master_seed: [u8; 32],
    pub nullifier_sk: Fr,
    pub viewing_sk: [u8; 32],
    pub viewing_pk: [u8; 32],
    pub mlkem768_seed: [u8; 64],
    pub viewing_mlkem768_pk: [u8; crate::encryption::NOTE_MLKEM768_PK_LEN],
    pub diversifier_seed: [u8; 32],
    pub owner_pk_hash: Fr,
}

/// Deterministically derive the private owner-PK-hash diversifier field element for `index`.
/// Ensures all `DIVERSIFIER_POOL_SIZE` diversified `ppriv2...` addresses have distinct,
/// unlinkable `owner_pk_hash` values while keeping spending authority solely under `nullifier_sk`.
pub fn derive_owner_diversifier(diversifier_seed: &[u8; 32], index: u8) -> Fr {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-owner-div-v2\n");
    h.update(diversifier_seed);
    h.update([index]);
    let digest: [u8; 32] = h.finalize().into();
    let mut trunc = [0u8; 32];
    trunc[1..32].copy_from_slice(&digest[0..31]);
    Fr::from_be_bytes_canonical(&trunc).unwrap_or(Fr::ONE)
}

impl ShieldedKeypair {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let nullifier_sk = bytes_to_fr_domain(b"pipe-privacy-nullifier-sk-v1\n", &master_seed);
        let mut h = Sha256::new();
        h.update(b"pipe-privacy-viewing-sk-v1\n");
        h.update(master_seed);
        let viewing_sk: [u8; 32] = h.finalize().into();
        let viewing_pk = x25519_dalek::x25519(viewing_sk, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mlkem768_seed = crate::encryption::derive_mlkem768_viewing_seed(&master_seed);
        let (_dk, viewing_mlkem768_pk) =
            crate::encryption::derive_mlkem768_viewing_key(&master_seed);
        let mut hd = Sha256::new();
        hd.update(b"pipe-privacy-diversifier-seed-v1\n");
        hd.update(master_seed);
        let diversifier_seed: [u8; 32] = hd.finalize().into();
        let owner_pk_hash = owner_pk_hash(nullifier_sk);
        Self {
            master_seed,
            nullifier_sk,
            viewing_sk,
            viewing_pk,
            mlkem768_seed,
            viewing_mlkem768_pk,
            diversifier_seed,
            owner_pk_hash,
        }
    }

    pub fn mlkem768_decapsulation_key(&self) -> DecapsulationKey768 {
        DecapsulationKey768::from_seed(self.mlkem768_seed.into())
    }

    /// Export a watch-only Incoming Viewing Key (`pivk1...`) containing ZERO spend authority.
    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        let diversified_owner_pk_hashes =
            core::array::from_fn(|idx| self.diversified_owner_pk_hash(idx as u8).to_be_bytes());
        IncomingViewingKey {
            owner_pk_hash: self.owner_pk_hash.to_be_bytes(),
            viewing_sk: self.viewing_sk,
            mlkem768_seed: self.mlkem768_seed,
            diversifier_seed: self.diversifier_seed,
            diversified_owner_pk_hashes,
        }
    }

    pub fn diversified_owner_pk_hash(&self, index: u8) -> Fr {
        let div = derive_owner_diversifier(&self.diversifier_seed, index);
        owner_pk_hash_diversified(self.nullifier_sk, div)
    }

    /// Resolve the private `owner_diversifier` matching `owner_pk` (primary `0` or pool `0..8`).
    pub fn diversifier_for_owner_pk_hash(&self, owner_pk: Fr) -> Option<Fr> {
        if owner_pk == self.owner_pk_hash {
            return Some(Fr::ZERO);
        }
        for idx in 0..crate::encryption::DIVERSIFIER_POOL_SIZE as u8 {
            let div = derive_owner_diversifier(&self.diversifier_seed, idx);
            if owner_pk_hash_diversified(self.nullifier_sk, div) == owner_pk {
                return Some(div);
            }
        }
        None
    }

    /// Derive a truly unlinkable diversified `ppriv2...` address from the stateless `T = 8` pool.
    /// Each index has a distinct `owner_pk_hash`, `viewing_pk`, AND `viewing_mlkem768_pk`.
    pub fn diversified_address_v2(&self, index: u8) -> Result<ShieldedAddressV2, RingError> {
        if (index as usize) >= crate::encryption::DIVERSIFIER_POOL_SIZE {
            return Err(RingError::InvalidInstructionData);
        }
        let (_x_sk, x_pk, _ml_dk, ml_pk) =
            crate::encryption::derive_diversified_viewing_keys(&self.diversifier_seed, index);
        let div_owner = self.diversified_owner_pk_hash(index).to_be_bytes();
        Ok(ShieldedAddressV2 {
            owner_pk_hash: div_owner,
            viewing_pk: x_pk,
            viewing_mlkem768_pk: ml_pk,
        })
    }

    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let kp = Self::from_seed(seed);
        seed.zeroize();
        kp
    }

    pub fn shielded_address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner_pk_hash: self.owner_pk_hash.to_be_bytes(),
            viewing_pk: self.viewing_pk,
        }
    }

    pub fn shielded_address_v2(&self) -> ShieldedAddressV2 {
        ShieldedAddressV2 {
            owner_pk_hash: self.owner_pk_hash.to_be_bytes(),
            viewing_pk: self.viewing_pk,
            viewing_mlkem768_pk: self.viewing_mlkem768_pk,
        }
    }
}

/// Checksum of encoded addresses and viewing keys. The tag names the hash `owner_pk_hash` was made
/// with, so strings from before it matched `sol_poseidon` are refused: a payment to such an
/// address could never be spent.
fn address_checksum(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-address-sol-poseidon-v1\n");
    h.update(raw);
    h.finalize().into()
}

/// Watch-only Incoming Viewing Key (`pivk1...`): can scan/decrypt primary + all `T = 8`
/// diversified `ppriv2...` addresses (each with its own unlinkable `owner_pk_hash`)
/// and carries ZERO `master_seed` or `nullifier_sk`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IncomingViewingKey {
    pub owner_pk_hash: [u8; 32],
    pub viewing_sk: [u8; 32],
    pub mlkem768_seed: [u8; 64],
    pub diversifier_seed: [u8; 32],
    pub diversified_owner_pk_hashes: [[u8; 32]; crate::encryption::DIVERSIFIER_POOL_SIZE],
}

impl IncomingViewingKey {
    pub const PREFIX: &'static str = "pivk1";
    pub const RAW_LEN: usize =
        32 + 32 + 64 + 32 + crate::encryption::DIVERSIFIER_POOL_SIZE * 32 + 4; // 420 B

    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(Self::RAW_LEN);
        raw.extend_from_slice(&self.owner_pk_hash);
        raw.extend_from_slice(&self.viewing_sk);
        raw.extend_from_slice(&self.mlkem768_seed);
        raw.extend_from_slice(&self.diversifier_seed);
        for h in &self.diversified_owner_pk_hashes {
            raw.extend_from_slice(h);
        }
        let chk = address_checksum(&raw);
        raw.extend_from_slice(&chk[0..4]);
        let s = format!("{}{}", Self::PREFIX, bs58::encode(&raw).into_string());
        raw.zeroize();
        s
    }

    pub fn decode(s: &str) -> Option<Self> {
        let body = s.strip_prefix(Self::PREFIX)?;
        let mut raw = bs58::decode(body).into_vec().ok()?;
        if raw.len() != Self::RAW_LEN {
            raw.zeroize();
            return None;
        }
        let chk = address_checksum(&raw[0..Self::RAW_LEN - 4]);
        if raw[Self::RAW_LEN - 4..Self::RAW_LEN] != chk[0..4] {
            raw.zeroize();
            return None;
        }
        let mut owner_pk_hash = [0u8; 32];
        let mut viewing_sk = [0u8; 32];
        let mut mlkem768_seed = [0u8; 64];
        let mut diversifier_seed = [0u8; 32];
        let mut diversified_owner_pk_hashes = [[0u8; 32]; crate::encryption::DIVERSIFIER_POOL_SIZE];
        owner_pk_hash.copy_from_slice(&raw[0..32]);
        viewing_sk.copy_from_slice(&raw[32..64]);
        mlkem768_seed.copy_from_slice(&raw[64..128]);
        diversifier_seed.copy_from_slice(&raw[128..160]);
        let mut off = 160;
        for slot in &mut diversified_owner_pk_hashes {
            slot.copy_from_slice(&raw[off..off + 32]);
            off += 32;
        }
        raw.zeroize();
        let _ = Fr::from_be_bytes_canonical(&owner_pk_hash)?;
        for h in &diversified_owner_pk_hashes {
            let _ = Fr::from_be_bytes_canonical(h)?;
        }
        Some(Self {
            owner_pk_hash,
            viewing_sk,
            mlkem768_seed,
            diversifier_seed,
            diversified_owner_pk_hashes,
        })
    }

    pub fn primary_mlkem_dk(&self) -> DecapsulationKey768 {
        DecapsulationKey768::from_seed(self.mlkem768_seed.into())
    }

    /// Pre-expand the primary + `T = 8` diversified hybrid viewing keypool for uniform scanning.
    pub fn expanded_hybrid_pool(&self) -> Vec<([u8; 32], DecapsulationKey768)> {
        let mut pool = Vec::with_capacity(1 + crate::encryption::DIVERSIFIER_POOL_SIZE);
        pool.push((self.viewing_sk, self.primary_mlkem_dk()));
        for idx in 0..crate::encryption::DIVERSIFIER_POOL_SIZE as u8 {
            let (x_sk, _x_pk, ml_dk, _ml_pk) =
                crate::encryption::derive_diversified_viewing_keys(&self.diversifier_seed, idx);
            pool.push((x_sk, ml_dk));
        }
        pool
    }

    /// Returns `true` iff `owner_be` matches this wallet's primary or any diversified `owner_pk_hash`.
    /// Callers MUST verify this after trial decryption to reject poisoned/unspendable notes.
    pub fn owns_owner_pk_hash(&self, owner_be: &[u8; 32]) -> bool {
        self.owner_pk_hash == *owner_be
            || self
                .diversified_owner_pk_hashes
                .iter()
                .any(|h| h == owner_be)
    }

    pub fn diversified_address_v2(&self, index: u8) -> Result<ShieldedAddressV2, RingError> {
        if (index as usize) >= crate::encryption::DIVERSIFIER_POOL_SIZE {
            return Err(RingError::InvalidInstructionData);
        }
        let (_x_sk, x_pk, _ml_dk, ml_pk) =
            crate::encryption::derive_diversified_viewing_keys(&self.diversifier_seed, index);
        Ok(ShieldedAddressV2 {
            owner_pk_hash: self.diversified_owner_pk_hashes[index as usize],
            viewing_pk: x_pk,
            viewing_mlkem768_pk: ml_pk,
        })
    }
}

/// Public v2 hybrid post-quantum shielded address (`ppriv2...`):
/// `owner_pk_hash(32) || viewing_x25519_pk(32) || viewing_mlkem768_pk(1184) || checksum(4) = 1252 B`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedAddressV2 {
    pub owner_pk_hash: [u8; 32],
    pub viewing_pk: [u8; 32],
    pub viewing_mlkem768_pk: [u8; crate::encryption::NOTE_MLKEM768_PK_LEN],
}

impl ShieldedAddressV2 {
    pub const PREFIX: &'static str = "ppriv2";
    pub const RAW_LEN: usize = 32 + 32 + crate::encryption::NOTE_MLKEM768_PK_LEN + 4;

    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(Self::RAW_LEN);
        raw.extend_from_slice(&self.owner_pk_hash);
        raw.extend_from_slice(&self.viewing_pk);
        raw.extend_from_slice(&self.viewing_mlkem768_pk);
        let chk = address_checksum(&raw);
        raw.extend_from_slice(&chk[0..4]);
        format!("{}{}", Self::PREFIX, bs58::encode(raw).into_string())
    }

    pub fn decode(s: &str) -> Option<Self> {
        let body = s.strip_prefix(Self::PREFIX)?;
        let raw = bs58::decode(body).into_vec().ok()?;
        if raw.len() != Self::RAW_LEN {
            return None;
        }
        let chk = address_checksum(&raw[0..Self::RAW_LEN - 4]);
        if raw[Self::RAW_LEN - 4..Self::RAW_LEN] != chk[0..4] {
            return None;
        }
        let mut owner_pk_hash = [0u8; 32];
        let mut viewing_pk = [0u8; 32];
        let mut viewing_mlkem768_pk = [0u8; crate::encryption::NOTE_MLKEM768_PK_LEN];
        owner_pk_hash.copy_from_slice(&raw[0..32]);
        viewing_pk.copy_from_slice(&raw[32..64]);
        viewing_mlkem768_pk.copy_from_slice(&raw[64..64 + crate::encryption::NOTE_MLKEM768_PK_LEN]);
        let _ = Fr::from_be_bytes_canonical(&owner_pk_hash)?;
        Some(Self {
            owner_pk_hash,
            viewing_pk,
            viewing_mlkem768_pk,
        })
    }

    pub fn owner_fr(&self) -> Fr {
        Fr::from_be_bytes_canonical(&self.owner_pk_hash).unwrap_or(Fr::ZERO)
    }
}

/// Decoded recipient address supporting both legacy `ppriv1...` and hybrid PQ `ppriv2...`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientAddress {
    V1(ShieldedAddress),
    V2(Box<ShieldedAddressV2>),
}

impl RecipientAddress {
    pub fn decode(s: &str) -> Option<Self> {
        if s.starts_with(ShieldedAddressV2::PREFIX) {
            ShieldedAddressV2::decode(s).map(|a| Self::V2(Box::new(a)))
        } else {
            ShieldedAddress::decode(s).map(Self::V1)
        }
    }
}

/// Public shielded payment address (`owner_pk_hash(32) || viewing_pk(32) || checksum(4)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldedAddress {
    pub owner_pk_hash: [u8; 32],
    pub viewing_pk: [u8; 32],
}

impl ShieldedAddress {
    pub const PREFIX: &'static str = "ppriv1";

    pub fn encode(&self) -> String {
        let mut raw = [0u8; 68];
        raw[0..32].copy_from_slice(&self.owner_pk_hash);
        raw[32..64].copy_from_slice(&self.viewing_pk);
        let chk = address_checksum(&raw[0..64]);
        raw[64..68].copy_from_slice(&chk[0..4]);
        format!("{}{}", Self::PREFIX, bs58::encode(raw).into_string())
    }

    pub fn decode(s: &str) -> Option<Self> {
        let body = s.strip_prefix(Self::PREFIX)?;
        let raw = bs58::decode(body).into_vec().ok()?;
        if raw.len() != 68 {
            return None;
        }
        let chk = address_checksum(&raw[0..64]);
        if raw[64..68] != chk[0..4] {
            return None;
        }
        let mut owner_pk_hash = [0u8; 32];
        let mut viewing_pk = [0u8; 32];
        owner_pk_hash.copy_from_slice(&raw[0..32]);
        viewing_pk.copy_from_slice(&raw[32..64]);
        // Validate owner_pk_hash is canonical `< p`.
        let _ = Fr::from_be_bytes_canonical(&owner_pk_hash)?;
        Some(Self {
            owner_pk_hash,
            viewing_pk,
        })
    }

    pub fn owner_fr(&self) -> Fr {
        Fr::from_be_bytes_canonical(&self.owner_pk_hash).unwrap_or(Fr::ZERO)
    }
}

/// Owned spendable note with its depth-26 Merkle witness.
#[derive(Clone, Debug)]
pub struct OwnedNote {
    pub utxo: Utxo,
    pub leaf_index: u64,
    pub path: MerklePath,
}

/// Desired shielded output note before dummy padding.
#[derive(Clone, Debug)]
pub struct OutputSpec {
    pub recipient: ShieldedAddress,
    pub asset: Fr,
    pub amount: u64,
    pub memo: [u8; NOTE_MEMO_LEN],
}

/// Split an arbitrary amount into power-of-2 denomination buckets (largest first).
pub fn split_power_of_two_buckets(mut amount: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut bit = 63i32;
    while bit >= 0 {
        let b = 1u64 << (bit as u32);
        if amount >= b {
            out.push(b);
            amount -= b;
        }
        bit -= 1;
    }
    out
}

/// Uniform `4096`-byte padded proof envelope ready for multi-hop mix relaying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddedProofEnvelope {
    pub bytes: [u8; PADDED_ENVELOPE_BYTES],
}

/// Offset inside `PaddedProofEnvelope` where the optional raw 32-byte Solana
/// `unshield_recipient_pubkey` is stored (all-zero for shields & private transfers).
pub const ENVELOPE_RECIPIENT_OFFSET: usize = ENVELOPE_INNER_BYTES;
/// Offset inside `PaddedProofEnvelope` where the optional raw 32-byte SPL mint pubkey is stored.
pub const ENVELOPE_MINT_OFFSET: usize = ENVELOPE_RECIPIENT_OFFSET + 32;
/// Offset inside `PaddedProofEnvelope` where the optional raw 32-byte token program ID is stored.
pub const ENVELOPE_TOKEN_PROGRAM_OFFSET: usize = ENVELOPE_MINT_OFFSET + 32;
/// Offset inside `PaddedProofEnvelopeV2` where the optional raw 32-byte Solana
/// `unshield_recipient_pubkey` is stored (all-zero for shields & private transfers).
pub const ENVELOPE_V2_RECIPIENT_OFFSET: usize = ENVELOPE_V2_INNER_BYTES;
/// Offset inside `PaddedProofEnvelopeV2` where the optional raw 32-byte SPL mint pubkey is stored.
pub const ENVELOPE_V2_MINT_OFFSET: usize = ENVELOPE_V2_RECIPIENT_OFFSET + 32;
/// Offset inside `PaddedProofEnvelopeV2` where the optional raw 32-byte token program ID is stored.
pub const ENVELOPE_V2_TOKEN_PROGRAM_OFFSET: usize = ENVELOPE_V2_MINT_OFFSET + 32;

fn validate_envelope_recipient_binding(
    recipient_pk: [u8; 32],
    ix: &ShieldedTransferInstruction,
) -> Result<[u8; 32], RingError> {
    let is_unshield = ix.is_shield == [0u8; 32] && ix.public_delta_amount != [0u8; 32];
    if is_unshield {
        if recipient_pk == [0u8; 32]
            || pubkey_to_fr(&recipient_pk).to_be_bytes() != ix.unshield_recipient_hash
        {
            return Err(RingError::TxBindingMismatch);
        }
    } else if recipient_pk != [0u8; 32]
        && pubkey_to_fr(&recipient_pk).to_be_bytes() != ix.unshield_recipient_hash
    {
        return Err(RingError::TxBindingMismatch);
    }
    Ok(recipient_pk)
}

pub type EnvelopeL1Meta = ([u8; 32], [u8; 32], [u8; 32]);

fn validate_envelope_l1_meta(
    recipient_pk: [u8; 32],
    mint: [u8; 32],
    token_program: [u8; 32],
    ix: &ShieldedTransferInstruction,
) -> Result<EnvelopeL1Meta, RingError> {
    let recp = validate_envelope_recipient_binding(recipient_pk, ix)?;
    if mint != [0u8; 32] && mint_to_asset_fr(&mint).to_be_bytes() != ix.public_delta_asset {
        return Err(RingError::VaultInvariantViolation);
    }
    if token_program != [0u8; 32]
        && token_program != crate::state::SPL_TOKEN_PROGRAM_ID
        && token_program != crate::state::TOKEN_2022_PROGRAM_ID
    {
        return Err(RingError::InvalidCpiProgram);
    }
    Ok((recp, mint, token_program))
}

impl PaddedProofEnvelope {
    pub fn pack(
        ix: &ShieldedTransferInstruction,
        encrypted_notes: &[EncryptedNotePayload; DEFAULT_N_OUT],
    ) -> Self {
        Self::pack_with_recipient(ix, encrypted_notes, [0u8; 32])
    }

    pub fn pack_with_recipient(
        ix: &ShieldedTransferInstruction,
        encrypted_notes: &[EncryptedNotePayload; DEFAULT_N_OUT],
        unshield_recipient_pubkey: [u8; 32],
    ) -> Self {
        Self::pack_with_l1_meta(
            ix,
            encrypted_notes,
            unshield_recipient_pubkey,
            [0u8; 32],
            [0u8; 32],
        )
    }

    pub fn pack_with_l1_meta(
        ix: &ShieldedTransferInstruction,
        encrypted_notes: &[EncryptedNotePayload; DEFAULT_N_OUT],
        unshield_recipient_pubkey: [u8; 32],
        public_delta_mint: [u8; 32],
        token_program: [u8; 32],
    ) -> Self {
        let mut bytes = [0u8; PADDED_ENVELOPE_BYTES];
        bytes[0..4].copy_from_slice(&ENVELOPE_MAGIC);
        bytes[4..8].copy_from_slice(&ENVELOPE_VERSION.to_le_bytes());
        let ix_bytes = ix.to_bytes();
        let mut off = 8;
        bytes[off..off + SHIELDED_TX_INSTRUCTION_BYTES].copy_from_slice(&ix_bytes);
        off += SHIELDED_TX_INSTRUCTION_BYTES;
        for note in encrypted_notes {
            bytes[off..off + ENCRYPTED_NOTE_WIRE_LEN].copy_from_slice(&note.to_bytes());
            off += ENCRYPTED_NOTE_WIRE_LEN;
        }
        debug_assert_eq!(off, ENVELOPE_INNER_BYTES);
        bytes[ENVELOPE_RECIPIENT_OFFSET..ENVELOPE_RECIPIENT_OFFSET + 32]
            .copy_from_slice(&unshield_recipient_pubkey);
        bytes[ENVELOPE_MINT_OFFSET..ENVELOPE_MINT_OFFSET + 32].copy_from_slice(&public_delta_mint);
        bytes[ENVELOPE_TOKEN_PROGRAM_OFFSET..ENVELOPE_TOKEN_PROGRAM_OFFSET + 32]
            .copy_from_slice(&token_program);
        // Padding length metadata in last 4 bytes is deterministic constant.
        let pad_len = (PADDED_ENVELOPE_BYTES - ENVELOPE_INNER_BYTES - 96 - 4) as u32;
        bytes[PADDED_ENVELOPE_BYTES - 4..PADDED_ENVELOPE_BYTES]
            .copy_from_slice(&pad_len.to_le_bytes());
        Self { bytes }
    }

    pub fn unshield_recipient_pubkey(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.bytes[ENVELOPE_RECIPIENT_OFFSET..ENVELOPE_RECIPIENT_OFFSET + 32]);
        out
    }

    pub fn public_delta_mint(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.bytes[ENVELOPE_MINT_OFFSET..ENVELOPE_MINT_OFFSET + 32]);
        out
    }

    pub fn token_program(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(
            &self.bytes[ENVELOPE_TOKEN_PROGRAM_OFFSET..ENVELOPE_TOKEN_PROGRAM_OFFSET + 32],
        );
        out
    }

    pub fn validate_recipient_binding(
        &self,
        ix: &ShieldedTransferInstruction,
    ) -> Result<[u8; 32], RingError> {
        validate_envelope_recipient_binding(self.unshield_recipient_pubkey(), ix)
    }

    pub fn validate_l1_meta_binding(
        &self,
        ix: &ShieldedTransferInstruction,
    ) -> Result<EnvelopeL1Meta, RingError> {
        validate_envelope_l1_meta(
            self.unshield_recipient_pubkey(),
            self.public_delta_mint(),
            self.token_program(),
            ix,
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PADDED_ENVELOPE_BYTES {
            return None;
        }
        if bytes[0..4] != ENVELOPE_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        if version != ENVELOPE_VERSION {
            return None;
        }
        let mut arr = [0u8; PADDED_ENVELOPE_BYTES];
        arr.copy_from_slice(bytes);
        Some(Self { bytes: arr })
    }

    pub fn unpack(
        &self,
    ) -> Result<
        (
            ShieldedTransferInstruction,
            [EncryptedNotePayload; DEFAULT_N_OUT],
        ),
        RingError,
    > {
        if self.bytes[0..4] != ENVELOPE_MAGIC {
            return Err(RingError::InvalidInstructionData);
        }
        let version = u32::from_le_bytes(self.bytes[4..8].try_into().unwrap());
        if version != ENVELOPE_VERSION {
            return Err(RingError::InvalidInstructionData);
        }
        let mut off = 8;
        let ix = ShieldedTransferInstruction::from_bytes(
            &self.bytes[off..off + SHIELDED_TX_INSTRUCTION_BYTES],
        )?;
        off += SHIELDED_TX_INSTRUCTION_BYTES;
        let mut notes = [EncryptedNotePayload {
            epk: [0u8; 32],
            nonce: [0u8; 12],
            ciphertext: [0u8; crate::encryption::NOTE_CIPHERTEXT_LEN],
        }; DEFAULT_N_OUT];
        for slot in &mut notes {
            *slot =
                EncryptedNotePayload::from_bytes(&self.bytes[off..off + ENCRYPTED_NOTE_WIRE_LEN])
                    .ok_or(RingError::InvalidInstructionData)?;
            off += ENCRYPTED_NOTE_WIRE_LEN;
        }
        Ok((ix, notes))
    }

    pub fn as_bytes(&self) -> &[u8; PADDED_ENVELOPE_BYTES] {
        &self.bytes
    }
}

/// Desired v2 hybrid PQ shielded output note before dummy padding.
#[derive(Clone, Debug)]
pub struct HybridOutputSpec {
    pub recipient: ShieldedAddressV2,
    pub asset: Fr,
    pub amount: u64,
    pub memo: [u8; NOTE_MEMO_LEN],
}

/// Uniform `6656`-byte v2 hybrid PQ proof envelope (`PRV2`) carrying four `ML-KEM-768 + X25519` notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddedProofEnvelopeV2 {
    pub bytes: [u8; PADDED_ENVELOPE_V2_BYTES],
}

impl PaddedProofEnvelopeV2 {
    pub fn pack(
        ix: &ShieldedTransferInstruction,
        encrypted_notes: &[crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT],
    ) -> Self {
        Self::pack_with_recipient(ix, encrypted_notes, [0u8; 32])
    }

    pub fn pack_with_recipient(
        ix: &ShieldedTransferInstruction,
        encrypted_notes: &[crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT],
        unshield_recipient_pubkey: [u8; 32],
    ) -> Self {
        Self::pack_with_l1_meta(
            ix,
            encrypted_notes,
            unshield_recipient_pubkey,
            [0u8; 32],
            [0u8; 32],
        )
    }

    pub fn pack_with_l1_meta(
        ix: &ShieldedTransferInstruction,
        encrypted_notes: &[crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT],
        unshield_recipient_pubkey: [u8; 32],
        public_delta_mint: [u8; 32],
        token_program: [u8; 32],
    ) -> Self {
        let mut bytes = [0u8; PADDED_ENVELOPE_V2_BYTES];
        bytes[0..4].copy_from_slice(&ENVELOPE_V2_MAGIC);
        bytes[4..8].copy_from_slice(&ENVELOPE_V2_VERSION.to_le_bytes());
        let ix_bytes = ix.to_bytes();
        let mut off = 8;
        bytes[off..off + SHIELDED_TX_INSTRUCTION_BYTES].copy_from_slice(&ix_bytes);
        off += SHIELDED_TX_INSTRUCTION_BYTES;
        for note in encrypted_notes {
            bytes[off..off + crate::encryption::HYBRID_NOTE_WIRE_LEN]
                .copy_from_slice(&note.to_bytes());
            off += crate::encryption::HYBRID_NOTE_WIRE_LEN;
        }
        debug_assert_eq!(off, ENVELOPE_V2_INNER_BYTES);
        bytes[ENVELOPE_V2_RECIPIENT_OFFSET..ENVELOPE_V2_RECIPIENT_OFFSET + 32]
            .copy_from_slice(&unshield_recipient_pubkey);
        bytes[ENVELOPE_V2_MINT_OFFSET..ENVELOPE_V2_MINT_OFFSET + 32]
            .copy_from_slice(&public_delta_mint);
        bytes[ENVELOPE_V2_TOKEN_PROGRAM_OFFSET..ENVELOPE_V2_TOKEN_PROGRAM_OFFSET + 32]
            .copy_from_slice(&token_program);
        let pad_len = (PADDED_ENVELOPE_V2_BYTES - ENVELOPE_V2_INNER_BYTES - 96 - 4) as u32;
        bytes[PADDED_ENVELOPE_V2_BYTES - 4..PADDED_ENVELOPE_V2_BYTES]
            .copy_from_slice(&pad_len.to_le_bytes());
        Self { bytes }
    }

    pub fn unshield_recipient_pubkey(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(
            &self.bytes[ENVELOPE_V2_RECIPIENT_OFFSET..ENVELOPE_V2_RECIPIENT_OFFSET + 32],
        );
        out
    }

    pub fn public_delta_mint(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.bytes[ENVELOPE_V2_MINT_OFFSET..ENVELOPE_V2_MINT_OFFSET + 32]);
        out
    }

    pub fn token_program(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(
            &self.bytes[ENVELOPE_V2_TOKEN_PROGRAM_OFFSET..ENVELOPE_V2_TOKEN_PROGRAM_OFFSET + 32],
        );
        out
    }

    pub fn validate_recipient_binding(
        &self,
        ix: &ShieldedTransferInstruction,
    ) -> Result<[u8; 32], RingError> {
        validate_envelope_recipient_binding(self.unshield_recipient_pubkey(), ix)
    }

    pub fn validate_l1_meta_binding(
        &self,
        ix: &ShieldedTransferInstruction,
    ) -> Result<EnvelopeL1Meta, RingError> {
        validate_envelope_l1_meta(
            self.unshield_recipient_pubkey(),
            self.public_delta_mint(),
            self.token_program(),
            ix,
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PADDED_ENVELOPE_V2_BYTES {
            return None;
        }
        if bytes[0..4] != ENVELOPE_V2_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        if version != ENVELOPE_V2_VERSION {
            return None;
        }
        let mut arr = [0u8; PADDED_ENVELOPE_V2_BYTES];
        arr.copy_from_slice(bytes);
        Some(Self { bytes: arr })
    }

    pub fn unpack(
        &self,
    ) -> Result<
        (
            ShieldedTransferInstruction,
            Box<[crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT]>,
        ),
        RingError,
    > {
        if self.bytes[0..4] != ENVELOPE_V2_MAGIC {
            return Err(RingError::InvalidInstructionData);
        }
        let version = u32::from_le_bytes(self.bytes[4..8].try_into().unwrap());
        if version != ENVELOPE_V2_VERSION {
            return Err(RingError::InvalidInstructionData);
        }
        let mut off = 8;
        let ix = ShieldedTransferInstruction::from_bytes(
            &self.bytes[off..off + SHIELDED_TX_INSTRUCTION_BYTES],
        )?;
        off += SHIELDED_TX_INSTRUCTION_BYTES;
        let mut notes_vec = Vec::with_capacity(DEFAULT_N_OUT);
        for _ in 0..DEFAULT_N_OUT {
            let note = crate::encryption::HybridEncryptedNotePayload::from_bytes(
                &self.bytes[off..off + crate::encryption::HYBRID_NOTE_WIRE_LEN],
            )
            .ok_or(RingError::InvalidInstructionData)?;
            notes_vec.push(note);
            off += crate::encryption::HYBRID_NOTE_WIRE_LEN;
        }
        let notes: [crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT] =
            notes_vec.try_into().unwrap();
        Ok((ix, Box::new(notes)))
    }

    pub fn as_bytes(&self) -> &[u8; PADDED_ENVELOPE_V2_BYTES] {
        &self.bytes
    }
}

/// Complete v2 hybrid PQ client-built shielded transfer bundle.
#[derive(Clone, Debug)]
pub struct BuiltShieldedTxV2 {
    pub instruction: ShieldedTransferInstruction,
    pub encrypted_notes: Box<[crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT]>,
    pub output_utxos: [Utxo; DEFAULT_N_OUT],
    pub envelope: Box<PaddedProofEnvelopeV2>,
    pub tx_binding_hash: Fr,
}

/// Complete client-built shielded transfer bundle (kept strictly local until envelope is sent).
#[derive(Clone, Debug)]
pub struct BuiltShieldedTx {
    pub instruction: ShieldedTransferInstruction,
    pub encrypted_notes: [EncryptedNotePayload; DEFAULT_N_OUT],
    pub output_utxos: [Utxo; DEFAULT_N_OUT],
    pub envelope: PaddedProofEnvelope,
    pub tx_binding_hash: Fr,
}

fn random_fr<R: CryptoRng + RngCore>(rng: &mut R) -> Fr {
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut b);
    b[0] = 0; // strictly < p without modular bias
    Fr::from_be_bytes_canonical(&b).unwrap_or(Fr::ZERO)
}

/// Strictly client-side prover generating real BN254 Groth16 constant-shape `(4, 4)` proofs.
pub struct ClientProver {
    pub ring_program_id: [u8; 32],
    pub ring_program_id_fr: Fr,
    pub pk: Arc<ProvingKey<Bn254>>,
    pub vk: Groth16VerifyingKey,
    pub policy: DenominationPolicy,
}

impl ClientProver {
    pub fn new_with_ceremony(
        ring_program_id: [u8; 32],
        pk: Arc<ProvingKey<Bn254>>,
        vk: Groth16VerifyingKey,
        policy: DenominationPolicy,
    ) -> Self {
        let ring_program_id_fr = pubkey_to_fr(&ring_program_id);
        Self {
            ring_program_id,
            ring_program_id_fr,
            pk,
            vk,
            policy,
        }
    }

    /// Construct a prover backed by the deterministic pairing-verified devnet ceremony bundle.
    pub fn new_devnet(ring_program_id: [u8; 32], policy: DenominationPolicy) -> Self {
        let bundle = crate::ceremony::devnet_ceremony_bundle();
        Self::new_with_ceremony(
            ring_program_id,
            Arc::new(bundle.pk.clone()),
            bundle.vk.clone(),
            policy,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        sender: &ShieldedKeypair,
        real_inputs: &[OwnedNote],
        real_outputs: &[OutputSpec],
        merkle_root: Fr,
        ctx: TxContext,
    ) -> Result<BuiltShieldedTx, RingError> {
        self.build_transfer_with_recipient(
            rng,
            sender,
            real_inputs,
            real_outputs,
            merkle_root,
            ctx,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer_with_recipient<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        sender: &ShieldedKeypair,
        real_inputs: &[OwnedNote],
        real_outputs: &[OutputSpec],
        merkle_root: Fr,
        ctx: TxContext,
        unshield_recipient_pubkey: Option<[u8; 32]>,
    ) -> Result<BuiltShieldedTx, RingError> {
        self.build_transfer_with_l1_meta(
            rng,
            sender,
            real_inputs,
            real_outputs,
            merkle_root,
            ctx,
            unshield_recipient_pubkey,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer_with_l1_meta<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        sender: &ShieldedKeypair,
        real_inputs: &[OwnedNote],
        real_outputs: &[OutputSpec],
        merkle_root: Fr,
        ctx: TxContext,
        unshield_recipient_pubkey: Option<[u8; 32]>,
        public_delta_mint: Option<[u8; 32]>,
        token_program: Option<[u8; 32]>,
    ) -> Result<BuiltShieldedTx, RingError> {
        if let Some(pk) = unshield_recipient_pubkey {
            if pk == [0u8; 32] || pubkey_to_fr(&pk) != ctx.unshield_recipient_hash {
                return Err(RingError::TxBindingMismatch);
            }
        }
        if let Some(mint) = public_delta_mint {
            if mint == [0u8; 32] || mint_to_asset_fr(&mint) != ctx.public_delta_asset {
                return Err(RingError::VaultInvariantViolation);
            }
        }
        if let Some(tp) = token_program {
            if tp != crate::state::SPL_TOKEN_PROGRAM_ID && tp != crate::state::TOKEN_2022_PROGRAM_ID
            {
                return Err(RingError::InvalidCpiProgram);
            }
        }
        if real_inputs.len() > DEFAULT_N_IN || real_outputs.len() > DEFAULT_N_OUT {
            return Err(RingError::InvalidInstructionData);
        }

        // Pad inputs to fixed constant shape `DEFAULT_N_IN = 4` using indistinguishable dummies.
        let mut inputs: Vec<InputWitness> = Vec::with_capacity(DEFAULT_N_IN);
        let mut nullifiers = [Fr::ZERO; DEFAULT_N_IN];
        for note in real_inputs {
            let cm = utxo_hash(&note.utxo);
            let nf = compute_nullifier(
                Fr::ZERO,
                sender.nullifier_sk,
                cm,
                Fr::from_u64(note.leaf_index),
            );
            let owner_diversifier = sender
                .diversifier_for_owner_pk_hash(note.utxo.owner_pk_hash)
                .ok_or(RingError::InvalidInstructionData)?;
            inputs.push(InputWitness {
                utxo: note.utxo,
                is_dummy: Fr::ZERO,
                nullifier_sk: sender.nullifier_sk,
                owner_diversifier,
                leaf_index: Fr::from_u64(note.leaf_index),
                path: note.path,
            });
            nullifiers[inputs.len() - 1] = nf;
        }
        while inputs.len() < DEFAULT_N_IN {
            let blinding = random_fr(rng);
            let dummy_utxo = Utxo::dummy(
                sender.owner_pk_hash,
                ctx.public_delta_asset,
                blinding,
                self.ring_program_id_fr,
                random_fr(rng),
                random_fr(rng),
                random_fr(rng),
            );
            let dummy_leaf_idx =
                Fr::from_u64(rng.next_u64() & ((1u64 << crate::utxo::MERKLE_DEPTH) - 1));
            let dummy_cm = utxo_hash(&dummy_utxo);
            let nf = compute_nullifier(Fr::ONE, sender.nullifier_sk, dummy_cm, dummy_leaf_idx);
            let idx = inputs.len();
            inputs.push(InputWitness {
                utxo: dummy_utxo,
                is_dummy: Fr::ONE,
                nullifier_sk: sender.nullifier_sk,
                owner_diversifier: Fr::ZERO,
                leaf_index: dummy_leaf_idx,
                path: MerklePath::zero(),
            });
            nullifiers[idx] = nf;
        }

        // Encrypt real outputs + pad remaining slots with zero-value dummy outputs.
        let mut out_utxos_vec: Vec<Utxo> = Vec::with_capacity(DEFAULT_N_OUT);
        let mut enc_notes_vec: Vec<EncryptedNotePayload> = Vec::with_capacity(DEFAULT_N_OUT);
        let mut out_commitments = [Fr::ZERO; DEFAULT_N_OUT];

        for spec in real_outputs {
            let blinding = random_fr(rng);
            let (utxo, payload) = encrypt_note_checked(
                rng,
                &spec.recipient.viewing_pk,
                spec.recipient.owner_fr(),
                spec.asset,
                Fr::from_u64(spec.amount),
                blinding,
                &self.ring_program_id,
                self.ring_program_id_fr,
                spec.memo,
            )?;
            let i = out_utxos_vec.len();
            out_commitments[i] = utxo_hash(&utxo);
            out_utxos_vec.push(utxo);
            enc_notes_vec.push(payload);
        }
        // Encrypt dummy outputs to fresh ephemeral burn keys so neither wallet sync nor
        // a watch-only IncomingViewingKey (IVK) can distinguish real outputs from padding.
        while out_utxos_vec.len() < DEFAULT_N_OUT {
            let mut dummy_sk = [0u8; 32];
            rng.fill_bytes(&mut dummy_sk);
            let dummy_pk = x25519_dalek::x25519(dummy_sk, x25519_dalek::X25519_BASEPOINT_BYTES);
            dummy_sk.zeroize();
            let dummy_owner = random_fr(rng);
            let blinding = random_fr(rng);
            let (utxo, payload) = encrypt_note_checked(
                rng,
                &dummy_pk,
                dummy_owner,
                ctx.public_delta_asset,
                Fr::ZERO,
                blinding,
                &self.ring_program_id,
                self.ring_program_id_fr,
                [0u8; NOTE_MEMO_LEN],
            )?;
            let i = out_utxos_vec.len();
            out_commitments[i] = utxo_hash(&utxo);
            out_utxos_vec.push(utxo);
            enc_notes_vec.push(payload);
        }

        let binding = tx_binding_hash(&ctx);
        let inputs_arr: [InputWitness; DEFAULT_N_IN] = inputs.try_into().unwrap();
        let output_utxos: [Utxo; DEFAULT_N_OUT] = out_utxos_vec.try_into().unwrap();
        let pub_inputs = PublicInputs {
            merkle_root,
            ring_program_id: self.ring_program_id_fr,
            tx_binding_hash: binding,
            nullifiers,
            out_commitments,
        };
        let witness = TransitionWitness {
            inputs: inputs_arr,
            outputs: output_utxos,
            tx_ctx: ctx,
        };

        // Verify ALL high-level + R1CS constraints locally before sealing proof!
        verify_r1cs_witness(&pub_inputs, &witness)
            .map_err(|_| RingError::VaultInvariantViolation)?;

        // Generate real BN254 Groth16 proof in EIP-197 Solana `alt_bn128` format.
        let pub_be = crate::groth16::public_inputs_be_4x4(&pub_inputs);
        let proof: Groth16ProofBytes =
            crate::groth16::prove_groth16(rng, &self.pk, &pub_inputs, &witness)?;
        // Self-verify locally via real BN254 multi-pairing before emitting the envelope.
        verify_groth16_proof(&crate::groth16::ArkBn254Backend, &self.vk, &proof, &pub_be)?;

        let instruction = ShieldedTransferInstruction {
            proof,
            merkle_root: merkle_root.to_be_bytes(),
            ring_program_id_fp: self.ring_program_id_fr.to_be_bytes(),
            nullifiers: nullifiers.map(|x| x.to_be_bytes()),
            out_commitments: out_commitments.map(|x| x.to_be_bytes()),
            tx_binding_hash: binding.to_be_bytes(),
            relayer_pk_hash: ctx.relayer_pk_hash.to_be_bytes(),
            relayer_fee: ctx.relayer_fee.to_be_bytes(),
            public_delta_amount: ctx.public_delta_amount.to_be_bytes(),
            public_delta_asset: ctx.public_delta_asset.to_be_bytes(),
            unshield_recipient_hash: ctx.unshield_recipient_hash.to_be_bytes(),
            expiry_slot: ctx.expiry_slot.to_be_bytes(),
            is_shield: ctx.is_shield.to_be_bytes(),
        };
        let encrypted_notes: [EncryptedNotePayload; DEFAULT_N_OUT] =
            enc_notes_vec.try_into().unwrap();
        let envelope = PaddedProofEnvelope::pack_with_l1_meta(
            &instruction,
            &encrypted_notes,
            unshield_recipient_pubkey.unwrap_or([0u8; 32]),
            public_delta_mint.unwrap_or([0u8; 32]),
            token_program.unwrap_or([0u8; 32]),
        );

        Ok(BuiltShieldedTx {
            instruction,
            encrypted_notes,
            output_utxos,
            envelope,
            tx_binding_hash: binding,
        })
    }

    /// Build a v2 shielded transfer encrypting every real & dummy output note with hybrid
    /// `ML-KEM-768 + X25519 + ChaCha20-Poly1305` (`PRV2`, `6656 B` padded envelope) while
    /// reusing the exact constant-shape `(4, 4)` BN254 Groth16 circuit and verifying key.
    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer_hybrid<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        sender: &ShieldedKeypair,
        real_inputs: &[OwnedNote],
        real_outputs: &[HybridOutputSpec],
        merkle_root: Fr,
        ctx: TxContext,
    ) -> Result<BuiltShieldedTxV2, RingError> {
        self.build_transfer_hybrid_with_recipient(
            rng,
            sender,
            real_inputs,
            real_outputs,
            merkle_root,
            ctx,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer_hybrid_with_recipient<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        sender: &ShieldedKeypair,
        real_inputs: &[OwnedNote],
        real_outputs: &[HybridOutputSpec],
        merkle_root: Fr,
        ctx: TxContext,
        unshield_recipient_pubkey: Option<[u8; 32]>,
    ) -> Result<BuiltShieldedTxV2, RingError> {
        self.build_transfer_hybrid_with_l1_meta(
            rng,
            sender,
            real_inputs,
            real_outputs,
            merkle_root,
            ctx,
            unshield_recipient_pubkey,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer_hybrid_with_l1_meta<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        sender: &ShieldedKeypair,
        real_inputs: &[OwnedNote],
        real_outputs: &[HybridOutputSpec],
        merkle_root: Fr,
        ctx: TxContext,
        unshield_recipient_pubkey: Option<[u8; 32]>,
        public_delta_mint: Option<[u8; 32]>,
        token_program: Option<[u8; 32]>,
    ) -> Result<BuiltShieldedTxV2, RingError> {
        if let Some(pk) = unshield_recipient_pubkey {
            if pk == [0u8; 32] || pubkey_to_fr(&pk) != ctx.unshield_recipient_hash {
                return Err(RingError::TxBindingMismatch);
            }
        }
        if let Some(mint) = public_delta_mint {
            if mint == [0u8; 32] || mint_to_asset_fr(&mint) != ctx.public_delta_asset {
                return Err(RingError::VaultInvariantViolation);
            }
        }
        if let Some(tp) = token_program {
            if tp != crate::state::SPL_TOKEN_PROGRAM_ID && tp != crate::state::TOKEN_2022_PROGRAM_ID
            {
                return Err(RingError::InvalidCpiProgram);
            }
        }
        if real_inputs.len() > DEFAULT_N_IN || real_outputs.len() > DEFAULT_N_OUT {
            return Err(RingError::InvalidInstructionData);
        }

        let mut inputs: Vec<InputWitness> = Vec::with_capacity(DEFAULT_N_IN);
        let mut nullifiers = [Fr::ZERO; DEFAULT_N_IN];
        for note in real_inputs {
            let cm = utxo_hash(&note.utxo);
            let nf = compute_nullifier(
                Fr::ZERO,
                sender.nullifier_sk,
                cm,
                Fr::from_u64(note.leaf_index),
            );
            let owner_diversifier = sender
                .diversifier_for_owner_pk_hash(note.utxo.owner_pk_hash)
                .ok_or(RingError::InvalidInstructionData)?;
            inputs.push(InputWitness {
                utxo: note.utxo,
                is_dummy: Fr::ZERO,
                nullifier_sk: sender.nullifier_sk,
                owner_diversifier,
                leaf_index: Fr::from_u64(note.leaf_index),
                path: note.path,
            });
            nullifiers[inputs.len() - 1] = nf;
        }
        while inputs.len() < DEFAULT_N_IN {
            let blinding = random_fr(rng);
            let dummy_utxo = Utxo::dummy(
                sender.owner_pk_hash,
                ctx.public_delta_asset,
                blinding,
                self.ring_program_id_fr,
                random_fr(rng),
                random_fr(rng),
                random_fr(rng),
            );
            let dummy_leaf_idx =
                Fr::from_u64(rng.next_u64() & ((1u64 << crate::utxo::MERKLE_DEPTH) - 1));
            let dummy_cm = utxo_hash(&dummy_utxo);
            let nf = compute_nullifier(Fr::ONE, sender.nullifier_sk, dummy_cm, dummy_leaf_idx);
            let idx = inputs.len();
            inputs.push(InputWitness {
                utxo: dummy_utxo,
                is_dummy: Fr::ONE,
                nullifier_sk: sender.nullifier_sk,
                owner_diversifier: Fr::ZERO,
                leaf_index: dummy_leaf_idx,
                path: MerklePath::zero(),
            });
            nullifiers[idx] = nf;
        }

        let mut out_utxos_vec: Vec<Utxo> = Vec::with_capacity(DEFAULT_N_OUT);
        let mut enc_notes_vec: Vec<crate::encryption::HybridEncryptedNotePayload> =
            Vec::with_capacity(DEFAULT_N_OUT);
        let mut out_commitments = [Fr::ZERO; DEFAULT_N_OUT];

        for spec in real_outputs {
            let blinding = random_fr(rng);
            let (utxo, payload) = crate::encryption::encrypt_note_hybrid(
                rng,
                &spec.recipient.viewing_pk,
                &spec.recipient.viewing_mlkem768_pk,
                spec.recipient.owner_fr(),
                spec.asset,
                Fr::from_u64(spec.amount),
                blinding,
                &self.ring_program_id,
                self.ring_program_id_fr,
                spec.memo,
            )?;
            let i = out_utxos_vec.len();
            out_commitments[i] = utxo_hash(&utxo);
            out_utxos_vec.push(utxo);
            enc_notes_vec.push(payload);
        }
        // Encrypt dummy outputs to fresh ephemeral hybrid burn keys so neither wallet sync nor
        // a watch-only IncomingViewingKey (IVK) can distinguish real outputs from padding.
        while out_utxos_vec.len() < DEFAULT_N_OUT {
            let mut dummy_seed = [0u8; 32];
            rng.fill_bytes(&mut dummy_seed);
            let dummy_x_pk = x25519_dalek::x25519(dummy_seed, x25519_dalek::X25519_BASEPOINT_BYTES);
            let (_dummy_dk, dummy_mlkem_pk) =
                crate::encryption::derive_mlkem768_viewing_key(&dummy_seed);
            dummy_seed.zeroize();
            let dummy_owner = random_fr(rng);
            let blinding = random_fr(rng);
            let (utxo, payload) = crate::encryption::encrypt_note_hybrid(
                rng,
                &dummy_x_pk,
                &dummy_mlkem_pk,
                dummy_owner,
                ctx.public_delta_asset,
                Fr::ZERO,
                blinding,
                &self.ring_program_id,
                self.ring_program_id_fr,
                [0u8; NOTE_MEMO_LEN],
            )?;
            let i = out_utxos_vec.len();
            out_commitments[i] = utxo_hash(&utxo);
            out_utxos_vec.push(utxo);
            enc_notes_vec.push(payload);
        }

        let binding = tx_binding_hash(&ctx);
        let inputs_arr: [InputWitness; DEFAULT_N_IN] = inputs.try_into().unwrap();
        let output_utxos: [Utxo; DEFAULT_N_OUT] = out_utxos_vec.try_into().unwrap();
        let pub_inputs = PublicInputs {
            merkle_root,
            ring_program_id: self.ring_program_id_fr,
            tx_binding_hash: binding,
            nullifiers,
            out_commitments,
        };
        let witness = TransitionWitness {
            inputs: inputs_arr,
            outputs: output_utxos,
            tx_ctx: ctx,
        };
        verify_r1cs_witness(&pub_inputs, &witness)
            .map_err(|_| RingError::VaultInvariantViolation)?;

        let pub_be = crate::groth16::public_inputs_be_4x4(&pub_inputs);
        let proof: Groth16ProofBytes =
            crate::groth16::prove_groth16(rng, &self.pk, &pub_inputs, &witness)?;
        verify_groth16_proof(&crate::groth16::ArkBn254Backend, &self.vk, &proof, &pub_be)?;

        let instruction = ShieldedTransferInstruction {
            proof,
            merkle_root: merkle_root.to_be_bytes(),
            ring_program_id_fp: self.ring_program_id_fr.to_be_bytes(),
            nullifiers: nullifiers.map(|x| x.to_be_bytes()),
            out_commitments: out_commitments.map(|x| x.to_be_bytes()),
            tx_binding_hash: binding.to_be_bytes(),
            relayer_pk_hash: ctx.relayer_pk_hash.to_be_bytes(),
            relayer_fee: ctx.relayer_fee.to_be_bytes(),
            public_delta_amount: ctx.public_delta_amount.to_be_bytes(),
            public_delta_asset: ctx.public_delta_asset.to_be_bytes(),
            unshield_recipient_hash: ctx.unshield_recipient_hash.to_be_bytes(),
            expiry_slot: ctx.expiry_slot.to_be_bytes(),
            is_shield: ctx.is_shield.to_be_bytes(),
        };
        let encrypted_notes: [crate::encryption::HybridEncryptedNotePayload; DEFAULT_N_OUT] =
            enc_notes_vec.try_into().unwrap();
        let envelope = PaddedProofEnvelopeV2::pack_with_l1_meta(
            &instruction,
            &encrypted_notes,
            unshield_recipient_pubkey.unwrap_or([0u8; 32]),
            public_delta_mint.unwrap_or([0u8; 32]),
            token_program.unwrap_or([0u8; 32]),
        );

        Ok(BuiltShieldedTxV2 {
            instruction,
            encrypted_notes: Box::new(encrypted_notes),
            output_utxos,
            envelope: Box::new(envelope),
            tx_binding_hash: binding,
        })
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn addresses_with_the_old_checksum_are_refused() {
        let mut raw = vec![1u8; 64];
        let encode = |raw: &[u8], chk: [u8; 32]| {
            let body = [raw, &chk[..4]].concat();
            format!("ppriv1{}", bs58::encode(body).into_string())
        };
        assert!(RecipientAddress::decode(&encode(&raw, address_checksum(&raw))).is_some());
        assert!(RecipientAddress::decode(&encode(&raw, Sha256::digest(&raw).into())).is_none());
        raw.resize(ShieldedAddressV2::RAW_LEN - 4, 1);
        let v2 = |chk: [u8; 32]| encode(&raw, chk).replacen("ppriv1", "ppriv2", 1);
        assert!(RecipientAddress::decode(&v2(address_checksum(&raw))).is_some());
        assert!(RecipientAddress::decode(&v2(Sha256::digest(&raw).into())).is_none());
    }
}
