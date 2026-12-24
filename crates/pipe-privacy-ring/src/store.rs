//! Strictly isolated local encrypted privacy wallet store matching `CRYPTO_FORMAT.md` (`PIPEENC2`).
//!
//! Security & isolation guarantees:
//! - Defaults to `<local_data_dir>/pipe/privacy` or `PIPE_PRIVACY_DATA_DIR`.
//! - NEVER reads, writes, logs, or attaches Pipe login sessions, S3 keys, billing headers,
//!   or the OS keyring lock.
//! - Uses exact `PIPEENC2` v2 authenticated streaming encryption (Argon2id v0x13 + AES-256-GCM
//!   with 55-byte header, metadata record type 0, data records type 1, final record type 2,
//!   and atomic `NamedTempFile::persist` with `0600` permissions on Unix).

use crate::utxo::Utxo;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub const PRIVACY_DATA_DIR_ENV: &str = "PIPE_PRIVACY_DATA_DIR";
pub const WALLET_FILE_NAME: &str = "wallet.enc";
/// Default maximum slots from current head before a shielded transaction expires.
pub const DEFAULT_MAX_EXPIRY_SLOT_DELTA: u64 = 150;
/// Default Link-or-Wait delay (in slots) after restoring a wallet from backup/seed.
pub const DEFAULT_RESTORE_WAIT_SLOTS: u64 = 150;

const PIPEENC2_MAGIC: &[u8; 8] = b"PIPEENC2";
const PIPEENC2_VERSION: u8 = 2;
const KDF_ARGON2ID: u8 = 1;
const ARGON2_VERSION: u8 = 0x13;
const DEFAULT_MEMORY_KIB: u32 = 19_456;
const MIN_MEMORY_KIB: u32 = 19_456;
const MAX_MEMORY_KIB: u32 = 65_536;
const DEFAULT_ITERATIONS: u32 = 2;
const MAX_ITERATIONS: u32 = 6;
const DEFAULT_LANES: u32 = 1;
const MAX_LANES: u32 = 4;
const CHUNK_SIZE: usize = 65_536;
const HEADER_LEN: usize = 55;
const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("privacy store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid passphrase: {0}")]
    Passphrase(&'static str),
    #[error("corrupt or unsupported PIPEENC2 file: {0}")]
    Format(&'static str),
    #[error("PIPEENC2 authentication failed")]
    AuthFailed,
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Resolve isolated privacy state directory (`explicit` -> `PIPE_PRIVACY_DATA_DIR` -> `<local_data_dir>/pipe/privacy`).
pub fn resolve_privacy_data_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_val) = std::env::var(PRIVACY_DATA_DIR_ENV) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("pipe")
        .join("privacy")
}

fn record_nonce(base_nonce: &[u8; 12], index: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let idx_bytes = index.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= idx_bytes[i];
    }
    nonce
}

fn record_aad(header: &[u8; HEADER_LEN], record_type: u8, index: u64) -> [u8; HEADER_LEN + 9] {
    let mut aad = [0u8; HEADER_LEN + 9];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN] = record_type;
    aad[HEADER_LEN + 1..HEADER_LEN + 9].copy_from_slice(&index.to_be_bytes());
    aad
}

fn derive_cipher(password: &str, salt: &[u8; 16], params: Params) -> Result<Aes256Gcm, StoreError> {
    if password.is_empty() {
        return Err(StoreError::Passphrase("passphrase must not be empty"));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| StoreError::Format("argon2id derivation failed"))?;
    Aes256Gcm::new_from_slice(&*key).map_err(|_| StoreError::Format("invalid AES-256 key"))
}

/// Encrypt bytes into exact `CRYPTO_FORMAT.md` `PIPEENC2` v2 wire format.
pub fn encrypt_pipeenc2(plaintext: &[u8], password: &str) -> Result<Vec<u8>, StoreError> {
    if password.is_empty() {
        return Err(StoreError::Passphrase("passphrase must not be empty"));
    }
    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(PIPEENC2_MAGIC);
    header[8] = PIPEENC2_VERSION;
    header[9] = KDF_ARGON2ID;
    header[10] = ARGON2_VERSION;
    header[11..15].copy_from_slice(&DEFAULT_MEMORY_KIB.to_be_bytes());
    header[15..19].copy_from_slice(&DEFAULT_ITERATIONS.to_be_bytes());
    header[19..23].copy_from_slice(&DEFAULT_LANES.to_be_bytes());
    OsRng.fill_bytes(&mut header[23..51]);
    header[51..55].copy_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&header[23..39]);
    let mut base_nonce = [0u8; 12];
    base_nonce.copy_from_slice(&header[39..51]);

    let params = Params::new(
        DEFAULT_MEMORY_KIB,
        DEFAULT_ITERATIONS,
        DEFAULT_LANES,
        Some(32),
    )
    .map_err(|_| StoreError::Format("invalid kdf params"))?;
    let cipher = derive_cipher(password, &salt, params)?;

    let total_len = plaintext.len() as u64;
    let chunk_count = if plaintext.is_empty() {
        0u64
    } else {
        plaintext.len().div_ceil(CHUNK_SIZE) as u64
    };
    let mut out = Vec::with_capacity(
        HEADER_LEN
            + (8 + TAG_LEN)
            + plaintext.len()
            + (chunk_count as usize) * TAG_LEN
            + (16 + TAG_LEN),
    );
    out.extend_from_slice(&header);

    // Record 0 (type 0, index 0): length metadata
    let meta_ct = cipher
        .encrypt(
            &Nonce::from(record_nonce(&base_nonce, 0)),
            Payload {
                msg: &total_len.to_be_bytes(),
                aad: &record_aad(&header, 0, 0),
            },
        )
        .map_err(|_| StoreError::AuthFailed)?;
    out.extend_from_slice(&meta_ct);

    // Records 1..=N (type 1): data chunks
    for (i, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        let idx = (i as u64) + 1;
        let ct = cipher
            .encrypt(
                &Nonce::from(record_nonce(&base_nonce, idx)),
                Payload {
                    msg: chunk,
                    aad: &record_aad(&header, 1, idx),
                },
            )
            .map_err(|_| StoreError::AuthFailed)?;
        out.extend_from_slice(&ct);
    }

    // Final record (type 2, index N+1): (L, N)
    let mut final_pt = [0u8; 16];
    final_pt[0..8].copy_from_slice(&total_len.to_be_bytes());
    final_pt[8..16].copy_from_slice(&chunk_count.to_be_bytes());
    let final_idx = chunk_count + 1;
    let final_ct = cipher
        .encrypt(
            &Nonce::from(record_nonce(&base_nonce, final_idx)),
            Payload {
                msg: &final_pt,
                aad: &record_aad(&header, 2, final_idx),
            },
        )
        .map_err(|_| StoreError::AuthFailed)?;
    out.extend_from_slice(&final_ct);

    Ok(out)
}

/// Decrypt and strictly authenticate exact `CRYPTO_FORMAT.md` `PIPEENC2` v2 bytes.
/// Rejects truncated, extended, reordered, spliced, version-1, or corrupted ciphertexts.
pub fn decrypt_pipeenc2(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if data.len() < HEADER_LEN + (8 + TAG_LEN) + (16 + TAG_LEN) {
        return Err(StoreError::Format("truncated PIPEENC2 object"));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&data[..HEADER_LEN]);
    if &header[0..8] != PIPEENC2_MAGIC || header[8] != PIPEENC2_VERSION {
        return Err(StoreError::Format("unsupported PIPEENC2 magic or version"));
    }
    if header[9] != KDF_ARGON2ID || header[10] != ARGON2_VERSION {
        return Err(StoreError::Format("unsupported PIPEENC2 KDF"));
    }
    let mem = u32::from_be_bytes(header[11..15].try_into().unwrap());
    let iters = u32::from_be_bytes(header[15..19].try_into().unwrap());
    let lanes = u32::from_be_bytes(header[19..23].try_into().unwrap());
    let chunk_size = u32::from_be_bytes(header[51..55].try_into().unwrap()) as usize;
    if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&mem)
        || !(2..=MAX_ITERATIONS).contains(&iters)
        || !(1..=MAX_LANES).contains(&lanes)
        || chunk_size != CHUNK_SIZE
    {
        return Err(StoreError::Format(
            "PIPEENC2 KDF or chunk params out of bounds",
        ));
    }

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&header[23..39]);
    let mut base_nonce = [0u8; 12];
    base_nonce.copy_from_slice(&header[39..51]);

    let params = Params::new(mem, iters, lanes, Some(32))
        .map_err(|_| StoreError::Format("invalid params"))?;
    let cipher = derive_cipher(password, &salt, params)?;

    let mut pos = HEADER_LEN;
    let meta_end = pos + 8 + TAG_LEN;
    let meta_pt = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(record_nonce(&base_nonce, 0)),
                Payload {
                    msg: &data[pos..meta_end],
                    aad: &record_aad(&header, 0, 0),
                },
            )
            .map_err(|_| StoreError::AuthFailed)?,
    );
    pos = meta_end;
    if meta_pt.len() != 8 {
        return Err(StoreError::Format("invalid metadata record length"));
    }
    let total_len = u64::from_be_bytes(meta_pt[0..8].try_into().unwrap());
    let chunk_count = if total_len == 0 {
        0u64
    } else {
        total_len.div_ceil(CHUNK_SIZE as u64)
    };
    if chunk_count > (u32::MAX as u64) - 2 {
        return Err(StoreError::Format("chunk count exceeds PIPEENC2 bound"));
    }

    // Exact total size check prevents trailing bytes and missing records before allocating.
    let expected_total = (HEADER_LEN as u64)
        .checked_add(8 + TAG_LEN as u64)
        .and_then(|v| v.checked_add(total_len))
        .and_then(|v| v.checked_add(chunk_count.checked_mul(TAG_LEN as u64)?))
        .and_then(|v| v.checked_add(16 + TAG_LEN as u64))
        .ok_or(StoreError::Format("PIPEENC2 length overflow"))?;
    if expected_total != data.len() as u64 {
        return Err(StoreError::Format(
            "PIPEENC2 length mismatch or trailing bytes",
        ));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(total_len as usize));
    let mut remaining = total_len as usize;
    for i in 0..chunk_count {
        let pt_len = remaining.min(CHUNK_SIZE);
        let ct_len = pt_len + TAG_LEN;
        let idx = i + 1;
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(record_nonce(&base_nonce, idx)),
                    Payload {
                        msg: &data[pos..pos + ct_len],
                        aad: &record_aad(&header, 1, idx),
                    },
                )
                .map_err(|_| StoreError::AuthFailed)?,
        );
        if pt.len() != pt_len {
            return Err(StoreError::Format("chunk length mismatch"));
        }
        out.extend_from_slice(&pt);
        pos += ct_len;
        remaining -= pt_len;
    }

    let final_idx = chunk_count + 1;
    let final_pt = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(record_nonce(&base_nonce, final_idx)),
                Payload {
                    msg: &data[pos..pos + 16 + TAG_LEN],
                    aad: &record_aad(&header, 2, final_idx),
                },
            )
            .map_err(|_| StoreError::AuthFailed)?,
    );
    pos += 16 + TAG_LEN;
    if pos != data.len() || final_pt.len() != 16 {
        return Err(StoreError::Format("invalid final record or trailing bytes"));
    }
    let final_len = u64::from_be_bytes(final_pt[0..8].try_into().unwrap());
    let final_chunks = u64::from_be_bytes(final_pt[8..16].try_into().unwrap());
    if final_len != total_len || final_chunks != chunk_count {
        return Err(StoreError::AuthFailed);
    }

    Ok(out)
}

/// Serializable owned shielded note persisted inside `wallet.enc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredNote {
    pub leaf_index: u64,
    pub mint_hex: String,
    pub owner_pk_hash_hex: String,
    pub asset_hex: String,
    pub amount: u64,
    pub blinding_hex: String,
    pub ring_program_id_hex: String,
    pub epk_x_hex: String,
    pub epk_y_hex: String,
    pub ciphertext_hash_hex: String,
    pub commitment_hex: String,
    pub nullifier_hex: String,
    pub spent: bool,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub created_slot: u64,
}

impl StoredNote {
    pub fn to_utxo(&self) -> Option<Utxo> {
        let decode_fr = |h: &str| -> Option<crate::field::Fr> {
            let bytes = hex::decode(h).ok()?;
            let arr: [u8; 32] = bytes.try_into().ok()?;
            crate::field::Fr::from_be_bytes_canonical(&arr)
        };
        Some(Utxo {
            owner_pk_hash: decode_fr(&self.owner_pk_hash_hex)?,
            asset: decode_fr(&self.asset_hex)?,
            amount: crate::field::Fr::from_u64(self.amount),
            blinding: decode_fr(&self.blinding_hex)?,
            ring_program_id: decode_fr(&self.ring_program_id_hex)?,
            epk_x: decode_fr(&self.epk_x_hex)?,
            epk_y: decode_fr(&self.epk_y_hex)?,
            ciphertext_hash: decode_fr(&self.ciphertext_hash_hex)?,
        })
    }
}

/// Tracks an in-flight shielded spend until finality or `expiry_slot` (`000012` Ch. 10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpend {
    pub tx_binding_hash_hex: String,
    pub nullifiers_hex: Vec<String>,
    pub expiry_slot: u64,
    pub submitted_at_unix: u64,
    pub amount: u64,
    pub asset_hex: String,
}

/// Opening of a note this wallet created for itself (a deposit or change output) whose on-chain
/// leaf index is not known yet.
///
/// The blinding factor is random, so this record is the only guaranteed way to spend the note:
/// a direct L1 deposit carries no ciphertext, and an Edge PoP may never serve one. It MUST be
/// persisted before the transaction is broadcast, and is only removed once `sync` has matched
/// `commitment_hex` to a tree leaf and turned it into a `StoredNote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOutput {
    pub mint_hex: String,
    pub owner_pk_hash_hex: String,
    pub asset_hex: String,
    pub amount: u64,
    pub blinding_hex: String,
    pub ring_program_id_hex: String,
    pub epk_x_hex: String,
    pub epk_y_hex: String,
    pub ciphertext_hash_hex: String,
    pub commitment_hex: String,
    pub expiry_slot: u64,
    pub recorded_at_unix: u64,
}

impl PendingOutput {
    pub fn from_utxo(utxo: &Utxo, mint: &[u8; 32], expiry_slot: u64, now_unix: u64) -> Self {
        let h = |f: crate::field::Fr| hex::encode(f.to_be_bytes());
        Self {
            mint_hex: hex::encode(mint),
            owner_pk_hash_hex: h(utxo.owner_pk_hash),
            asset_hex: h(utxo.asset),
            amount: utxo.amount.to_u64_checked().unwrap_or(0),
            blinding_hex: h(utxo.blinding),
            ring_program_id_hex: h(utxo.ring_program_id),
            epk_x_hex: h(utxo.epk_x),
            epk_y_hex: h(utxo.epk_y),
            ciphertext_hash_hex: h(utxo.ciphertext_hash),
            commitment_hex: h(crate::utxo::utxo_hash(utxo)),
            expiry_slot,
            recorded_at_unix: now_unix,
        }
    }

    fn into_stored_note(self, leaf_index: u64, nullifier_hex: String, slot: u64) -> StoredNote {
        StoredNote {
            leaf_index,
            mint_hex: self.mint_hex,
            owner_pk_hash_hex: self.owner_pk_hash_hex,
            asset_hex: self.asset_hex,
            amount: self.amount,
            blinding_hex: self.blinding_hex,
            ring_program_id_hex: self.ring_program_id_hex,
            epk_x_hex: self.epk_x_hex,
            epk_y_hex: self.epk_y_hex,
            ciphertext_hash_hex: self.ciphertext_hash_hex,
            commitment_hex: self.commitment_hex,
            nullifier_hex,
            spent: false,
            created_at_unix: self.recorded_at_unix,
            created_slot: slot,
        }
    }
}

/// Complete local encrypted privacy wallet state (`wallet.enc`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShieldedWalletState {
    pub version: u32,
    pub master_seed_hex: String,
    pub ring_program_id_hex: String,
    pub synced_bucket_cursor: u64,
    pub known_roots_hex: Vec<String>,
    pub notes: Vec<StoredNote>,
    pub spent_nullifiers_hex: BTreeSet<String>,
    #[serde(default)]
    pub pending_spends: Vec<PendingSpend>,
    #[serde(default)]
    pub pending_outputs: Vec<PendingOutput>,
    #[serde(default)]
    pub restored_at_slot: Option<u64>,
    #[serde(default)]
    pub restore_wait_until_slot: u64,
    #[serde(default)]
    pub synced_commitments_hex: Vec<String>,
    #[serde(default)]
    pub synced_nullifier_bucket_cursor: u64,
    #[serde(default)]
    pub pinned_witness_ed25519_hex: Option<String>,
    #[serde(default)]
    pub pinned_witness_mldsa65_hex: Option<String>,
    #[serde(default)]
    pub watch_only: bool,
    #[serde(default)]
    pub ivk_encoded: Option<String>,
}

impl Drop for ShieldedWalletState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.master_seed_hex.zeroize();
        if let Some(ref mut ivk) = self.ivk_encoded {
            ivk.zeroize();
        }
        for note in &mut self.notes {
            note.blinding_hex.zeroize();
        }
        for out in &mut self.pending_outputs {
            out.blinding_hex.zeroize();
        }
    }
}

impl ShieldedWalletState {
    pub fn new(master_seed: [u8; 32], ring_program_id: [u8; 32]) -> Self {
        Self {
            version: 1,
            master_seed_hex: hex::encode(master_seed),
            ring_program_id_hex: hex::encode(ring_program_id),
            synced_bucket_cursor: 0,
            known_roots_hex: Vec::new(),
            notes: Vec::new(),
            spent_nullifiers_hex: BTreeSet::new(),
            pending_spends: Vec::new(),
            pending_outputs: Vec::new(),
            restored_at_slot: None,
            restore_wait_until_slot: 0,
            synced_commitments_hex: Vec::new(),
            synced_nullifier_bucket_cursor: 0,
            pinned_witness_ed25519_hex: None,
            pinned_witness_mldsa65_hex: None,
            watch_only: false,
            ivk_encoded: None,
        }
    }

    /// Create a watch-only wallet from an Incoming Viewing Key (`pivk1...`) with ZERO spend authority.
    pub fn new_watch_only(ivk_encoded: String, ring_program_id: [u8; 32]) -> Self {
        Self {
            version: 2,
            master_seed_hex: String::new(),
            ring_program_id_hex: hex::encode(ring_program_id),
            synced_bucket_cursor: 0,
            known_roots_hex: Vec::new(),
            notes: Vec::new(),
            spent_nullifiers_hex: BTreeSet::new(),
            pending_spends: Vec::new(),
            pending_outputs: Vec::new(),
            restored_at_slot: None,
            restore_wait_until_slot: 0,
            synced_commitments_hex: Vec::new(),
            synced_nullifier_bucket_cursor: 0,
            pinned_witness_ed25519_hex: None,
            pinned_witness_mldsa65_hex: None,
            watch_only: true,
            ivk_encoded: Some(ivk_encoded),
        }
    }

    /// Rebuild the local depth-26 Poseidon Merkle tree strictly from synced leaf commitments
    /// so spends never leak owned leaf indices via `/witness?leaf=N`.
    pub fn build_local_merkle_tree(&self) -> Result<crate::utxo::MerkleTree, StoreError> {
        let mut tree = crate::utxo::MerkleTree::new();
        for cm_hex in &self.synced_commitments_hex {
            let bytes = hex::decode(cm_hex)
                .map_err(|_| StoreError::Format("corrupt synced commitment hex"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| StoreError::Format("invalid synced commitment length"))?;
            let fr = crate::field::Fr::from_be_bytes_canonical(&arr)
                .ok_or(StoreError::Format("non-canonical synced commitment >= p"))?;
            tree.insert(fr)
                .ok_or(StoreError::Format("local Merkle tree overflow"))?;
        }
        Ok(tree)
    }

    /// Restore a wallet from backup seed and enforce the Link-or-Wait expiry delay
    /// (`000012-pq-zcash` Ch. 10) before spending any recovered notes.
    pub fn restore_from_seed(
        master_seed: [u8; 32],
        ring_program_id: [u8; 32],
        current_slot: u64,
        wait_slots: u64,
    ) -> Self {
        let mut w = Self::new(master_seed, ring_program_id);
        w.restored_at_slot = Some(current_slot);
        w.restore_wait_until_slot = current_slot.saturating_add(wait_slots);
        w
    }

    /// Enforce Link-or-Wait delay after wallet restore: returns `Err(remaining_slots)` while waiting.
    pub fn check_restore_wait_guard(&self, current_slot: u64) -> Result<(), u64> {
        if current_slot < self.restore_wait_until_slot {
            Err(self.restore_wait_until_slot - current_slot)
        } else {
            Ok(())
        }
    }

    pub fn record_pending_spend(&mut self, spend: PendingSpend) {
        self.pending_spends.push(spend);
    }

    /// Remember the openings of self-owned outputs. Call this and persist the wallet BEFORE
    /// broadcasting. Zero-value padding and outputs owned by somebody else are ignored.
    pub fn record_pending_outputs<'a>(
        &mut self,
        utxos: impl IntoIterator<Item = &'a Utxo>,
        owns: impl Fn(&[u8; 32]) -> bool,
        mint: &[u8; 32],
        expiry_slot: u64,
        now_unix: u64,
    ) -> usize {
        let mut added = 0;
        for utxo in utxos {
            if utxo.amount.is_zero() || !owns(&utxo.owner_pk_hash.to_be_bytes()) {
                continue;
            }
            let out = PendingOutput::from_utxo(utxo, mint, expiry_slot, now_unix);
            if self
                .pending_outputs
                .iter()
                .all(|p| p.commitment_hex != out.commitment_hex)
            {
                self.pending_outputs.push(out);
                added += 1;
            }
        }
        added
    }

    /// Turn every pending output whose commitment now appears in the synced tree into a spendable
    /// note. Works without any ciphertext. Unmatched entries are kept, even after `expiry_slot`:
    /// dropping one on the word of a lagging PoP would destroy the only copy of its opening.
    pub fn resolve_pending_outputs(&mut self, nullifier_sk: crate::field::Fr, slot: u64) -> usize {
        if self.pending_outputs.is_empty() {
            return 0;
        }
        let mut leaves = std::collections::HashMap::new();
        for (i, cm) in self.synced_commitments_hex.iter().enumerate() {
            leaves.entry(cm.as_str()).or_insert(i as u64);
        }
        let mut found = Vec::new();
        let mut keep = Vec::new();
        for out in std::mem::take(&mut self.pending_outputs) {
            match leaves.get(out.commitment_hex.as_str()) {
                Some(&leaf) => found.push((leaf, out)),
                None => keep.push(out),
            }
        }
        self.pending_outputs = keep;
        let mut added = 0;
        for (leaf, out) in found {
            if self.notes.iter().any(|n| n.leaf_index == leaf) {
                continue; // already discovered by trial decryption
            }
            let backup = out.clone();
            let mut note = out.into_stored_note(leaf, String::new(), slot);
            let Some(utxo) = note.to_utxo() else {
                // Never drop the only copy of an opening, even if it cannot be converted now.
                self.pending_outputs.push(backup);
                continue;
            };
            let nf = crate::utxo::compute_nullifier(
                crate::field::Fr::ZERO,
                nullifier_sk,
                crate::utxo::utxo_hash(&utxo),
                crate::field::Fr::from_u64(leaf),
            );
            note.nullifier_hex = hex::encode(nf.to_be_bytes());
            note.spent = self.spent_nullifiers_hex.contains(&note.nullifier_hex);
            self.notes.push(note);
            added += 1;
        }
        added
    }

    /// Reconcile owned notes and in-flight pending spends against observed chain state:
    /// - Any owned note whose nullifier appeared in `spent_nullifiers_hex` is permanently marked `spent = true`.
    /// - Any pending spend whose `expiry_slot` has passed without appearing on-chain is cleared,
    ///   unlocking those unspent notes again instead of stranding funds forever.
    pub fn reconcile_pending_spends(&mut self, current_slot: u64) {
        for note in &mut self.notes {
            if self.spent_nullifiers_hex.contains(&note.nullifier_hex) {
                note.spent = true;
            }
        }
        self.pending_spends.retain(|p| {
            let all_landed = !p.nullifiers_hex.is_empty()
                && p.nullifiers_hex
                    .iter()
                    .all(|nf| self.spent_nullifiers_hex.contains(nf));
            !all_landed && p.expiry_slot >= current_slot
        });
    }

    /// Return true if `nullifier_hex` is currently locked by an unexpired in-flight spend.
    pub fn is_nullifier_pending(&self, nullifier_hex: &str) -> bool {
        self.pending_spends
            .iter()
            .any(|p| p.nullifiers_hex.iter().any(|nf| nf == nullifier_hex))
    }

    /// Enforce strict `expiry_slot` bounds relative to the observed chain head slot.
    pub fn validate_expiry_slot(
        current_slot: u64,
        expiry_slot: u64,
        max_delta: u64,
        allow_long: bool,
    ) -> Result<(), &'static str> {
        if expiry_slot <= current_slot {
            return Err("expiry_slot must be strictly greater than current head slot");
        }
        if !allow_long && expiry_slot > current_slot.saturating_add(max_delta) {
            return Err(
                "expiry_slot exceeds default bounded delta (pass --allow-long-expiry to override)",
            );
        }
        Ok(())
    }

    pub fn master_seed(&self) -> Result<[u8; 32], StoreError> {
        let bytes = hex::decode(&self.master_seed_hex)
            .map_err(|_| StoreError::Format("corrupt master seed hex"))?;
        bytes
            .try_into()
            .map_err(|_| StoreError::Format("invalid master seed length"))
    }

    pub fn ring_program_id(&self) -> Result<[u8; 32], StoreError> {
        let bytes = hex::decode(&self.ring_program_id_hex)
            .map_err(|_| StoreError::Format("corrupt ring_program_id hex"))?;
        bytes
            .try_into()
            .map_err(|_| StoreError::Format("invalid ring_program_id length"))
    }

    pub fn save_encrypted(&self, data_dir: &Path, passphrase: &str) -> Result<PathBuf, StoreError> {
        std::fs::create_dir_all(data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
        }
        let json = Zeroizing::new(serde_json::to_vec(self)?);
        let encrypted = encrypt_pipeenc2(&json, passphrase)?;
        let target = data_dir.join(WALLET_FILE_NAME);
        let mut tmp = NamedTempFile::new_in(data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            tmp.as_file().set_permissions(perms)?;
        }
        tmp.write_all(&encrypted)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target).map_err(|e| StoreError::Io(e.error))?;
        Ok(target)
    }

    pub fn load_encrypted(data_dir: &Path, passphrase: &str) -> Result<Self, StoreError> {
        let target = data_dir.join(WALLET_FILE_NAME);
        let data = std::fs::read(&target)?;
        let clear = decrypt_pipeenc2(&data, passphrase)?;
        let state: Self = serde_json::from_slice(&clear)?;
        Ok(state)
    }

    pub fn balance_for_asset(&self, asset_hex: Option<&str>) -> u64 {
        self.notes
            .iter()
            .filter(|n| {
                !n.spent
                    && !self.is_nullifier_pending(&n.nullifier_hex)
                    && asset_hex.is_none_or(|a| n.asset_hex == a)
            })
            .fold(0u64, |acc, n| acc.saturating_add(n.amount))
    }
}
