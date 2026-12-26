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
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub const PRIVACY_DATA_DIR_ENV: &str = "PIPE_PRIVACY_DATA_DIR";
pub const WALLET_FILE_NAME: &str = "wallet.enc";
/// Default maximum slots from current head before a shielded transaction expires: about two minutes
/// at mainnet's 0.2 s per slot (SIMD-0525; it was 0.4 s before).
pub const DEFAULT_MAX_EXPIRY_SLOT_DELTA: u64 = 600;
/// Default Link-or-Wait delay (in slots) after restoring a wallet from backup/seed: by then, every
/// transfer the lost wallet made with the default expiry has landed or never will.
pub const DEFAULT_RESTORE_WAIT_SLOTS: u64 = DEFAULT_MAX_EXPIRY_SLOT_DELTA;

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
    pub out_commitments_hex: Vec<String>,
    pub expiry_slot: u64,
    pub submitted_at_unix: u64,
    pub amount: u64,
    pub asset_hex: String,
}

impl PendingSpend {
    /// Tells this payment from every other: its first output, which has a random blinding.
    ///
    /// `tx_binding_hash` covers only what everybody can see, and payments are made to look alike.
    /// Many have the same.
    pub fn payment_id(&self) -> &str {
        let first = self.out_commitments_hex.first();
        first.unwrap_or(&self.tx_binding_hash_hex)
    }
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

/// Encrypted notes of a transfer this wallet made. Its recipients need them, and the relayer may
/// lose or withhold them, so the sender keeps a copy it can publish on L1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingNotes {
    pub first_nullifier_hex: String,
    pub note_version: u8,
    pub bytes_hex: String,
    pub expiry_slot: u64,
}

/// One transfer read from L1 itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1Transfer {
    pub nullifiers_hex: Vec<String>,
    pub fee_payer_hex: String,
}

impl L1Transfer {
    pub fn first_nullifier_hex(&self) -> &str {
        self.nullifiers_hex.first().map_or("", String::as_str)
    }
}

/// How a payment this wallet was waiting for ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SettledSpend {
    /// [`PendingSpend::payment_id`]
    pub payment_id: String,
    pub tx_binding_hash_hex: String,
    pub amount: u64,
    /// False: it expired, so it can never land and may be made again.
    pub landed: bool,
}

/// Keys an Edge PoP signs its answers with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeWitness {
    pub ed25519_hex: String,
    pub mldsa65_hex: String,
}

/// An Edge PoP a wallet has used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownEdge {
    pub witness: EdgeWitness,
    /// How far its list of spent nullifiers was read. Every edge is read on its own: one that lies
    /// about the length of its list must not make the wallet skip what the others say.
    #[serde(default)]
    pub nullifier_bucket_cursor: u64,
}

/// An Edge PoP that payments were sent through, and what it said about itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHop {
    pub capability: serde_json::Value,
    pub fetched_at_unix: u64,
}

/// What the ring account on L1 said at a finalized slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingCheckpoint {
    pub slot: u64,
    pub leaves: u64,
    pub root_hex: String,
}

fn tree_of(commitments_hex: &[String]) -> Result<crate::utxo::MerkleTree, StoreError> {
    let mut tree = crate::utxo::MerkleTree::new();
    for cm_hex in commitments_hex {
        let bytes =
            hex::decode(cm_hex).map_err(|_| StoreError::Format("corrupt synced commitment hex"))?;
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

/// Keeps other processes from changing the wallet until it is dropped.
pub struct WalletLock(#[allow(dead_code)] std::fs::File);

/// Take the wallet's lock before loading it, and hold it until it is saved for the last time.
/// Otherwise a command that ran for minutes would overwrite what another one has saved meanwhile,
/// such as the only copy of a note's opening. Waits for the current holder.
pub fn lock_wallet(data_dir: &Path) -> Result<WalletLock, StoreError> {
    std::fs::create_dir_all(data_dir)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("wallet.lock"))?;
    if file.try_lock().is_err() {
        eprintln!("waiting for another `pipe privacy` command to finish with this wallet");
        file.lock()?;
    }
    Ok(WalletLock(file))
}

/// Most `OutgoingNotes` a wallet keeps (about 10 KB each). The oldest go first.
pub const MAX_OUTGOING_NOTES: usize = 256;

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
    /// Decides how overdue payments ended, once the edge in use has indexed that far.
    #[serde(default)]
    pub checkpoint: Option<RingCheckpoint>,
    #[serde(default)]
    pub pending_outputs: Vec<PendingOutput>,
    #[serde(default)]
    pub restored_at_slot: Option<u64>,
    #[serde(default)]
    pub restore_wait_until_slot: u64,
    #[serde(default)]
    pub synced_commitments_hex: Vec<String>,
    /// Edge PoPs this wallet has used, by URL.
    #[serde(default)]
    pub edges: BTreeMap<String, KnownEdge>,
    /// Mix hops this wallet uses, by URL.
    #[serde(default)]
    pub hops: BTreeMap<String, KnownHop>,
    #[serde(default)]
    pub watch_only: bool,
    #[serde(default)]
    pub ivk_encoded: Option<String>,
    /// Every transfer read from L1 itself, in leaf order (transfer `i` made leaves `4i..4i+4`), and
    /// the last transaction read.
    #[serde(default)]
    pub l1_transfers: Vec<L1Transfer>,
    /// Finalized slot of the last sync, whatever its source.
    #[serde(default)]
    pub last_synced_slot: u64,
    #[serde(default)]
    pub l1_cursor: Option<String>,
    /// Where to resume reading encrypted notes published on L1.
    #[serde(default)]
    pub l1_board_cursor: Option<String>,
    /// Leaves whose ciphertext was not available when they were synced.
    #[serde(default)]
    pub unread_leaves: BTreeSet<u64>,
    /// Leaves for which Edge PoPs keep only some of the published ciphertexts, so that only a sync
    /// from L1 is sure to find a note there.
    #[serde(default)]
    pub crowded_leaves: BTreeSet<u64>,
    /// Everything up to this slot was read from L1 itself.
    #[serde(default)]
    pub l1_synced_slot: u64,
    /// Last old bucket that was read again because of them.
    #[serde(default)]
    pub reread_cursor: u64,
    /// Encrypted notes of this wallet's own transfers, until they are seen on L1.
    #[serde(default)]
    pub outgoing_notes: Vec<OutgoingNotes>,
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
            checkpoint: None,
            pending_outputs: Vec::new(),
            restored_at_slot: None,
            restore_wait_until_slot: 0,
            synced_commitments_hex: Vec::new(),
            edges: BTreeMap::new(),
            hops: BTreeMap::new(),
            watch_only: false,
            ivk_encoded: None,
            l1_transfers: Vec::new(),
            last_synced_slot: 0,
            l1_cursor: None,
            l1_board_cursor: None,
            unread_leaves: BTreeSet::new(),
            crowded_leaves: BTreeSet::new(),
            l1_synced_slot: 0,
            reread_cursor: 0,
            outgoing_notes: Vec::new(),
        }
    }

    /// Create a watch-only wallet from an Incoming Viewing Key (`pivk1...`) with ZERO spend authority.
    pub fn new_watch_only(ivk_encoded: String, ring_program_id: [u8; 32]) -> Self {
        let mut w = Self::new([0u8; 32], ring_program_id);
        w.version = 2;
        w.master_seed_hex = String::new();
        w.watch_only = true;
        w.ivk_encoded = Some(ivk_encoded);
        w
    }

    /// Rebuild the local depth-26 Poseidon Merkle tree strictly from synced leaf commitments
    /// so spends never leak owned leaf indices via `/witness?leaf=N`.
    pub fn build_local_merkle_tree(&self) -> Result<crate::utxo::MerkleTree, StoreError> {
        tree_of(&self.synced_commitments_hex)
    }

    /// The tree to prove a payment of the notes at `leaves` against, among those whose roots are
    /// known to be valid.
    ///
    /// The root is public. The newest one would tell everybody up to which transfer the payer has
    /// synced, and the edge that served the sync would recognize the payer. So take the state after
    /// the last full bucket, which is the same for many wallets, unless a note is newer than that.
    pub fn spend_anchor(
        &self,
        leaves: &[u64],
    ) -> Result<Option<crate::utxo::MerkleTree>, StoreError> {
        let all = self.synced_commitments_hex.len();
        let shared = all - all % crate::NOTE_SYNC_BUCKET_SIZE;
        for size in [shared, all] {
            if (size == 0 && all > 0) || leaves.iter().any(|leaf| *leaf >= size as u64) {
                continue;
            }
            let tree = tree_of(&self.synced_commitments_hex[..size])?;
            if self
                .known_roots_hex
                .contains(&hex::encode(tree.root().to_be_bytes()))
            {
                return Ok(Some(tree));
            }
        }
        Ok(None)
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

    /// Keep the encrypted notes of a transfer. Call before broadcasting it.
    pub fn record_outgoing_notes(&mut self, notes: OutgoingNotes) {
        self.outgoing_notes.push(notes);
        let excess = self.outgoing_notes.len().saturating_sub(MAX_OUTGOING_NOTES);
        self.outgoing_notes.drain(..excess);
    }

    /// Forget openings and ciphertexts of transfers that expired without landing. Only call this
    /// when the wallet has read all of L1 up to `slot`: an Edge PoP's word is not enough, because
    /// an opening may be the only way to spend the note.
    pub fn drop_failed_transfers(&mut self, slot: u64) -> usize {
        let before = self.pending_outputs.len();
        self.pending_outputs.retain(|p| p.expiry_slot >= slot);
        let landed: BTreeSet<&str> = self
            .l1_transfers
            .iter()
            .map(L1Transfer::first_nullifier_hex)
            .collect();
        self.outgoing_notes
            .retain(|o| o.expiry_slot >= slot || landed.contains(o.first_nullifier_hex.as_str()));
        before - self.pending_outputs.len()
    }

    /// The tree synced from an Edge PoP turned out wrong from `leaf` on: forget it, but keep the
    /// openings of notes found there so they are matched again by commitment.
    pub fn rewind_to_leaf(&mut self, leaf: u64) {
        self.synced_commitments_hex.truncate(leaf as usize);
        self.unread_leaves.split_off(&leaf);
        let (keep, moved) = std::mem::take(&mut self.notes)
            .into_iter()
            .partition(|n| n.leaf_index < leaf);
        self.notes = keep;
        let moved: Vec<StoredNote> = moved;
        // Read everything published on L1 again, too.
        self.l1_board_cursor = None;
        if self.watch_only {
            return; // it cannot use an opening, but finds the note again by decrypting it
        }
        for n in moved {
            self.pending_outputs.push(PendingOutput {
                mint_hex: n.mint_hex,
                owner_pk_hash_hex: n.owner_pk_hash_hex,
                asset_hex: n.asset_hex,
                amount: n.amount,
                blinding_hex: n.blinding_hex,
                ring_program_id_hex: n.ring_program_id_hex,
                epk_x_hex: n.epk_x_hex,
                epk_y_hex: n.epk_y_hex,
                ciphertext_hash_hex: n.ciphertext_hash_hex,
                commitment_hex: n.commitment_hex,
                expiry_slot: u64::MAX,
                recorded_at_unix: n.created_at_unix,
            });
        }
    }

    /// Replace what Edge PoPs said about spent notes by what L1 says, after reading all of it.
    pub fn adopt_l1_nullifiers(&mut self) {
        let spent: BTreeSet<String> = self
            .l1_transfers
            .iter()
            .flat_map(|t| t.nullifiers_hex.iter().cloned())
            .collect();
        if !self.spent_nullifiers_hex.is_subset(&spent) {
            for edge in self.edges.values_mut() {
                edge.nullifier_bucket_cursor = 0;
            }
        }
        for note in &mut self.notes {
            note.spent = spent.contains(&note.nullifier_hex);
        }
        self.spent_nullifiers_hex = spent;
    }

    /// Buckets below `synced_bucket_cursor` to read again for ciphertexts that were missing or
    /// doubtful: always the newest few, and the older ones in turn.
    pub fn buckets_to_reread(&mut self) -> Vec<u64> {
        const EACH: usize = 4;
        let mut old: Vec<u64> = self
            .unread_leaves
            .iter()
            .map(|leaf| leaf / crate::NOTE_SYNC_BUCKET_SIZE as u64)
            .filter(|b| *b < self.synced_bucket_cursor)
            .collect();
        old.dedup();
        let newest = old.split_off(old.len().saturating_sub(EACH));
        let next = old.partition_point(|b| *b <= self.reread_cursor);
        let start = if next == old.len() { 0 } else { next };
        old.rotate_left(start);
        old.truncate(EACH);
        if let Some(last) = old.last() {
            self.reread_cursor = *last;
        }
        old.extend(newest);
        old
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

    /// Settle the payments whose fate is certain, and return them; the user must learn which.
    ///
    /// A payment landed if all its output commitments are in the tree, whose root the wallet has
    /// verified. That no edge can fake, and only this wallet knows the openings of all of them.
    /// It failed if it is not in the tree and `complete_to`, up to which the wallet has every leaf,
    /// is past its expiry. For that an Edge PoP's word is not enough: it could hide that the
    /// payment landed, and have it made twice. Pass 0, or see [`Self::settle_at_checkpoint`].
    pub fn reconcile_pending_spends(&mut self, complete_to: u64) -> Vec<SettledSpend> {
        let mut settled = Vec::new();
        if !self.pending_spends.is_empty() {
            let leaves: std::collections::HashSet<&str> = self
                .synced_commitments_hex
                .iter()
                .map(String::as_str)
                .collect();
            let spent = &mut self.spent_nullifiers_hex;
            self.pending_spends.retain(|p| {
                let mut outputs = p.out_commitments_hex.iter();
                let landed = !p.out_commitments_hex.is_empty()
                    && outputs.all(|cm| leaves.contains(cm.as_str()));
                let open = !landed && p.expiry_slot >= complete_to;
                if landed {
                    spent.extend(p.nullifiers_hex.iter().cloned());
                }
                if !open {
                    settled.push(SettledSpend {
                        payment_id: p.payment_id().to_owned(),
                        tx_binding_hash_hex: p.tx_binding_hash_hex.clone(),
                        amount: p.amount,
                        landed,
                    });
                }
                open
            });
        }
        for note in &mut self.notes {
            note.spent |= self.spent_nullifiers_hex.contains(&note.nullifier_hex);
        }
        settled
    }

    /// Whether the wallet has every leaf the ring had at `at`, which was read from L1. An error if
    /// it has others.
    pub fn covers(&self, at: &RingCheckpoint) -> Result<bool, StoreError> {
        let Some(leaves) = self.synced_commitments_hex.get(..at.leaves as usize) else {
            return Ok(false);
        };
        if hex::encode(tree_of(leaves)?.root().to_be_bytes()) != at.root_hex {
            return Err(StoreError::Format(
                "the synced tree is not the one on Solana; an edge or an RPC node is wrong. Run `pipe privacy sync --from-l1`, with another node if this persists",
            ));
        }
        Ok(true)
    }

    /// Settle payments that expired before `at`. `None` if the wallet does not have every leaf the
    /// ring had then.
    pub fn settle_at_checkpoint(
        &mut self,
        at: &RingCheckpoint,
    ) -> Result<Option<Vec<SettledSpend>>, StoreError> {
        Ok(match self.covers(at)? {
            true => Some(self.reconcile_pending_spends(at.slot)),
            false => None,
        })
    }

    /// No history that a dishonest Edge PoP could contradict.
    pub fn is_blank(&self) -> bool {
        self.edges.is_empty()
            && self.synced_commitments_hex.is_empty()
            && self.notes.is_empty()
            && self.pending_spends.is_empty()
            && self.l1_transfers.is_empty()
    }

    /// Return true if `nullifier_hex` is currently locked by an in-flight spend.
    pub fn is_nullifier_pending(&self, nullifier_hex: &str) -> bool {
        self.pending_spends
            .iter()
            .any(|p| p.nullifiers_hex.iter().any(|nf| nf == nullifier_hex))
    }

    /// When a payment made at `slot` should expire: up to [`DEFAULT_MAX_EXPIRY_SLOT_DELTA`] later.
    /// It is public, so all payments made within about a minute get the same.
    pub fn default_expiry_slot(slot: u64) -> u64 {
        const GRID: u64 = 150;
        slot.saturating_add(DEFAULT_MAX_EXPIRY_SLOT_DELTA) / GRID * GRID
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

#[cfg(test)]
mod tests {
    use super::*;

    fn note(leaf_index: u64, nullifier: &str) -> StoredNote {
        StoredNote {
            leaf_index,
            mint_hex: String::new(),
            owner_pk_hash_hex: String::new(),
            asset_hex: "aa".into(),
            amount: 5,
            blinding_hex: String::new(),
            ring_program_id_hex: String::new(),
            epk_x_hex: String::new(),
            epk_y_hex: String::new(),
            ciphertext_hash_hex: String::new(),
            commitment_hex: format!("cm{leaf_index}"),
            nullifier_hex: nullifier.into(),
            spent: false,
            created_at_unix: 0,
            created_slot: 0,
        }
    }

    #[test]
    fn l1_overrules_what_an_edge_said() {
        let mut w = ShieldedWalletState::new([1; 32], [2; 32]);
        w.notes = vec![note(0, "a"), note(1, "b")];
        w.notes[0].spent = true;
        w.spent_nullifiers_hex.insert("a".into()); // a lie
        let edge = KnownEdge {
            witness: EdgeWitness {
                ed25519_hex: String::new(),
                mldsa65_hex: String::new(),
            },
            nullifier_bucket_cursor: 7,
        };
        w.edges.insert("http://a".into(), edge);
        w.l1_transfers.push(L1Transfer {
            nullifiers_hex: vec!["x".into(), "b".into()],
            fee_payer_hex: String::new(),
        });
        w.adopt_l1_nullifiers();
        assert!(!w.notes[0].spent && w.notes[1].spent);
        assert_eq!(w.edges["http://a"].nullifier_bucket_cursor, 0);

        // Leaves that do not exist go, but not the openings of the notes found there.
        w.synced_commitments_hex = vec!["cm0".into(), "cm1".into()];
        let mut watching = w.clone();
        watching.watch_only = true;
        w.rewind_to_leaf(1);
        assert_eq!((w.notes.len(), w.pending_outputs.len()), (1, 1));
        watching.rewind_to_leaf(1);
        assert_eq!(watching.pending_outputs.len(), 0);
    }

    #[test]
    fn what_a_payment_shows_is_the_same_for_many_wallets() {
        let expiry = ShieldedWalletState::default_expiry_slot;
        let first = 900_000u64;
        let same: BTreeSet<u64> = (first..first + 150).map(expiry).collect();
        assert_eq!(same.len(), 1);
        for slot in first..first + 400 {
            assert!((450..=DEFAULT_MAX_EXPIRY_SLOT_DELTA).contains(&(expiry(slot) - slot)));
        }

        let mut w = ShieldedWalletState::new([1; 32], [2; 32]);
        let mut tree = crate::utxo::MerkleTree::new();
        let mut roots = vec![hex::encode(tree.root().to_be_bytes())];
        for i in 0..136u64 {
            let cm = crate::field::Fr::from_u64(i + 1);
            tree.insert(cm).unwrap();
            w.synced_commitments_hex.push(hex::encode(cm.to_be_bytes()));
            roots.push(hex::encode(tree.root().to_be_bytes()));
        }
        w.known_roots_hex = roots.clone();
        let anchor = |w: &ShieldedWalletState, leaves: &[u64]| {
            let tree = w.spend_anchor(leaves).unwrap()?;
            let root = hex::encode(tree.root().to_be_bytes());
            roots.iter().position(|r| *r == root)
        };
        assert_eq!(anchor(&w, &[3, 127]), Some(128));
        assert_eq!(anchor(&w, &[3, 128]), Some(136), "the note is newer");
        w.known_roots_hex.retain(|r| *r != roots[128]);
        assert_eq!(anchor(&w, &[3]), Some(136), "too old for the program");
        w.known_roots_hex.clear();
        assert_eq!(anchor(&w, &[3]), None);
    }

    #[test]
    fn every_payment_is_reported_as_landed_or_expired() {
        let mut w = ShieldedWalletState::new([1; 32], [2; 32]);
        for (tx, expiry_slot) in [("landed", 10), ("expired", 10), ("open", 30)] {
            w.record_pending_spend(PendingSpend {
                tx_binding_hash_hex: "the same for all".into(),
                nullifiers_hex: vec![format!("nf-{tx}")],
                out_commitments_hex: vec![format!("{tx}-1"), format!("{tx}-2")],
                expiry_slot,
                submitted_at_unix: 0,
                amount: 1,
                asset_hex: "aa".into(),
            });
        }
        // An edge may say that something was spent. Only the outputs in the tree prove it, and all
        // of them: anybody could make a note that a recipient knows once more.
        w.spent_nullifiers_hex.insert("nf-open".into());
        w.synced_commitments_hex = vec!["open-1".into(), "landed-1".into(), "landed-2".into()];
        let settled = w.reconcile_pending_spends(20);
        let fates: Vec<_> = settled
            .iter()
            .map(|s| (s.payment_id.as_str(), s.landed))
            .collect();
        assert_eq!(fates, [("landed-1", true), ("expired-1", false)]);
        assert_eq!(w.pending_spends.len(), 1);
        assert!(w.spent_nullifiers_hex.contains("nf-landed"));
    }

    #[test]
    fn old_buckets_are_read_again_in_turn() {
        let mut w = ShieldedWalletState::new([1; 32], [2; 32]);
        w.synced_bucket_cursor = 20;
        w.unread_leaves = (0..21).flat_map(|b| [b * 64, b * 64 + 1]).collect();
        let mut seen = BTreeSet::new();
        for _ in 0..4 {
            let buckets = w.buckets_to_reread();
            assert_eq!(buckets.len(), 8);
            assert!((16..20).all(|b| buckets.contains(&b)));
            seen.extend(buckets);
        }
        assert_eq!(seen, (0..20).collect());
        w.unread_leaves = [64 * 3].into();
        assert_eq!(w.buckets_to_reread(), [3]);
        assert!(ShieldedWalletState::new([1; 32], [2; 32])
            .buckets_to_reread()
            .is_empty());
    }

    #[test]
    fn a_locked_wallet_makes_others_wait() {
        let dir = tempfile::tempdir().unwrap();
        let lock = lock_wallet(dir.path()).unwrap();
        let path = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let other = std::thread::spawn(move || {
            let _lock = lock_wallet(&path).unwrap();
            tx.send(()).unwrap();
        });
        let wait = std::time::Duration::from_millis(200);
        assert!(rx.recv_timeout(wait).is_err());
        drop(lock);
        other.join().unwrap();
        assert!(rx.try_recv().is_ok());
    }
}
