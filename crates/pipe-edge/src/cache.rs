//! Bounded two-tier (RAM + Disk LRU) verified response cache and singleflight request coalescer.
//!
//! Enforces strict disk budget ceilings, O(log N) indexed LRU eviction, zero-syscall cache misses,
//! atomic symlink-safe persistence, expiry checks, non-blocking async disk I/O offloading,
//! and deduplication of concurrent cache misses so N simultaneous callers trigger only 1 origin call.

use crate::envelope::EdgeEnvelope;
use crate::error::{EdgeError, Result};
use bytes::Bytes;
use pipe_bittorrent::config::{
    create_private_dir_all, read_file_bounded_nofollow, write_private_file_slices,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::sync::{broadcast, Semaphore};

const MAX_RAM_ENTRIES: usize = 4096;
const MAX_SINGLEFLIGHT_KEYS: usize = 2048;
const MAX_CONCURRENT_DISK_WRITES: usize = 8;
const MAX_CONCURRENT_DISK_READS: usize = 8;
/// Hard ceiling for any single on-disk cache file (`64 MiB` max policy body + `256 KiB` envelope
/// metadata headroom), preventing corrupted or externally replaced files from triggering huge reads.
const MAX_DISK_ENTRY_BYTES: u64 = 64 * 1024 * 1024 + 256 * 1024;

/// Verified cache entry stored in RAM and/or disk LRU.
#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Bytes,
    pub envelope: EdgeEnvelope,
    pub immutable: bool,
    /// Non-zero witness-key epoch if this entry was already cryptographically verified in-process
    /// (RAM hits matching the current witness epoch skip redundant SHA-256 + Ed25519 + ML-DSA-65
    /// re-verification; disk-loaded entries always start at `0` so they are always re-verified).
    pub verified_epoch: u64,
    /// Optional precomputed byte span `(start, end)` of the top-level JSON-RPC `"id"` value
    /// (`Some(Some((s, e)))` enables O(1) zero-scan ID splicing on Solana RPC RAM hits;
    /// `Some(None)` records that `"id"` is absent/escaped/duplicate; `None` = not computed).
    pub jsonrpc_id_span: Option<Option<(usize, usize)>>,
}

#[derive(Serialize, Deserialize)]
struct DiskEntryMeta {
    status: u16,
    content_type: String,
    envelope: EdgeEnvelope,
    immutable: bool,
    body_len: usize,
}

fn ram_entry_bytes(key: &str, entry: &CachedResponse) -> u64 {
    let base = entry
        .body
        .len()
        .saturating_add(key.len())
        .saturating_add(entry.content_type.len())
        .saturating_add(entry.envelope.route_id.len())
        .saturating_add(entry.envelope.cache_key.len())
        .saturating_add(entry.envelope.witness_id.len())
        .saturating_add(entry.envelope.public_key_hex.len())
        .saturating_add(entry.envelope.signature_hex.len())
        .saturating_add(entry.envelope.pq_signature.as_ref().map_or(0, |pq| {
            pq.algorithm.len() + pq.pubkey_hex.len() + pq.signature_hex.len()
        }));
    base as u64
}

/// O(log N) indexed generation-based in-memory LRU (zero O(N) VecDeque scans).
#[derive(Default)]
struct RamLru {
    entries: HashMap<String, (u64, u64, CachedResponse)>,
    lru: BTreeMap<u64, String>,
    next_gen: u64,
    used_bytes: u64,
    max_bytes: u64,
}

impl RamLru {
    fn new(max_bytes: u64) -> Self {
        Self {
            entries: HashMap::new(),
            lru: BTreeMap::new(),
            next_gen: 1,
            used_bytes: 0,
            max_bytes,
        }
    }

    fn get(&mut self, key: &str, now_ms: i64) -> Option<CachedResponse> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|(_, _, e)| e.envelope.expires_ms <= now_ms);
        if expired {
            self.remove(key);
            return None;
        }
        let (old_gen, val) = {
            let entry = self.entries.get_mut(key)?;
            let old_gen = entry.0;
            let new_gen = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1).max(1);
            entry.0 = new_gen;
            (old_gen, entry.2.clone())
        };
        let new_gen = self.entries.get(key).map(|(g, _, _)| *g)?;
        self.lru.remove(&old_gen);
        self.lru.insert(new_gen, key.to_owned());
        Some(val)
    }

    fn remove(&mut self, key: &str) {
        if let Some((gen_id, accounted_sz, _)) = self.entries.remove(key) {
            self.used_bytes = self.used_bytes.saturating_sub(accounted_sz);
            self.lru.remove(&gen_id);
        }
    }

    fn insert(&mut self, key: String, entry: CachedResponse) {
        // Always remove any existing RAM entry for `key` first so updating an existing key with
        // an entry larger than `self.max_bytes` never leaves a stale superseded entry in RAM.
        self.remove(&key);
        let size = ram_entry_bytes(&key, &entry);
        if size > self.max_bytes {
            return;
        }
        while self.used_bytes.saturating_add(size) > self.max_bytes
            || self.entries.len() >= MAX_RAM_ENTRIES
        {
            let Some((_, oldest_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some((_, accounted_sz, _)) = self.entries.remove(&oldest_key) {
                self.used_bytes = self.used_bytes.saturating_sub(accounted_sz);
            }
        }
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.used_bytes = self.used_bytes.saturating_add(size);
        self.lru.insert(gen_id, key.clone());
        self.entries.insert(key, (gen_id, size, entry));
    }
}

/// O(log N) indexed disk LRU with generation-suffixed filenames (`{key}.{file_gen}.entry`) so
/// off-lock reads/evictions can NEVER unlink a concurrently written newer generation of the same
/// key, and in-flight write reservations prevent concurrent writers from overshooting `max_bytes`.
struct DiskLru {
    dir: PathBuf,
    index: HashMap<String, (u64, u64, u64)>, // key -> (lru_gen, file_gen, size_bytes)
    /// Per-key invalidation generation floor so in-flight `put_async` writes queued BEFORE
    /// `invalidate(key)` can never overwrite or resurrect an invalidated entry.
    min_valid_gen: HashMap<String, u64>,
    /// Global generation floor raised if `min_valid_gen` ever has to evict an entry while writes
    /// are still in-flight, preventing invalidation-map compaction from resurrecting stale writes.
    global_min_valid_gen: u64,
    /// Active in-flight write operation generations (`op_gen`) currently writing off-lock.
    in_flight_gens: BTreeSet<u64>,
    lru: BTreeMap<u64, String>,
    next_gen: u64,
    used_bytes: u64,
    in_flight_bytes: u64,
    max_bytes: u64,
}

impl DiskLru {
    fn open(dir: PathBuf, max_bytes: u64) -> Result<Self> {
        create_private_dir_all(&dir).map_err(|e| EdgeError::Cache(e.to_string()))?;
        let mut index: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut lru: BTreeMap<u64, String> = BTreeMap::new();
        let mut next_gen = 1u64;
        let mut used_bytes = 0u64;
        let mut max_seen_file_gen = 0u64;
        let mut stale_files: Vec<PathBuf> = Vec::new();
        // Scan existing persisted entries safely (sweeping orphaned `.*.tmp` and superseded
        // older-generation files, and skipping symlinks / invalid filenames).
        if let Ok(shards) = fs::read_dir(&dir) {
            for shard in shards.flatten() {
                let sp = shard.path();
                let Ok(smd) = fs::symlink_metadata(&sp) else {
                    continue;
                };
                if !smd.file_type().is_dir() {
                    continue;
                }
                if let Ok(files) = fs::read_dir(&sp) {
                    for f in files.flatten() {
                        let fp = f.path();
                        let Ok(fmd) = fs::symlink_metadata(&fp) else {
                            continue;
                        };
                        if !fmd.file_type().is_file() {
                            continue;
                        }
                        let Some(fname) = fp.file_name().and_then(|n| n.to_str()) else {
                            continue;
                        };
                        if fname.starts_with('.') && fname.ends_with(".tmp") {
                            stale_files.push(fp);
                            continue;
                        }
                        let Some(stem) = fname.strip_suffix(".entry") else {
                            continue;
                        };
                        let parsed = if let Some((k, g_str)) = stem.split_once('.') {
                            if is_valid_hex_key(k) {
                                g_str.parse::<u64>().ok().map(|g| (k, g))
                            } else {
                                None
                            }
                        } else if is_valid_hex_key(stem) {
                            Some((stem, 0u64))
                        } else {
                            None
                        };
                        if let Some((k_str, file_gen)) = parsed {
                            let sz = fmd.len();
                            let key = k_str.to_owned();
                            max_seen_file_gen = max_seen_file_gen.max(file_gen);
                            if let Some(&(old_lru, old_fgen, old_sz)) = index.get(&key) {
                                if file_gen <= old_fgen {
                                    stale_files.push(fp);
                                    continue;
                                }
                                lru.remove(&old_lru);
                                used_bytes = used_bytes.saturating_sub(old_sz);
                                if let Ok(old_p) = entry_path_for_gen(&dir, &key, old_fgen) {
                                    stale_files.push(old_p);
                                }
                            }
                            let lru_gen = next_gen;
                            next_gen += 1;
                            used_bytes = used_bytes.saturating_add(sz);
                            lru.insert(lru_gen, key.clone());
                            index.insert(key, (lru_gen, file_gen, sz));
                        }
                    }
                }
            }
        }
        next_gen = next_gen.max(max_seen_file_gen.saturating_add(1));
        for p in stale_files {
            let _ = fs::remove_file(p);
        }
        let mut disk = Self {
            dir,
            index,
            min_valid_gen: HashMap::new(),
            global_min_valid_gen: 0,
            in_flight_gens: BTreeSet::new(),
            lru,
            next_gen,
            used_bytes,
            in_flight_bytes: 0,
            max_bytes,
        };
        let to_unlink = disk.evict_to_fit_paths(0);
        for p in to_unlink {
            let _ = fs::remove_file(p);
        }
        Ok(disk)
    }

    #[cfg(test)]
    fn contains(&self, key: &str) -> bool {
        self.index.contains_key(key)
    }

    fn entry_size(&self, key: &str) -> Option<u64> {
        self.index.get(key).map(|(_, _, sz)| *sz)
    }

    fn entry_path_gen(&self, key: &str, file_gen: u64) -> Result<PathBuf> {
        entry_path_for_gen(&self.dir, key, file_gen)
    }

    /// Evict oldest index entries to make room for `incoming` bytes (accounting for active
    /// `in_flight_bytes`), returning disk paths to unlink OUTSIDE the `DiskLru` mutex.
    fn evict_to_fit_paths(&mut self, incoming: u64) -> Vec<PathBuf> {
        let mut removed_paths = Vec::new();
        while self
            .used_bytes
            .saturating_add(self.in_flight_bytes)
            .saturating_add(incoming)
            > self.max_bytes
        {
            let Some((_, old_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some((_, file_gen, sz)) = self.index.remove(&old_key) {
                self.used_bytes = self.used_bytes.saturating_sub(sz);
                if let Ok(p) = self.entry_path_gen(&old_key, file_gen) {
                    removed_paths.push(p);
                }
            }
        }
        removed_paths
    }

    /// Remove `key` unconditionally from the in-memory index, returning its disk path to unlink.
    fn remove_key_unconditional(&mut self, key: &str) -> Option<PathBuf> {
        let (lru_gen, file_gen, sz) = self.index.remove(key)?;
        self.lru.remove(&lru_gen);
        self.used_bytes = self.used_bytes.saturating_sub(sz);
        self.entry_path_gen(key, file_gen).ok()
    }

    /// Remove `key` from the in-memory index ONLY if its `file_gen` still matches `expected_gen`,
    /// returning the generation-specific disk path so off-lock unlinks can NEVER delete a newer write.
    fn remove_key_from_index_if_gen(
        &mut self,
        key: &str,
        expected_file_gen: u64,
    ) -> Option<PathBuf> {
        let current_file_gen = self.index.get(key).map(|(_, fg, _)| *fg)?;
        if current_file_gen != expected_file_gen {
            return None;
        }
        if let Some((lru_gen, file_gen, sz)) = self.index.remove(key) {
            self.lru.remove(&lru_gen);
            self.used_bytes = self.used_bytes.saturating_sub(sz);
            return self.entry_path_gen(key, file_gen).ok();
        }
        None
    }

    /// O(log N) LRU touch without any disk I/O (only if `file_gen` still matches).
    fn touch(&mut self, key: &str, expected_file_gen: u64) {
        if let Some((lru_slot, fg, _)) = self.index.get_mut(key) {
            if *fg != expected_file_gen {
                return;
            }
            let old_lru = *lru_slot;
            let new_lru = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1).max(1);
            *lru_slot = new_lru;
            self.lru.remove(&old_lru);
            self.lru.insert(new_lru, key.to_owned());
        }
    }

    /// Prepare a disk read off-lock: returns `(path, max_bytes, file_gen)` if indexed, else `None`.
    fn prepare_read(&self, key: &str) -> Option<(PathBuf, u64, u64)> {
        let &(_, file_gen, _) = self.index.get(key)?;
        let p = self.entry_path_gen(key, file_gen).ok()?;
        Some((p, self.max_bytes, file_gen))
    }

    /// Allocate a monotonic operation generation synchronously (on caller thread in `put_async`)
    /// so non-FIFO `spawn_blocking` scheduling can never let an older write overwrite a newer one.
    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        g
    }

    /// Atomically allocate a write generation AND register it in `in_flight_gens` immediately
    /// (before RAM visibility or `spawn_blocking` scheduling) so concurrent `record_invalidation`
    /// compactions can never prune an invalidation floor needed by this queued write.
    fn alloc_write_gen(&mut self) -> u64 {
        let op_gen = self.alloc_gen();
        self.in_flight_gens.insert(op_gen);
        op_gen
    }

    fn release_write_gen(&mut self, op_gen: u64) {
        self.in_flight_gens.remove(&op_gen);
    }

    fn record_invalidation(&mut self, key: &str) {
        let floor = self.alloc_gen();
        if self.min_valid_gen.len() >= 4096 && !self.min_valid_gen.contains_key(key) {
            if let Some(&min_active_gen) = self.in_flight_gens.first() {
                // Any invalidation floor strictly below the oldest in-flight write can no longer
                // affect any active or future write; prune those first.
                self.min_valid_gen.retain(|_, f| *f >= min_active_gen);
                if self.min_valid_gen.len() >= 4096 {
                    // Preserve monotonicity conservatively by advancing the global floor before
                    // clearing so no older in-flight write can ever resurrect an invalidated key.
                    let max_floor = self.min_valid_gen.values().copied().max().unwrap_or(0);
                    self.global_min_valid_gen = self.global_min_valid_gen.max(max_floor);
                    self.min_valid_gen.clear();
                }
            } else {
                // No in-flight writes exist; raise global floor to `floor` minus 1 and clear
                // safely since every future `alloc_gen()` will be strictly greater.
                let max_floor = self.min_valid_gen.values().copied().max().unwrap_or(0);
                self.global_min_valid_gen = self.global_min_valid_gen.max(max_floor);
                self.min_valid_gen.clear();
            }
        }
        self.min_valid_gen.insert(key.to_owned(), floor);
    }

    fn is_gen_invalidated(&self, key: &str, op_gen: u64) -> bool {
        op_gen <= self.global_min_valid_gen
            || self
                .min_valid_gen
                .get(key)
                .is_some_and(|&floor| op_gen <= floor)
    }

    /// Reserve `sz` in `in_flight_bytes`, validate path & capacity BEFORE evicting older entries
    /// (preventing dropped unlinked files when `in_flight_bytes + sz > max_bytes`), and reject
    /// stale/invalidated `op_gen`s.
    fn prepare_write(
        &mut self,
        key: &str,
        sz: u64,
        op_gen: u64,
    ) -> Result<Option<(PathBuf, u64, Vec<PathBuf>)>> {
        if !is_valid_hex_key(key) {
            return Err(EdgeError::Cache("invalid cache key hex".into()));
        }
        if sz > self.max_bytes || self.in_flight_bytes.saturating_add(sz) > self.max_bytes {
            return Ok(None);
        }
        if self.is_gen_invalidated(key, op_gen) {
            return Ok(None);
        }
        if self
            .index
            .get(key)
            .is_some_and(|&(_, cur_fgen, _)| op_gen <= cur_fgen)
        {
            return Ok(None);
        }
        let path = self.entry_path_gen(key, op_gen)?;
        let pre_evicted = self.evict_to_fit_paths(sz);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(sz);
        self.in_flight_gens.insert(op_gen);
        Ok(Some((path, op_gen, pre_evicted)))
    }

    fn abort_write(&mut self, op_gen: u64, sz: u64) {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(sz);
        self.in_flight_gens.remove(&op_gen);
    }

    /// Commit an already-written disk entry `(key, file_gen, sz)` into the in-memory LRU index and
    /// return any superseded/evicted generation-specific disk paths to unlink off-lock.
    fn commit_insert(&mut self, key: &str, file_gen: u64, sz: u64) -> Vec<PathBuf> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(sz);
        self.in_flight_gens.remove(&file_gen);
        let stale_vs_invalidation = self.is_gen_invalidated(key, file_gen);
        let stale_vs_index = self
            .index
            .get(key)
            .is_some_and(|&(_, cur_fgen, _)| file_gen <= cur_fgen);
        if stale_vs_invalidation || stale_vs_index || sz > self.max_bytes {
            // Out-of-order stale, invalidated, or now-oversized write (e.g. policy lowered
            // `max_bytes` while this write was in flight): unlink without evicting healthy entries.
            return self.entry_path_gen(key, file_gen).into_iter().collect();
        }
        let mut to_unlink = Vec::new();
        if let Some((old_lru, old_fgen, old_sz)) = self.index.remove(key) {
            self.lru.remove(&old_lru);
            self.used_bytes = self.used_bytes.saturating_sub(old_sz);
            if let Ok(old_p) = self.entry_path_gen(key, old_fgen) {
                to_unlink.push(old_p);
            }
        }
        to_unlink.extend(self.evict_to_fit_paths(sz));
        let lru_gen = self.alloc_gen();
        self.used_bytes = self.used_bytes.saturating_add(sz);
        self.lru.insert(lru_gen, key.to_owned());
        self.index.insert(key.to_owned(), (lru_gen, file_gen, sz));
        to_unlink
    }
}

fn entry_path_for_gen(dir: &Path, key: &str, file_gen: u64) -> Result<PathBuf> {
    if !is_valid_hex_key(key) {
        return Err(EdgeError::Cache("invalid cache key hex".into()));
    }
    let name = if file_gen == 0 {
        format!("{key}.entry")
    } else {
        format!("{key}.{file_gen}.entry")
    };
    Ok(dir.join(&key[..2]).join(name))
}

fn is_valid_hex_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

fn encode_disk_entry_meta(entry: &CachedResponse) -> Result<(u32, Vec<u8>)> {
    let meta = DiskEntryMeta {
        status: entry.status,
        content_type: entry.content_type.clone(),
        envelope: entry.envelope.clone(),
        immutable: entry.immutable,
        body_len: entry.body.len(),
    };
    let meta_bytes = serde_json::to_vec(&meta)?;
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| EdgeError::Cache("metadata too large".into()))?;
    Ok((meta_len, meta_bytes))
}

/// Atomically persist `[meta_len:4][meta_bytes][entry.body]` to a `0o600` symlink-safe file
/// without concatenating multi-MiB payloads into an intermediate heap buffer.
fn write_disk_entry_private(
    path: &Path,
    meta_len: u32,
    meta_bytes: &[u8],
    body: &[u8],
) -> Result<()> {
    let len_be = meta_len.to_be_bytes();
    write_private_file_slices(path, &[&len_be, meta_bytes, body])
        .map_err(|e| EdgeError::Cache(e.to_string()))
}

fn decode_disk_entry(raw: Vec<u8>) -> Result<CachedResponse> {
    if raw.len() < 4 {
        return Err(EdgeError::Cache("truncated disk entry".into()));
    }
    let meta_len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
    let Some(meta_end) = 4usize.checked_add(meta_len) else {
        return Err(EdgeError::Cache(
            "disk entry metadata length overflow".into(),
        ));
    };
    if raw.len() < meta_end {
        return Err(EdgeError::Cache("truncated disk entry metadata".into()));
    }
    let meta: DiskEntryMeta = serde_json::from_slice(&raw[4..meta_end])?;
    if raw.len() - meta_end != meta.body_len {
        return Err(EdgeError::Cache("disk entry body length mismatch".into()));
    }
    let body = Bytes::from(raw).slice(meta_end..);
    // Precompute the JSON-RPC `"id"` value span off-thread (inside `spawn_blocking`) so future
    // Solana RPC RAM hits perform O(1) zero-scan ID splicing.
    let jsonrpc_id_span = meta
        .content_type
        .eq_ignore_ascii_case("application/json")
        .then(|| crate::envelope::find_top_level_json_id_value_span(&body));
    Ok(CachedResponse {
        status: meta.status,
        content_type: meta.content_type,
        body,
        envelope: meta.envelope,
        immutable: meta.immutable,
        // Always 0 when loaded from disk so callers MUST re-verify Ed25519 + ML-DSA-65 + SHA-256
        verified_epoch: 0,
        jsonrpc_id_span,
    })
}

/// Live telemetry counters exported in status & heartbeats.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EdgeCacheStats {
    pub ram_used_bytes: u64,
    pub ram_max_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_max_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub coalesced: u64,
    pub bytes_served: u64,
}

#[derive(Clone, Debug)]
pub enum InFlightError {
    Bypass(String),
    Rejected(String),
    /// The anonymous singleflight leader hit its own per-IP or anonymous origin-fill byte cap
    /// (not the global cap). Authenticated gateway followers may retry once under their own
    /// gateway budget instead of failing behind the anonymous leader's smaller ceiling.
    LeaderBudgetSaturated(String),
    Envelope(String),
    Upstream(String),
}

pub type InFlightOutcome = std::result::Result<CachedResponse, InFlightError>;

/// RAII guard owning an allocated write generation in `DiskLru::in_flight_gens` from before RAM
/// publication through `spawn_blocking` completion, error, panic, or cancellation.
struct DiskWriteGenGuard {
    disk: Arc<Mutex<DiskLru>>,
    op_gen: u64,
    active: bool,
}

impl DiskWriteGenGuard {
    fn acquire(disk: &Arc<Mutex<DiskLru>>) -> Self {
        let op_gen = disk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .alloc_write_gen();
        Self {
            disk: Arc::clone(disk),
            op_gen,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for DiskWriteGenGuard {
    fn drop(&mut self) {
        if self.active {
            self.disk
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .release_write_gen(self.op_gen);
        }
    }
}

#[derive(Clone)]
pub enum DiskReadOutcome {
    Hit(Box<CachedResponse>),
    Miss,
    Overloaded,
}

type DiskInflightMap = HashMap<String, broadcast::Sender<DiskReadOutcome>>;

pub enum DiskInflightSlot {
    Leader(DiskInflightLeader),
    Follower(broadcast::Receiver<DiskReadOutcome>),
    Overloaded,
}

pub struct DiskInflightLeader {
    cache: Arc<EdgeCache>,
    key: String,
    tx: broadcast::Sender<DiskReadOutcome>,
    completed: bool,
}

impl DiskInflightLeader {
    pub fn finish(mut self, outcome: DiskReadOutcome) {
        self.completed = true;
        {
            let mut map = self
                .cache
                .disk_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&self.key);
        }
        let _ = self.tx.send(outcome);
    }
}

impl Drop for DiskInflightLeader {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut map = self
                    .cache
                    .disk_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.remove(&self.key);
            }
            let _ = self.tx.send(DiskReadOutcome::Overloaded);
        }
    }
}

/// Thread-safe two-tier verified response cache + singleflight miss coalescer.
pub struct EdgeCache {
    ram: Mutex<RamLru>,
    disk: Arc<Mutex<DiskLru>>,
    disk_used_bytes: AtomicU64,
    disk_max_bytes: AtomicU64,
    disk_write_sem: Arc<Semaphore>,
    disk_read_sem: Arc<Semaphore>,
    inflight: Mutex<HashMap<String, broadcast::Sender<InFlightOutcome>>>,
    /// Singleflight map coalescing concurrent cold disk reads for the same key so N concurrent
    /// disk hits share 1 blocking disk read and 1 `Bytes` allocation.
    disk_inflight: Mutex<DiskInflightMap>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
    bytes_served: AtomicU64,
}

pub enum SingleflightSlot {
    Leader(SingleflightLeader),
    Follower(broadcast::Receiver<InFlightOutcome>),
    Overloaded,
}

pub enum SingleflightSlotWith<T> {
    Leader(SingleflightLeader, T),
    Follower(broadcast::Receiver<InFlightOutcome>),
    Overloaded,
}

pub struct SingleflightLeader {
    cache: Arc<EdgeCache>,
    key: String,
    tx: broadcast::Sender<InFlightOutcome>,
    completed: bool,
}

impl SingleflightLeader {
    pub fn finish(mut self, outcome: InFlightOutcome) {
        self.completed = true;
        {
            let mut map = self
                .cache
                .inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&self.key);
        }
        let _ = self.tx.send(outcome);
    }
}

impl Drop for SingleflightLeader {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut map = self
                    .cache
                    .inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.remove(&self.key);
            }
            let _ = self.tx.send(Err(InFlightError::Upstream(
                "upstream leader cancelled before completion".into(),
            )));
        }
    }
}

impl EdgeCache {
    pub fn open(cache_dir: &Path, ram_max_bytes: u64, disk_max_bytes: u64) -> Result<Arc<Self>> {
        let disk = DiskLru::open(cache_dir.to_path_buf(), disk_max_bytes)?;
        let initial_disk_used = disk.used_bytes;
        Ok(Arc::new(Self {
            ram: Mutex::new(RamLru::new(ram_max_bytes)),
            disk: Arc::new(Mutex::new(disk)),
            disk_used_bytes: AtomicU64::new(initial_disk_used),
            disk_max_bytes: AtomicU64::new(disk_max_bytes),
            disk_write_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISK_WRITES)),
            disk_read_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISK_READS)),
            inflight: Mutex::new(HashMap::new()),
            disk_inflight: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
        }))
    }

    fn read_disk_entry_off_lock(&self, key: &str, now_ms: i64) -> Option<CachedResponse> {
        let (path, max_bytes, read_gen) = {
            let disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            disk.prepare_read(key)?
        };
        let max_read = max_bytes.min(MAX_DISK_ENTRY_BYTES);
        let valid_entry = read_file_bounded_nofollow(&path, max_read)
            .and_then(|raw| decode_disk_entry(raw).ok())
            .filter(|entry| entry.envelope.expires_ms > now_ms);
        match valid_entry {
            Some(entry) => {
                let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
                disk.touch(key, read_gen);
                Some(entry)
            }
            None => {
                let unlink_path = {
                    let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
                    let p = disk.remove_key_from_index_if_gen(key, read_gen);
                    self.disk_used_bytes
                        .store(disk.used_bytes, Ordering::Relaxed);
                    p
                };
                if let Some(p) = unlink_path {
                    let _ = fs::remove_file(p);
                }
                None
            }
        }
    }

    fn write_disk_entry_off_lock(
        &self,
        key: &str,
        entry: &CachedResponse,
        mut gen_guard: DiskWriteGenGuard,
    ) -> Result<()> {
        struct InFlightWriteGuard<'a> {
            disk: &'a Mutex<DiskLru>,
            op_gen: u64,
            sz: u64,
            armed: bool,
        }
        impl Drop for InFlightWriteGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.disk
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .abort_write(self.op_gen, self.sz);
                }
            }
        }

        let op_gen = gen_guard.op_gen;
        let (meta_len, meta_bytes) = encode_disk_entry_meta(entry)?;
        let sz = 4u64
            .saturating_add(meta_bytes.len() as u64)
            .saturating_add(entry.body.len() as u64);
        let prep = {
            let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            let res = disk.prepare_write(key, sz, op_gen)?;
            self.disk_used_bytes
                .store(disk.used_bytes, Ordering::Relaxed);
            if res.is_none() {
                disk.release_write_gen(op_gen);
                gen_guard.disarm();
            }
            res
        };
        let Some((path, file_gen, pre_evicted)) = prep else {
            return Ok(());
        };
        let mut inflight_guard = InFlightWriteGuard {
            disk: &self.disk,
            op_gen: file_gen,
            sz,
            armed: true,
        };
        for p in pre_evicted {
            let _ = fs::remove_file(p);
        }
        if let Err(e) = write_disk_entry_private(&path, meta_len, &meta_bytes, &entry.body) {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        let evicted = {
            let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            inflight_guard.armed = false;
            gen_guard.disarm();
            let evicted = disk.commit_insert(key, file_gen, sz);
            self.disk_used_bytes
                .store(disk.used_bytes, Ordering::Relaxed);
            evicted
        };
        for p in evicted {
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    pub fn get(&self, key: &str, now_ms: i64) -> Option<CachedResponse> {
        if let Some(hit) = self
            .ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key, now_ms)
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(hit);
        }
        let disk_hit = self.read_disk_entry_off_lock(key, now_ms);
        if let Some(hit) = disk_hit {
            self.ram
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.to_owned(), hit.clone());
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(hit);
        }
        None
    }

    /// Async-friendly cache lookup: serves RAM hits inline (~50ns), short-circuits misses
    /// without touching the filesystem via O(1) disk index, and offloads disk reads to
    /// `spawn_blocking` behind `disk_read_sem` without holding `self.disk.lock()` during I/O.
    pub async fn get_async(self: &Arc<Self>, key: &str, now_ms: i64) -> Option<CachedResponse> {
        let hit = self.get_async_uncounted(key, now_ms).await;
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Fast O(1) RAM-only cache lookup without incrementing `hits`.
    pub fn get_ram_uncounted(&self, key: &str, now_ms: i64) -> Option<CachedResponse> {
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key, now_ms)
    }

    /// Return the indexed on-disk entry size in bytes (if present on disk) so callers can reserve
    /// memory budgets BEFORE scheduling a blocking disk read.
    pub fn disk_entry_size(&self, key: &str) -> Option<u64> {
        self.disk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry_size(key)
    }

    /// Enter singleflight coordination for a cold disk read of `key`. Callers that become
    /// [`DiskInflightSlot::Leader`] SHOULD run [`Self::read_disk_once_uncounted`] (plus any
    /// cryptographic verification) inside a detached `tokio::spawn` task so leader request
    /// cancellation cannot poison coalesced followers or release memory guards before disk I/O
    /// finishes.
    pub fn enter_disk_inflight(self: &Arc<Self>, key: &str) -> DiskInflightSlot {
        let mut map = self.disk_inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(key) {
            return DiskInflightSlot::Follower(tx.subscribe());
        }
        if map.len() >= MAX_SINGLEFLIGHT_KEYS {
            return DiskInflightSlot::Overloaded;
        }
        let (tx, _) = broadcast::channel(4);
        map.insert(key.to_owned(), tx.clone());
        DiskInflightSlot::Leader(DiskInflightLeader {
            cache: Arc::clone(self),
            key: key.to_owned(),
            tx,
            completed: false,
        })
    }

    /// Execute one semaphore-bounded off-lock blocking disk read without singleflight coordination
    /// or incrementing `hits`.
    pub async fn read_disk_once_uncounted(
        self: &Arc<Self>,
        key: &str,
        now_ms: i64,
    ) -> DiskReadOutcome {
        let permit = match tokio::time::timeout(
            std::time::Duration::from_millis(250),
            self.disk_read_sem.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => return DiskReadOutcome::Overloaded,
        };
        let cache_bg = self.clone();
        let key_bg = key.to_owned();
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            cache_bg.read_disk_entry_off_lock(&key_bg, now_ms)
        })
        .await
        .ok()
        .flatten()
        {
            Some(entry) => DiskReadOutcome::Hit(Box::new(entry)),
            None => DiskReadOutcome::Miss,
        }
    }

    /// Coalesced, semaphore-bounded cold disk read without incrementing `hits`.
    /// Runs the leader's disk read in a detached task so leader cancellation cannot poison
    /// coalesced followers with `Overloaded`.
    pub async fn load_disk_uncounted(self: &Arc<Self>, key: &str, now_ms: i64) -> DiskReadOutcome {
        match self.enter_disk_inflight(key) {
            DiskInflightSlot::Overloaded => DiskReadOutcome::Overloaded,
            DiskInflightSlot::Follower(mut rx) => {
                match tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await {
                    Ok(Ok(outcome)) => outcome,
                    _ => DiskReadOutcome::Overloaded,
                }
            }
            DiskInflightSlot::Leader(leader) => {
                let cache_bg = Arc::clone(self);
                let key_bg = key.to_owned();
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let outcome = cache_bg.read_disk_once_uncounted(&key_bg, now_ms).await;
                    leader.finish(outcome.clone());
                    let _ = done_tx.send(outcome);
                });
                done_rx.await.unwrap_or(DiskReadOutcome::Overloaded)
            }
        }
    }

    /// Lookup without incrementing `hits` so callers can record hits strictly after cryptographic
    /// envelope verification succeeds (and invalidate tampered/revoked entries).
    pub async fn get_async_uncounted(
        self: &Arc<Self>,
        key: &str,
        now_ms: i64,
    ) -> Option<CachedResponse> {
        if let Some(hit) = self.get_ram_uncounted(key, now_ms) {
            return Some(hit);
        }
        self.disk_entry_size(key)?;
        match self.load_disk_uncounted(key, now_ms).await {
            DiskReadOutcome::Hit(entry) => Some(*entry),
            DiskReadOutcome::Miss | DiskReadOutcome::Overloaded => None,
        }
    }

    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Immediately evict an invalid/revoked/tampered cache entry from both RAM and disk.
    pub fn invalidate(&self, key: &str) {
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        let unlink_path = {
            let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            disk.record_invalidation(key);
            let p = disk.remove_key_unconditional(key);
            self.disk_used_bytes
                .store(disk.used_bytes, Ordering::Relaxed);
            p
        };
        if let Some(p) = unlink_path {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = fs::remove_file(p);
                });
            } else {
                let _ = fs::remove_file(p);
            }
        }
    }

    /// Promote a freshly verified entry into the hot RAM LRU (e.g. after verifying a disk hit).
    pub fn promote_verified_ram(&self, key: &str, entry: CachedResponse) {
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_owned(), entry);
    }

    pub fn put(&self, key: &str, entry: CachedResponse) {
        let persist_to_disk = entry.immutable
            || entry
                .envelope
                .expires_ms
                .saturating_sub(entry.envelope.issued_ms)
                >= 30_000;
        if persist_to_disk {
            let gen_guard = DiskWriteGenGuard::acquire(&self.disk);
            let _ = self.write_disk_entry_off_lock(key, &entry, gen_guard);
        }
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_owned(), entry);
    }

    /// Async-friendly cache insert: updates hot RAM immediately and offloads disk persistence
    /// to `spawn_blocking` outside `self.disk.lock()` so Tokio request workers never stall.
    /// Acquires `disk_write_sem` and registers `op_gen` in `DiskLru::in_flight_gens` BEFORE
    /// publishing into RAM so any `invalidate(key)` arriving after RAM visibility always gets
    /// `floor > op_gen` AND prevents `min_valid_gen` compaction from pruning `floor`.
    pub fn put_async(self: &Arc<Self>, key: &str, entry: CachedResponse) {
        let persist_to_disk = entry.immutable
            || entry
                .envelope
                .expires_ms
                .saturating_sub(entry.envelope.issued_ms)
                >= 30_000;
        let disk_job = if persist_to_disk {
            // Bound background disk write concurrency so cache-miss bursts cannot exhaust the
            // Tokio blocking pool; RAM cache already serves hits if disk persistence sheds load.
            self.disk_write_sem
                .clone()
                .try_acquire_owned()
                .ok()
                .map(|permit| (permit, DiskWriteGenGuard::acquire(&self.disk)))
        } else {
            None
        };
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_owned(), entry.clone());
        if let Some((permit, gen_guard)) = disk_job {
            let cache_bg = self.clone();
            let key_bg = key.to_owned();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _ = cache_bg.write_disk_entry_off_lock(&key_bg, &entry, gen_guard);
            });
        }
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_bytes_served(&self, bytes: u64) {
        self.bytes_served.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Enter singleflight coalescing for `key`. If another task is already fetching `key`, returns
    /// `Follower` (no duplicate upstream origin request!); otherwise returns `Leader`.
    pub fn enter_singleflight(self: &Arc<Self>, key: &str) -> SingleflightSlot {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(key) {
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            return SingleflightSlot::Follower(existing.subscribe());
        }
        if map.len() >= MAX_SINGLEFLIGHT_KEYS {
            return SingleflightSlot::Overloaded;
        }
        let (tx, _) = broadcast::channel(4);
        map.insert(key.to_owned(), tx.clone());
        SingleflightSlot::Leader(SingleflightLeader {
            cache: self.clone(),
            key: key.to_owned(),
            tx,
            completed: false,
        })
    }

    /// Enter singleflight coalescing while acquiring leader admission (`acquire_leader`) ONLY when
    /// no active leader exists for `key` and BEFORE publishing the new leader slot. This ensures
    /// coalesced followers never consume miss quotas and saturated IPs cannot claim Leader only to
    /// fail honest coalesced followers.
    pub fn enter_singleflight_with<T, E, F>(
        self: &Arc<Self>,
        key: &str,
        acquire_leader: F,
    ) -> std::result::Result<SingleflightSlotWith<T>, E>
    where
        F: FnOnce() -> std::result::Result<T, E>,
    {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(key) {
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            return Ok(SingleflightSlotWith::Follower(existing.subscribe()));
        }
        if map.len() >= MAX_SINGLEFLIGHT_KEYS {
            return Ok(SingleflightSlotWith::Overloaded);
        }
        let permit = acquire_leader()?;
        let (tx, _) = broadcast::channel(4);
        map.insert(key.to_owned(), tx.clone());
        Ok(SingleflightSlotWith::Leader(
            SingleflightLeader {
                cache: self.clone(),
                key: key.to_owned(),
                tx,
                completed: false,
            },
            permit,
        ))
    }

    /// Dynamically adjust the on-disk LRU byte cap (for example when a verified edge policy
    /// lowers `max_cache_fraction_pct`), evicting oldest entries above the new ceiling.
    pub fn set_disk_max_bytes(&self, new_max_bytes: u64) {
        let to_unlink = {
            let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            disk.max_bytes = new_max_bytes;
            let paths = disk.evict_to_fit_paths(0);
            self.disk_used_bytes
                .store(disk.used_bytes, Ordering::Relaxed);
            self.disk_max_bytes.store(new_max_bytes, Ordering::Relaxed);
            paths
        };
        if !to_unlink.is_empty() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    for p in to_unlink {
                        let _ = fs::remove_file(p);
                    }
                });
            } else {
                for p in to_unlink {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }

    pub fn stats(&self) -> EdgeCacheStats {
        let ram = self.ram.lock().unwrap_or_else(|e| e.into_inner());
        EdgeCacheStats {
            ram_used_bytes: ram.used_bytes,
            ram_max_bytes: ram.max_bytes,
            disk_used_bytes: self.disk_used_bytes.load(Ordering::Relaxed),
            disk_max_bytes: self.disk_max_bytes.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            bytes_served: self.bytes_served.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn mk_entry(key_hex: &str, body: &[u8], expires_ms: i64, immutable: bool) -> CachedResponse {
        let signing = SigningKey::from_bytes(&[3u8; 32]);
        let env = EdgeEnvelope::sign(
            "solana-rpc",
            key_hex,
            200,
            100,
            1_000,
            expires_ms,
            body,
            "w1",
            &signing,
        );
        CachedResponse {
            status: 200,
            content_type: "application/json".into(),
            body: Bytes::copy_from_slice(body),
            envelope: env,
            immutable,
            verified_epoch: 1,
            jsonrpc_id_span: None,
        }
    }

    #[test]
    fn disk_and_ram_lru_enforce_budgets_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        // Each PQ-signed 400B entry is ~11.2 KiB (including ML-DSA-65 envelope metadata), so
        // 28 KiB RAM / 28 KiB disk comfortably holds 2 entries and evicts the oldest on the 3rd.
        let cache = EdgeCache::open(dir.path(), 28 * 1024, 28 * 1024).unwrap();
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        let k3 = "33".repeat(32);

        cache.put(&k1, mk_entry(&k1, &[b'a'; 400], 50_000, true));
        cache.put(&k2, mk_entry(&k2, &[b'b'; 400], 50_000, true));
        assert!(cache.get(&k1, 2_000).is_some());
        assert!(cache.get(&k2, 2_000).is_some());

        // Inserting k3 forces disk + RAM eviction of oldest entry so used stays <= max_bytes
        cache.put(&k3, mk_entry(&k3, &[b'c'; 400], 50_000, true));
        let st = cache.stats();
        assert!(st.disk_used_bytes > 0 && st.disk_used_bytes <= st.disk_max_bytes);
        assert!(st.ram_used_bytes > 0 && st.ram_used_bytes <= st.ram_max_bytes);

        // Expired entries return None
        assert!(cache.get(&k3, 60_000).is_none());
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses() {
        let dir = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(dir.path(), 64 * 1024, 64 * 1024).unwrap();
        let key = "aa".repeat(32);

        let leader = match cache.enter_singleflight(&key) {
            SingleflightSlot::Leader(l) => l,
            SingleflightSlot::Follower(_) | SingleflightSlot::Overloaded => {
                panic!("first caller must be leader")
            }
        };
        let mut follower_rx = match cache.enter_singleflight(&key) {
            SingleflightSlot::Follower(rx) => rx,
            SingleflightSlot::Leader(_) | SingleflightSlot::Overloaded => {
                panic!("second caller must be follower")
            }
        };

        let entry = mk_entry(&key, b"coalesced-body", 99_999, false);
        leader.finish(Ok(entry.clone()));
        let got = follower_rx.recv().await.unwrap().unwrap();
        assert_eq!(got.body, Bytes::from_static(b"coalesced-body"));
        assert_eq!(cache.stats().coalesced, 1);
    }

    #[tokio::test]
    async fn singleflight_returns_overloaded_when_saturated() {
        let dir = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(dir.path(), 64 * 1024, 64 * 1024).unwrap();
        let mut leaders = Vec::with_capacity(MAX_SINGLEFLIGHT_KEYS);
        for i in 0..MAX_SINGLEFLIGHT_KEYS {
            let key = format!("{i:064x}");
            match cache.enter_singleflight(&key) {
                SingleflightSlot::Leader(l) => leaders.push(l),
                _ => panic!("expected leader for slot {i}"),
            }
        }
        // Once saturated, a new distinct key MUST shed load via Overloaded rather than spawning
        // an untracked origin call.
        assert!(matches!(
            cache.enter_singleflight(&"ff".repeat(32)),
            SingleflightSlot::Overloaded
        ));
        // Dropping one leader frees a slot cleanly
        leaders.pop();
        assert!(matches!(
            cache.enter_singleflight(&"ff".repeat(32)),
            SingleflightSlot::Leader(_)
        ));
    }

    #[test]
    fn corrupt_disk_cache_entry_is_unlinked_and_stats_stays_lock_free() {
        let dir = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(dir.path(), 64, 64 * 1024).unwrap();
        let key = "cc".repeat(32);
        // Body exceeds RAM budget (64B) so it persists to disk and is evicted from RAM
        cache.put(&key, mk_entry(&key, &[b'z'; 256], 50_000, true));
        let st_before = cache.stats();
        assert!(st_before.disk_used_bytes > 0);
        // Corrupt the on-disk generation-suffixed file (`{key}.{gen}.entry`)
        let shard_dir = dir.path().join(&key[..2]);
        let disk_path = std::fs::read_dir(&shard_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&key) && n.ends_with(".entry"))
            })
            .expect("expected generation-suffixed .entry file on disk");
        assert!(disk_path.exists());
        std::fs::write(&disk_path, b"corrupt-truncated-bytes").unwrap();
        // Reading must return None AND clean up the corrupt disk file & accounting
        assert!(cache.get(&key, 2_000).is_none());
        assert!(!disk_path.exists());
        assert_eq!(cache.stats().disk_used_bytes, 0);
    }

    #[test]
    fn disk_lru_prepare_write_preserves_existing_entries_when_inflight_exceeds_budget() {
        let dir = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(dir.path(), 64 * 1024, 24 * 1024).unwrap();
        let k1 = "11".repeat(32);
        cache.put(&k1, mk_entry(&k1, &[b'a'; 400], 50_000, true));
        let before_bytes = cache.stats().disk_used_bytes;
        assert!(before_bytes > 0);
        // Simulate in-flight writers nearly saturating disk_max_bytes; a rejected prepare_write
        // must NOT evict the already-cached entry `k1`.
        {
            let mut disk = cache.disk.lock().unwrap();
            disk.in_flight_bytes = disk.max_bytes.saturating_sub(1024);
            let res = disk.prepare_write(&"22".repeat(32), 4096, 999).unwrap();
            assert!(res.is_none());
            disk.in_flight_bytes = 0;
        }
        assert!(cache.get(&k1, 2_000).is_some());
        assert_eq!(cache.stats().disk_used_bytes, before_bytes);
    }

    #[tokio::test]
    async fn disk_lru_queued_put_async_cannot_resurrect_across_invalidation_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(dir.path(), 64 * 1024, 512 * 1024).unwrap();
        let k_bad = "aa".repeat(32);
        let k_other = "bb".repeat(32);

        // 1. Simulate a queued `put_async` write for `k_bad` (gen_a) BEFORE it enters
        //    `prepare_write`: `DiskWriteGenGuard::acquire` MUST register `gen_a` in
        //    `in_flight_gens` immediately.
        let gen_a_guard = DiskWriteGenGuard::acquire(&cache.disk);
        let gen_a = gen_a_guard.op_gen;
        assert!(cache.disk.lock().unwrap().in_flight_gens.contains(&gen_a));

        // 2. `invalidate(k_bad)` allocates `floor = gen_a + 1` in `min_valid_gen`.
        cache.invalidate(&k_bad);

        // 3. A faster concurrent write for `k_other` (`gen_b > floor`) enters `prepare_write`.
        let mut gen_b_guard = DiskWriteGenGuard::acquire(&cache.disk);
        let gen_b = gen_b_guard.op_gen;
        assert!(gen_b > gen_a + 1);
        {
            let mut disk = cache.disk.lock().unwrap();
            let prep = disk.prepare_write(&k_other, 1024, gen_b).unwrap();
            assert!(prep.is_some());
            assert_eq!(disk.in_flight_gens.first().copied(), Some(gen_a));
        }

        // 4. 4096 other invalidations trigger `min_valid_gen` compaction while `gen_b` is in
        //    `prepare_write` and `gen_a` has NOT yet entered `prepare_write`. Because `gen_a` is
        //    already tracked in `in_flight_gens`, `k_bad`'s floor MUST NOT be pruned away.
        for i in 1u64..=4096 {
            let other_key = format!("{i:064x}");
            cache.invalidate(&other_key);
        }

        // Release `gen_b` cleanly.
        {
            let mut disk = cache.disk.lock().unwrap();
            disk.abort_write(gen_b, 1024);
            gen_b_guard.disarm();
        }
        drop(gen_b_guard);

        // 5. Delayed queued write `gen_a` for `k_bad` finally runs `write_disk_entry_off_lock`:
        //    MUST be rejected and MUST NOT resurrect `k_bad` on disk.
        let bad_entry = mk_entry(&k_bad, b"revoked-payload", 99_999, true);
        cache
            .write_disk_entry_off_lock(&k_bad, &bad_entry, gen_a_guard)
            .unwrap();
        assert!(
            cache.get(&k_bad, 2_000).is_none(),
            "queued put_async write must NEVER resurrect invalidated key after min_valid_gen pruning"
        );
        {
            let disk = cache.disk.lock().unwrap();
            assert!(!disk.contains(&k_bad));
            assert!(
                disk.in_flight_gens.is_empty(),
                "completed/rejected write must release its op_gen from in_flight_gens"
            );
        }

        // 6. Dropped/cancelled `DiskWriteGenGuard` releases `op_gen` via RAII Drop.
        let cancelled_guard = DiskWriteGenGuard::acquire(&cache.disk);
        let cancelled_gen = cancelled_guard.op_gen;
        assert!(cache
            .disk
            .lock()
            .unwrap()
            .in_flight_gens
            .contains(&cancelled_gen));
        drop(cancelled_guard);
        assert!(cache.disk.lock().unwrap().in_flight_gens.is_empty());

        // 7. End-to-end `put_async` allocates `op_gen` BEFORE RAM publication so an immediate
        //    `invalidate` after RAM visibility always wins over the background disk write.
        let k_race = "cc".repeat(32);
        let race_entry = mk_entry(&k_race, b"race-payload", 99_999, true);
        cache.put_async(&k_race, race_entry);
        cache.invalidate(&k_race);
        // Drain all background disk write slots to ensure spawned task has completed.
        let _drain_permits = cache
            .disk_write_sem
            .acquire_many(MAX_CONCURRENT_DISK_WRITES as u32)
            .await
            .unwrap();
        assert!(cache.get_async(&k_race, 2_000).await.is_none());
        assert!(!cache.disk.lock().unwrap().contains(&k_race));
        assert!(cache.disk.lock().unwrap().in_flight_gens.is_empty());
    }

    #[test]
    fn set_disk_max_bytes_shrinks_and_evicts_oldest_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(dir.path(), 64 * 1024, 64 * 1024).unwrap();
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        cache.put(&k1, mk_entry(&k1, &[b'a'; 400], 50_000, true));
        cache.put(&k2, mk_entry(&k2, &[b'b'; 400], 50_000, true));
        let before = cache.stats();
        assert!(before.disk_used_bytes > 16 * 1024);

        // Shrink cap to fit only 1 entry (~12 KiB per PQ-signed entry)
        cache.set_disk_max_bytes(14 * 1024);
        let after = cache.stats();
        assert_eq!(after.disk_max_bytes, 14 * 1024);
        assert!(after.disk_used_bytes <= 14 * 1024);
        assert!(!cache.disk.lock().unwrap().contains(&k1));
        assert!(cache.disk.lock().unwrap().contains(&k2));
    }
}
