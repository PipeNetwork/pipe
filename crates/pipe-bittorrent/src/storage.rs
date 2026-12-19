//! Piece/file disk storage, startup integrity verification, BEP-52 block-level Merkle
//! proof answering, and selective file download support.

use crate::error::{BtError, Result};
use crate::merkle::{
    build_piece_block_hashes, build_upper_merkle_levels, merkle_uncles, merkle_uncles_from_upper,
    subtree_zero_hash, verify_piece_bytes, verify_piece_leaves, BLOCK_SIZE,
};
use crate::pack::{glob_match_pattern, valid_relative_path, PieceInfo, TorrentMeta};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

const FAST_RESUME_FILE: &str = ".pipe-bt-resume.json";
const MAX_FAST_RESUME_BYTES: usize = 8 * 1024 * 1024;
const MAX_LEAF_CACHE_PIECES: usize = 64;
const MAX_CACHED_WRITE_FDS: usize = 16;
const MAX_GLOBAL_CACHED_READ_FDS: usize = 64;
const MAX_SERVED_BLOCK_BYTES: u32 = 32 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "ios"
))]
const OS_O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const OS_O_NOFOLLOW: i32 = 0o0100000;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const OS_O_NOFOLLOW: i32 = 0o0400000;

pub(crate) fn apply_nofollow(opts: &mut OpenOptions) {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(OS_O_NOFOLLOW);
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        )
    )))]
    let _ = opts;
}

pub(crate) fn open_read_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow(&mut opts);
    opts.open(path)
}

/// Open a local regular file with `O_NOFOLLOW`, verify via `fstat` that it is a regular file
/// within `max_bytes`, and perform a bounded read so symlink swaps, FIFOs, or huge files cannot
/// bypass size limits or stall the process.
pub(crate) fn read_regular_file_bounded_nofollow(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let md_link = fs::symlink_metadata(path)?;
    if md_link.file_type().is_symlink() || !md_link.is_file() {
        return Err(BtError::InvalidPath(format!(
            "refusing symlinked or non-regular local {label}"
        )));
    }
    let f = open_read_nofollow(path)?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(BtError::InvalidPath(format!(
            "refusing non-regular local {label}"
        )));
    }
    if md.len() > max_bytes as u64 {
        return Err(BtError::Other(format!(
            "local {label} exceeds {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::with_capacity((md.len() as usize).min(max_bytes));
    let mut limited = f.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(BtError::Other(format!(
            "local {label} exceeds {max_bytes} byte limit"
        )));
    }
    Ok(out)
}

pub(crate) fn open_rw_create_nofollow(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).read(true).truncate(false);
    apply_nofollow(&mut opts);
    opts.open(path)
}

/// Create a fresh zero-byte file at `path` without ever truncating a pre-existing (potentially
/// hardlinked) non-empty inode in place: if `path` is already a regular, non-symlink zero-byte
/// file, leave it untouched so its `mtime` (and `.pipe-bt-resume.json` fast-resume validity) is
/// preserved across restarts; otherwise unlink any existing non-directory entry first and create
/// the new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`).
pub(crate) fn create_empty_file_unlinked_nofollow(path: &Path) -> io::Result<()> {
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "target path for zero-byte file is a directory",
            ));
        }
        if !md.file_type().is_symlink() && md.is_file() && md.len() == 0 {
            return Ok(());
        }
        fs::remove_file(path)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    apply_nofollow(&mut opts);
    let _f = opts.open(path)?;
    Ok(())
}

/// Bounded LRU cache of symlink-verified `Arc<fs::File>` handles keyed by full path so
/// high-throughput workers reuse `pread`/`pwrite` descriptors without accumulating unbounded
/// open FDs across swarms (`EMFILE`).
#[derive(Debug)]
struct ReadFdCache {
    max_fds: usize,
    tick: u64,
    /// Monotonic invalidation epoch bumped on every `evict_path`, `evict_prefix`, `clear`, or
    /// `drain_all` so a reader that opened an old pre-COW inode before rename can never insert
    /// that stale descriptor into the cache after `cow_break_hardlink_or_readonly` invalidates it.
    epoch: u64,
    handles: HashMap<PathBuf, (u64, Arc<fs::File>)>,
}

impl ReadFdCache {
    fn with_capacity(max_fds: usize) -> Self {
        Self {
            max_fds: max_fds.max(1),
            tick: 0,
            epoch: 0,
            handles: HashMap::new(),
        }
    }

    fn get(&mut self, full_path: &Path) -> Option<Arc<fs::File>> {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        let entry = self.handles.get_mut(full_path)?;
        entry.0 = t;
        Some(Arc::clone(&entry.1))
    }

    fn get_with_epoch(&mut self, full_path: &Path) -> (Option<Arc<fs::File>>, u64) {
        let ep = self.epoch;
        (self.get(full_path), ep)
    }

    fn insert(&mut self, full_path: PathBuf, file: Arc<fs::File>) -> Option<Arc<fs::File>> {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        let mut evicted = None;
        if self.handles.len() >= self.max_fds && !self.handles.contains_key(&full_path) {
            if let Some(oldest) = self
                .handles
                .iter()
                .min_by_key(|(_, (last_used, _))| *last_used)
                .map(|(k, _)| k.clone())
            {
                evicted = self.handles.remove(&oldest).map(|(_, f)| f);
            }
        }
        self.handles.insert(full_path, (t, file));
        evicted
    }

    fn insert_if_epoch(
        &mut self,
        full_path: PathBuf,
        file: Arc<fs::File>,
        expected_epoch: u64,
    ) -> Option<Arc<fs::File>> {
        if self.epoch != expected_epoch {
            return None;
        }
        self.insert(full_path, file)
    }

    fn drain_all(&mut self) -> Vec<Arc<fs::File>> {
        self.epoch = self.epoch.wrapping_add(1);
        self.handles.drain().map(|(_, (_, f))| f).collect()
    }

    fn snapshot_entries(&self) -> Vec<(PathBuf, Arc<fs::File>)> {
        self.handles
            .iter()
            .map(|(p, (_, f))| (p.clone(), Arc::clone(f)))
            .collect()
    }

    fn clear(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.handles.clear();
    }

    fn evict_prefix(&mut self, root_dir: &Path) {
        self.epoch = self.epoch.wrapping_add(1);
        self.handles.retain(|k, _| !k.starts_with(root_dir));
    }

    fn evict_path(&mut self, full_path: &Path) {
        self.epoch = self.epoch.wrapping_add(1);
        self.handles.remove(full_path);
    }
}

fn global_read_fd_cache() -> Arc<StdMutex<ReadFdCache>> {
    static CACHE: std::sync::OnceLock<Arc<StdMutex<ReadFdCache>>> = std::sync::OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        Arc::new(StdMutex::new(ReadFdCache::with_capacity(
            MAX_GLOBAL_CACHED_READ_FDS,
        )))
    }))
}

/// Forget the `(size, mtime)` fast-resume snapshot of the archive stored under `root_dir`, so the
/// next [`TorrentStorage::verify_existing_fast_or_full`] hashes every piece again. Damage that
/// left size and mtime alone (bit rot, a bad sector) is only found that way.
pub fn discard_fast_resume(root_dir: &Path) -> std::io::Result<()> {
    match fs::remove_file(root_dir.join(FAST_RESUME_FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Immediately evict all cached read file descriptors under `root_dir` from the global FD cache.
/// Called during archive eviction after draining in-flight storage workers so unlinked multi-GB
/// weight inodes are never kept open on disk.
pub fn evict_read_fd_cache_prefix(root_dir: &Path) {
    global_read_fd_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .evict_prefix(root_dir);
}

fn read_exact_at_file(file: &fs::File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut buf = buf;
        let mut offset = offset;
        while !buf.is_empty() {
            let n = file.seek_read(buf, offset)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            buf = &mut buf[n..];
            offset += n as u64;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buf)
    }
}

/// Deferred disk-read job for a single BitTorrent block so async upload handlers execute
/// symlink-verified cached `pread` I/O in `spawn_blocking` outside `storage.lock()`.
#[derive(Clone, Debug)]
pub struct BlockReadJob {
    root_dir: PathBuf,
    length: usize,
    slices: Vec<(String, u64, usize, usize)>,
    fd_cache: Arc<StdMutex<ReadFdCache>>,
    revoked: Arc<AtomicBool>,
}

impl BlockReadJob {
    pub fn length(&self) -> usize {
        self.length
    }

    /// Read this block directly into `out` (which must have length `self.length()`), zero-filling
    /// any trailing BEP-47 padding bytes and reusing symlink-verified read file descriptors.
    pub fn execute_into(self, out: &mut [u8]) -> Result<()> {
        debug_assert_eq!(out.len(), self.length);
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let mut written_end = 0usize;
        for (rel_path, seek_offset, dst_start, dst_end) in self.slices {
            if self.revoked.load(Ordering::Acquire) {
                return Err(BtError::Protocol("storage revoked".into()));
            }
            if dst_start > written_end {
                out[written_end..dst_start].fill(0);
            }
            let full_key = self.root_dir.join(&rel_path);
            let (cached, fd_epoch) = self
                .fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_with_epoch(&full_key);
            let file = match cached {
                Some(f) => f,
                None => {
                    let target = TorrentStorage::resolve_safe_file_path(&self.root_dir, &rel_path)?;
                    let f = open_read_nofollow(&target)?;
                    TorrentStorage::verify_opened_not_symlink(&target, &f)?;
                    let arc = Arc::new(f);
                    let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
                    if !self.revoked.load(Ordering::Acquire) {
                        cache.insert_if_epoch(full_key, Arc::clone(&arc), fd_epoch);
                    }
                    arc
                }
            };
            read_exact_at_file(&file, &mut out[dst_start..dst_end], seek_offset)?;
            written_end = written_end.max(dst_end);
        }
        if written_end < out.len() {
            out[written_end..].fill(0);
        }
        Ok(())
    }

    /// Perform symlink-verified cached `pread` reads for this block into a freshly allocated buffer.
    pub fn execute(self) -> Result<Vec<u8>> {
        let mut out = vec![0u8; self.length];
        self.execute_into(&mut out)?;
        Ok(out)
    }
}

fn write_all_at_file(file: &fs::File, buf: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut buf = buf;
        let mut offset = offset;
        while !buf.is_empty() {
            let n = file.seek_write(buf, offset)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            buf = &buf[n..];
            offset += n as u64;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(buf)
    }
}

/// Deferred piece cryptographic verification + disk write job so P2P & WebSeed downloaders run
/// 4–16 MiB SHA-256 Merkle hashing and symlink-verified cached `pwrite` disk writes in
/// `spawn_blocking` outside `storage.lock()`.
#[derive(Clone, Debug)]
pub struct PieceWriteJob {
    root_dir: PathBuf,
    piece_idx: u32,
    piece_length: u64,
    is_v2: bool,
    piece: PieceInfo,
    slices: Vec<(String, u64, u64, u32, u32)>,
    write_fd_cache: Arc<StdMutex<ReadFdCache>>,
    dirty_write_paths: Arc<StdMutex<HashSet<String>>>,
    cow_lock: Arc<StdMutex<()>>,
    revoked: Arc<AtomicBool>,
}

/// Deferred off-lock fast-resume persistence job so `sync_data()`, file fingerprinting, and
/// atomic `.pipe-bt-resume.json` persistence run in `spawn_blocking` outside `storage.lock()`,
/// without swallowing `sync_data()` errors prior to writing fast-resume metadata.
pub struct FastResumeSaveJob {
    pub(crate) root_dir: PathBuf,
    infohash_v2: Option<String>,
    infohash_v1: Option<String>,
    piece_count: usize,
    bitfield_hex: String,
    file_paths: Vec<String>,
    dirty_fds: Vec<(PathBuf, Arc<fs::File>)>,
    write_fd_cache: Arc<StdMutex<ReadFdCache>>,
    dirty_write_paths: Arc<StdMutex<HashSet<String>>>,
    resume_save_lock: Arc<StdMutex<u64>>,
    save_gen: u64,
    latest_save_gen: Arc<AtomicU64>,
    drain_write_fds_on_success: bool,
    expected_fingerprints: Option<Vec<FileFingerprint>>,
    revoked: Arc<AtomicBool>,
}

fn collect_file_fingerprints(
    root_dir: &Path,
    file_paths: &[String],
) -> Option<Vec<FileFingerprint>> {
    let mut out = Vec::with_capacity(file_paths.len());
    for rel in file_paths {
        // Reject any intermediate or leaf symlink immediately so fast-resume can never be
        // bypassed by substituting a symlink with matching size & mtime.
        let target = TorrentStorage::resolve_safe_file_path(root_dir, rel).ok()?;
        let md = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if md.file_type().is_symlink() || !md.is_file() {
            return None;
        }
        let (mtime_secs, mtime_nanos) = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, Some(d.subsec_nanos())))
            .unwrap_or((0, Some(0)));
        out.push(FileFingerprint {
            path: rel.clone(),
            size: md.len(),
            mtime_secs,
            mtime_nanos,
        });
    }
    Some(out)
}

impl FastResumeSaveJob {
    pub fn execute(self) -> Result<()> {
        self.execute_checked().map(|_| ())
    }

    /// Execute the fast-resume save, returning `Ok(false)` without overwriting fast-resume if
    /// `expected_fingerprints` was set (e.g. after a scrub) and the on-disk files changed.
    pub fn execute_checked(self) -> Result<bool> {
        let mut last_gen = self
            .resume_save_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        // Never allow an older in-flight periodic save to clobber a newer persisted bitfield.
        if self.save_gen < *last_gen {
            return Ok(self.expected_fingerprints.is_none());
        }
        if let Some(ref expected) = self.expected_fingerprints {
            let current = collect_file_fingerprints(&self.root_dir, &self.file_paths);
            if current.as_deref() != Some(expected.as_slice()) {
                return Ok(false);
            }
        }
        let dirty_paths: Vec<String> = self
            .dirty_write_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        let sync_res = (|| -> Result<()> {
            let mut synced_paths: HashSet<PathBuf> = HashSet::new();
            // Flush every dirty cached write FD BEFORE writing `.pipe-bt-resume.json` so a crash or
            // writeback error (`EIO`/`ENOSPC`) can never persist a "complete" bitfield ahead of data.
            for (full_path, f) in &self.dirty_fds {
                f.sync_data()?;
                synced_paths.insert(full_path.clone());
            }
            let current_cached = self
                .write_fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot_entries();
            for (full_path, f) in current_cached {
                if synced_paths.insert(full_path) {
                    f.sync_data()?;
                }
            }
            // Also flush any dirty files whose write FD was evicted from the 16-FD LRU cache
            // while another worker still held a handle to it.
            for rel in &dirty_paths {
                let full_key = self.root_dir.join(rel);
                if synced_paths.contains(&full_key) {
                    continue;
                }
                let target = TorrentStorage::resolve_safe_file_path(&self.root_dir, rel)?;
                #[cfg(windows)]
                let f = {
                    let mut opts = OpenOptions::new();
                    opts.read(true).write(true);
                    apply_nofollow(&mut opts);
                    opts.open(&target)?
                };
                #[cfg(not(windows))]
                let f = open_read_nofollow(&target)?;
                TorrentStorage::verify_opened_not_symlink(&target, &f)?;
                f.sync_data()?;
                synced_paths.insert(full_key);
            }
            Ok(())
        })();
        if let Err(e) = sync_res {
            let mut guard = self
                .dirty_write_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.extend(dirty_paths);
            return Err(e);
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let files =
            collect_file_fingerprints(&self.root_dir, &self.file_paths).ok_or_else(|| {
                BtError::InvalidPath(
                    "refusing to write fast-resume snapshot over symlink or non-regular file"
                        .into(),
                )
            })?;
        if let Some(ref expected) = self.expected_fingerprints {
            if files != *expected {
                return Ok(false);
            }
        }
        let resume = FastResumeData {
            infohash_v2: self.infohash_v2,
            infohash_v1: self.infohash_v1,
            piece_count: self.piece_count,
            bitfield_hex: self.bitfield_hex,
            files,
        };
        let path = self.root_dir.join(FAST_RESUME_FILE);
        crate::config::write_private_file(&path, &serde_json::to_vec(&resume)?)?;
        *last_gen = self.save_gen;
        if self.drain_write_fds_on_success
            && self.save_gen == self.latest_save_gen.load(Ordering::Acquire)
        {
            // Release cached writable FDs only AFTER `sync_data()?` succeeded so long-running
            // seeders never leak write handles and never discard writeback errors before resume.
            let _ = self
                .write_fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain_all();
        }
        Ok(true)
    }
}

impl PieceWriteJob {
    /// Verify `data` cryptographically against BEP-52 SHA-256 (or opt-in v1 SHA-1) and write all
    /// covering file slices safely without symlinks, reusing verified writable file handles.
    pub fn verify_and_write(&self, data: &[u8]) -> Result<()> {
        self.verify_and_write_with_leaves(data, None)
    }

    /// Same as [`Self::verify_and_write`], optionally reusing already-computed 16 KiB BEP-52
    /// block SHA-256 hashes to fold the Merkle root directly without hashing the payload twice.
    pub fn verify_and_write_with_leaves(
        &self,
        data: &[u8],
        precomputed_leaves: Option<&[[u8; 32]]>,
    ) -> Result<()> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let verified = match (precomputed_leaves, self.piece.sha256) {
            (Some(leaves), Some(expected_sha256))
                if data.len() == self.piece.payload_length as usize
                    && leaves.len() == data.len().div_ceil(BLOCK_SIZE) =>
            {
                verify_piece_leaves(
                    leaves,
                    &expected_sha256,
                    self.piece_length,
                    self.piece.is_single_piece_file,
                )
            }
            _ => verify_piece_info_buffer(&self.piece, self.piece_length, data, self.is_v2),
        };
        if !verified {
            return Err(BtError::Integrity(format!(
                "piece {} failed cryptographic verification",
                self.piece_idx
            )));
        }
        for (rel_path, expected_file_len, file_offset, piece_offset, slice_len) in &self.slices {
            if self.revoked.load(Ordering::Acquire) {
                return Err(BtError::Protocol("storage revoked".into()));
            }
            let start = *piece_offset as usize;
            let end = start + *slice_len as usize;
            if end > data.len() {
                return Err(BtError::Protocol("piece slice out of bounds".into()));
            }
            let full_key = self.root_dir.join(rel_path);
            let cached = self
                .write_fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&full_key);
            let file = match cached {
                Some(f) => f,
                None => {
                    // Serialize write-FD cache misses + copy-on-write hardlink breaking per
                    // storage instance so concurrent workers repairing disjoint pieces of the
                    // same hardlinked/read-only file never race two COW renames and lose pieces.
                    let (arc, evicted) = {
                        let _cow_guard = self.cow_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let existing = self
                            .write_fd_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&full_key);
                        if let Some(existing) = existing {
                            (existing, None)
                        } else {
                            let target =
                                TorrentStorage::resolve_safe_file_path(&self.root_dir, rel_path)?;
                            if self.revoked.load(Ordering::Acquire) {
                                return Err(BtError::Protocol("storage revoked".into()));
                            }
                            if let Some(parent) = target.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            let f = open_rw_private_cow(&target, &full_key, *expected_file_len)?;
                            TorrentStorage::verify_opened_not_symlink(&target, &f)?;
                            if f.metadata()?.len() > *expected_file_len {
                                f.set_len(*expected_file_len)?;
                            }
                            let arc = Arc::new(f);
                            let evicted = {
                                let mut cache = self
                                    .write_fd_cache
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if !self.revoked.load(Ordering::Acquire) {
                                    cache.insert(full_key, Arc::clone(&arc))
                                } else {
                                    None
                                }
                            };
                            (arc, evicted)
                        }
                    };
                    if let Some(old_fd) = evicted {
                        old_fd.sync_data()?;
                    }
                    arc
                }
            };
            write_all_at_file(&file, &data[start..end], *file_offset)?;
            self.dirty_write_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(rel_path.clone());
        }
        Ok(())
    }
}

#[cfg(windows)]
fn windows_file_nlink(file: &fs::File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }
    extern "system" {
        fn GetFileInformationByHandle(
            file: *mut std::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
    }
    let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
    // SAFETY: `file` is a live Win32 file handle and `info` points to valid writable storage
    // matching Win32 `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if ok != 0 {
        Some(unsafe { info.assume_init().number_of_links })
    } else {
        None
    }
}

fn file_needs_cow(md: &fs::Metadata, opened: Option<&fs::File>) -> bool {
    if md.permissions().readonly() {
        return true;
    }
    #[cfg(unix)]
    {
        let _ = opened;
        use std::os::unix::fs::MetadataExt;
        if md.nlink() > 1 {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if let Some(f) = opened {
            // Fail safe: if we cannot query NTFS link count, break via COW rather than
            // risking in-place mutation of a cross-seeded hardlink.
            if windows_file_nlink(f).unwrap_or(2) > 1 {
                return true;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = opened;
    }
    false
}

/// Break a hardlink or read-only target via copy-on-write to a fresh private sibling file before
/// opening `O_RDWR`, so scrubbing or repairing a cross-seeded hardlink never truncates or mutates
/// the operator's external model cache (and never loops with `EACCES` on `0444` hardlinks).
fn cow_break_hardlink_or_readonly(target: &Path, full_key: &Path, max_len: u64) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        BtError::InvalidPath(format!("target file has no parent: {}", target.display()))
    })?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let nonce: u64 = rand::random();
    let tmp = parent.join(format!(".{name}.cow.{nonce:016x}.tmp"));
    let mut dst = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_nofollow(&mut opts);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&tmp)?
    };
    let copy_res = (|| -> io::Result<()> {
        let mut src = open_read_nofollow(target)?;
        let src_md = src.metadata()?;
        if !src_md.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot copy-on-write non-regular file",
            ));
        }
        let mut limited = io::Read::take(&mut src, max_len);
        io::copy(&mut limited, &mut dst)?;
        dst.sync_data()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(dst);
    // On Windows, `fs::rename` fails with `ERROR_ACCESS_DENIED` if the destination has
    // `FILE_ATTRIBUTE_READONLY`, so clear the read-only attribute before replacing the link.
    #[cfg(windows)]
    {
        if let Ok(md) = fs::symlink_metadata(target) {
            if !md.file_type().is_symlink() && md.permissions().readonly() {
                let mut perms = md.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(target, perms);
            }
        }
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    // Evict any cached read FD for the replaced inode so `BlockReadJob` and `LeafHashJob`
    // immediately observe the newly repaired private inode rather than serving stale bytes.
    {
        let read_cache = global_read_fd_cache();
        let mut guard = read_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.evict_path(full_key);
        guard.evict_path(target);
    }
    Ok(())
}

/// Best-effort contiguous disk extent preallocation without changing `st_size` (`FALLOC_FL_KEEP_SIZE`
/// on Linux, `F_PREALLOCATE` on macOS) so out-of-order multi-GB piece writes avoid extent
/// fragmentation on NVMe/ext4/XFS/APFS while preserving exact partial-download file lengths.
fn preallocate_file_extents(file: &fs::File, expected_len: u64) {
    if expected_len < 1024 * 1024 {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let Ok(len) = libc::off_t::try_from(expected_len) {
            // SAFETY: `file.as_raw_fd()` is a live open writable FD; `FALLOC_FL_KEEP_SIZE`
            // allocates extents without modifying file length and errors are ignored (best-effort).
            unsafe {
                let _ = libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE, 0, len);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        if let Ok(len) = libc::off_t::try_from(expected_len) {
            let mut store = libc::fstore_t {
                fst_flags: libc::F_ALLOCATECONTIG | libc::F_ALLOCATEALL,
                fst_posmode: libc::F_PEOFPOSMODE,
                fst_offset: 0,
                fst_length: len,
                fst_bytesalloc: 0,
            };
            // SAFETY: `file.as_raw_fd()` is a live open writable FD and `store` matches Darwin `fstore_t`.
            unsafe {
                if libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) == -1 {
                    store.fst_flags = libc::F_ALLOCATEALL;
                    let _ = libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store);
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (file, expected_len);
    }
}

fn open_rw_private_cow(target: &Path, full_key: &Path, expected_file_len: u64) -> Result<fs::File> {
    if let Ok(md) = fs::symlink_metadata(target) {
        if md.file_type().is_symlink() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlink write target {}",
                target.display()
            )));
        }
        if md.is_file() {
            #[cfg(windows)]
            let needs_cow = file_needs_cow(&md, None)
                || open_read_nofollow(target)
                    .ok()
                    .is_some_and(|rf| file_needs_cow(&md, Some(&rf)));
            #[cfg(not(windows))]
            let needs_cow = file_needs_cow(&md, None);
            if needs_cow {
                cow_break_hardlink_or_readonly(target, full_key, expected_file_len)?;
            }
        }
    }
    let f = open_rw_create_nofollow(target)?;
    // Re-check link count / permissions on the opened fd to close any TOCTOU window.
    let f_md = f.metadata()?;
    if file_needs_cow(&f_md, Some(&f)) {
        drop(f);
        cow_break_hardlink_or_readonly(target, full_key, expected_file_len)?;
        return Ok(open_rw_create_nofollow(target)?);
    }
    if f_md.len() == 0 && expected_file_len >= 1024 * 1024 {
        preallocate_file_extents(&f, expected_file_len);
    }
    Ok(f)
}

fn verify_piece_info_buffer(p: &PieceInfo, piece_length: u64, data: &[u8], is_v2: bool) -> bool {
    if data.len() != p.payload_length as usize {
        return false;
    }
    if let Some(expected_sha256) = p.sha256 {
        return verify_piece_bytes(data, &expected_sha256, piece_length, p.is_single_piece_file);
    }
    // SECURITY: Never fall back to legacy BEP-3 SHA-1 for v2 or hybrid torrents even if a piece
    // layer entry is missing.
    if is_v2 {
        return false;
    }
    if let Some(expected_sha1) = p.sha1 {
        let mut hasher = Sha1::new();
        hasher.update(data);
        if p.v1_zero_padded {
            let pad_len = piece_length as usize - data.len();
            let zeros = [0u8; 16 * 1024];
            let mut left = pad_len;
            while left > 0 {
                let n = left.min(zeros.len());
                hasher.update(&zeros[..n]);
                left -= n;
            }
        }
        let digest = hasher.finalize();
        return digest[..] == expected_sha1[..];
    }
    false
}

/// Deferred disk-I/O + SHA-256 leaf-hash computation job so callers can execute it in
/// `spawn_blocking` outside the `TorrentStorage` mutex.
#[derive(Clone, Debug)]
pub struct LeafHashJob {
    pub(crate) pieces_root: [u8; 32],
    pub(crate) global_piece: u32,
    pub(crate) local_piece: u32,
    pub(crate) local_start: usize,
    pub(crate) local_end: usize,
    pub(crate) length: u32,
    pub(crate) proof_layers: u32,
    pub(crate) blocks_per_piece: u32,
    pub(crate) is_single_piece_file: bool,
    pub(crate) payload_length: u32,
    pub(crate) piece_length: u64,
    pub(crate) expected_sha256: Option<[u8; 32]>,
    pub(crate) forget_epoch: u64,
    pub(crate) slice_files: Vec<(PathBuf, u64, u32, u32)>,
    read_fd_cache: Arc<StdMutex<ReadFdCache>>,
    pub(crate) revoked: Arc<AtomicBool>,
}

impl LeafHashJob {
    /// Read the piece payload from disk via cached symlink-verified FDs (honoring storage
    /// revocation), compute all 16 KiB leaf hashes, and verify them against the authoritative
    /// BEP-52 piece hash so disk corruption or stale reads can never poison `leaf_hash_cache`.
    pub fn compute_leaves(&self) -> Result<Vec<[u8; 32]>> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let mut raw = vec![0u8; self.payload_length as usize];
        for (target, file_offset, piece_offset, slice_len) in &self.slice_files {
            if self.revoked.load(Ordering::Acquire) {
                return Err(BtError::Protocol("storage revoked".into()));
            }
            let (cached, fd_epoch) = self
                .read_fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_with_epoch(target);
            let file = match cached {
                Some(f) => f,
                None => {
                    let f = open_read_nofollow(target)?;
                    TorrentStorage::verify_opened_not_symlink(target, &f)?;
                    let arc = Arc::new(f);
                    let mut cache = self.read_fd_cache.lock().unwrap_or_else(|e| e.into_inner());
                    if !self.revoked.load(Ordering::Acquire) {
                        cache.insert_if_epoch(target.clone(), Arc::clone(&arc), fd_epoch);
                    }
                    arc
                }
            };
            let start = *piece_offset as usize;
            let end = start + *slice_len as usize;
            if end > raw.len() {
                return Err(BtError::Protocol("piece slice out of bounds".into()));
            }
            read_exact_at_file(&file, &mut raw[start..end], *file_offset)?;
        }
        let pad_blocks = if self.is_single_piece_file {
            raw.len().div_ceil(BLOCK_SIZE).max(1).next_power_of_two()
        } else {
            self.blocks_per_piece as usize
        };
        let leaves = build_piece_block_hashes(&raw, pad_blocks);
        if let Some(expected) = self.expected_sha256 {
            let unpadded_leaves = raw.len().div_ceil(BLOCK_SIZE).max(1);
            if !verify_piece_leaves(
                &leaves[..unpadded_leaves],
                &expected,
                self.piece_length,
                self.is_single_piece_file,
            ) {
                return Err(BtError::Integrity(format!(
                    "piece {} on disk failed BEP-52 Merkle verification during hash_request",
                    self.global_piece
                )));
            }
        }
        Ok(leaves)
    }
}

/// Result of `TorrentStorage::prepare_hash_request`.
pub enum HashRequestWork {
    Ready(Vec<u8>),
    ComputePiece(LeafHashJob),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct FileFingerprint {
    path: String,
    size: u64,
    mtime_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mtime_nanos: Option<u32>,
}

impl FileFingerprint {
    fn matches(&self, current: &Self) -> bool {
        self.path == current.path
            && self.size == current.size
            && self.mtime_secs == current.mtime_secs
            && match (self.mtime_nanos, current.mtime_nanos) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FastResumeData {
    infohash_v2: Option<String>,
    #[serde(default)]
    infohash_v1: Option<String>,
    piece_count: usize,
    bitfield_hex: String,
    files: Vec<FileFingerprint>,
}

/// A full re-hash of the pieces an archive holds on disk, prepared under the storage lock by
/// [`TorrentStorage::prepare_scrub`] and run without it by [`ScrubJob::run`], so the swarm keeps
/// serving meanwhile. It opens its own read-only file handles and stops as soon as the storage
/// is revoked (the swarm was stopped or its archive removed).
pub struct ScrubJob {
    root_dir: PathBuf,
    file_paths: Vec<String>,
    pieces: Vec<PieceInfo>,
    piece_length: u64,
    is_v2: bool,
    fingerprints: Option<Vec<FileFingerprint>>,
    revoked: Arc<AtomicBool>,
}

/// What a [`ScrubJob`] found.
#[derive(Clone, Debug)]
pub struct ScrubOutcome {
    /// Pieces read and hashed.
    pub checked: usize,
    /// Pieces whose bytes on disk no longer match their hash (or could not be read).
    pub bad: Vec<u32>,
    /// Stopped early (cancelled, or the storage was revoked): `bad` is incomplete.
    pub cancelled: bool,
    /// File `(size, mtime)` when the scrub was prepared, to tell whether the files changed.
    fingerprints: Option<Vec<FileFingerprint>>,
    /// The revocation flag of the storage that was read, to tie the outcome to it.
    source: Arc<AtomicBool>,
}

impl ScrubOutcome {
    /// The storage this scrub read was closed since (its swarm stopped or restarted), so the
    /// outcome says nothing about what is open now.
    pub fn is_stale(&self) -> bool {
        self.source.load(Ordering::Acquire)
    }
}

/// Longest single sleep while a scrub waits for its read budget, so cancelling it is quick.
const SCRUB_SLEEP_SLICE: Duration = Duration::from_millis(250);

impl ScrubJob {
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    pub fn byte_count(&self) -> u64 {
        self.pieces
            .iter()
            .map(|p| u64::from(p.payload_length))
            .sum()
    }

    /// Read and hash every piece, at most `max_read_bps` bytes per second (0: no limit). Blocks:
    /// run it on a blocking thread. `progress` counts the pieces checked so far.
    pub fn run(
        &self,
        cancel: &AtomicBool,
        progress: &AtomicU64,
        max_read_bps: u64,
    ) -> ScrubOutcome {
        let started = Instant::now();
        let mut bytes_read = 0u64;
        let mut buf = Vec::new();
        let mut open_file: Option<(usize, fs::File)> = None;
        let mut bad = Vec::new();
        for (n, piece) in self.pieces.iter().enumerate() {
            if cancel.load(Ordering::Acquire) || self.revoked.load(Ordering::Acquire) {
                return self.outcome(n, bad, true);
            }
            let intact = self.read_piece(piece, &mut buf, &mut open_file).is_ok()
                && verify_piece_info_buffer(piece, self.piece_length, &buf, self.is_v2);
            if !intact {
                bad.push(piece.index);
            }
            bytes_read = bytes_read.saturating_add(u64::from(piece.payload_length));
            progress.store(n as u64 + 1, Ordering::Relaxed);
            if max_read_bps > 0 {
                let due = Duration::from_secs_f64(bytes_read as f64 / max_read_bps as f64);
                loop {
                    let elapsed = started.elapsed();
                    if due <= elapsed
                        || cancel.load(Ordering::Acquire)
                        || self.revoked.load(Ordering::Acquire)
                    {
                        break;
                    }
                    std::thread::sleep((due - elapsed).min(SCRUB_SLEEP_SLICE));
                }
            }
        }
        self.outcome(self.pieces.len(), bad, false)
    }

    fn outcome(&self, checked: usize, bad: Vec<u32>, cancelled: bool) -> ScrubOutcome {
        ScrubOutcome {
            checked,
            bad,
            cancelled,
            fingerprints: if cancelled {
                None
            } else {
                self.fingerprints.clone()
            },
            source: Arc::clone(&self.revoked),
        }
    }

    fn read_piece(
        &self,
        piece: &PieceInfo,
        buf: &mut Vec<u8>,
        open_file: &mut Option<(usize, fs::File)>,
    ) -> Result<()> {
        buf.clear();
        buf.resize(piece.payload_length as usize, 0);
        for &(file_idx, file_offset, piece_offset, slice_len) in &piece.slices {
            if open_file.as_ref().is_none_or(|(idx, _)| *idx != file_idx) {
                let rel = self
                    .file_paths
                    .get(file_idx)
                    .ok_or_else(|| BtError::Protocol("piece slice names no file".into()))?;
                let target = TorrentStorage::resolve_safe_file_path(&self.root_dir, rel)?;
                let f = open_read_nofollow(&target)?;
                TorrentStorage::verify_opened_not_symlink(&target, &f)?;
                *open_file = Some((file_idx, f));
            }
            let Some((_, f)) = open_file.as_mut() else {
                return Err(BtError::Protocol("scrub file handle missing".into()));
            };
            let start = piece_offset as usize;
            let end = start + slice_len as usize;
            if end > buf.len() {
                return Err(BtError::Protocol("piece slice out of bounds".into()));
            }
            f.seek(SeekFrom::Start(file_offset))?;
            f.read_exact(&mut buf[start..end])?;
        }
        Ok(())
    }
}

/// Upper Merkle levels of one file's piece layer, above the layer itself.
type PieceLayerUpperLevels = Vec<Vec<[u8; 32]>>;

/// Manages verified pieces and file layout on disk for a single torrent.
pub struct TorrentStorage {
    root_dir: PathBuf,
    meta: TorrentMeta,
    pieces: Vec<PieceInfo>,
    have: Vec<bool>,
    wanted: Vec<bool>,
    leaf_hash_cache: VecDeque<(u32, Vec<[u8; 32]>)>,
    /// Monotonic epoch bumped ONLY when a previously verified piece is forgotten (`have` transitions
    /// `true -> false` in `prepare_forget_damaged_pieces`), so normal writes of OTHER pieces during
    /// active downloads never spuriously invalidate in-flight BEP-52 `LeafHashJob` computations.
    forget_epoch: u64,
    /// Upper Merkle levels per `pieces_root`, built on first use, so BEP-52 `proof_layers > 0`
    /// uncle queries run in O(log N) under `storage.lock()`. Every file's are kept: a smaller
    /// cache could be made to miss on every request by cycling through more files than it
    /// holds, rebuilding a whole tree under the lock each time. A file's levels hold fewer
    /// hashes than twice its piece layer, which `meta` keeps anyway, so this at most triples
    /// the memory of the piece layers.
    piece_layer_tree_cache: HashMap<[u8; 32], PieceLayerUpperLevels>,
    read_fd_cache: Arc<StdMutex<ReadFdCache>>,
    write_fd_cache: Arc<StdMutex<ReadFdCache>>,
    dirty_write_paths: Arc<StdMutex<HashSet<String>>>,
    resume_save_lock: Arc<StdMutex<u64>>,
    resume_save_gen: Arc<AtomicU64>,
    cow_lock: Arc<StdMutex<()>>,
    revoked: Arc<AtomicBool>,
    read_only: bool,
}

impl Drop for TorrentStorage {
    fn drop(&mut self) {
        self.mark_revoked();
    }
}

impl TorrentStorage {
    /// Open or create storage at `root_dir` for `meta`.
    /// Rejects legacy SHA-1-only v1 torrents without BEP-52 SHA-256 Merkle roots by default
    /// unless `PIPE_BT_ALLOW_LEGACY_V1_SHA1=1` is set.
    /// If `include_globs` is non-empty, only files matching at least one glob are marked wanted.
    pub fn open(
        root_dir: impl AsRef<Path>,
        meta: TorrentMeta,
        include_globs: &[String],
    ) -> Result<Self> {
        Self::open_with_options(
            root_dir,
            meta,
            include_globs,
            crate::pack::allow_legacy_v1_sha1(),
        )
    }

    /// Open existing torrent storage strictly read-only (does not create directories or zero-byte
    /// files on disk). Used by `pipe bt proxy` and `pipe bt pull` to verify local daemon caches
    /// without mutating a running seeder daemon's weight directory.
    pub fn open_readonly(
        root_dir: impl AsRef<Path>,
        meta: TorrentMeta,
        include_globs: &[String],
    ) -> Result<Self> {
        Self::open_inner(
            root_dir,
            meta,
            include_globs,
            crate::pack::allow_legacy_v1_sha1(),
            false,
        )
    }

    /// Open or create storage at `root_dir` for `meta` with explicit control over legacy
    /// SHA-1-only v1 torrent acceptance.
    pub fn open_with_options(
        root_dir: impl AsRef<Path>,
        meta: TorrentMeta,
        include_globs: &[String],
        allow_v1_only_sha1: bool,
    ) -> Result<Self> {
        Self::open_inner(root_dir, meta, include_globs, allow_v1_only_sha1, true)
    }

    fn open_inner(
        root_dir: impl AsRef<Path>,
        meta: TorrentMeta,
        include_globs: &[String],
        allow_v1_only_sha1: bool,
        create_on_disk: bool,
    ) -> Result<Self> {
        if meta.infohash_v2.is_none() && !allow_v1_only_sha1 {
            return Err(BtError::Integrity(
                "refusing legacy SHA-1-only BitTorrent v1 torrent without BEP-52 SHA-256 Merkle roots (set PIPE_BT_ALLOW_LEGACY_V1_SHA1=1 to explicitly allow)".into(),
            ));
        }
        let root_dir = root_dir.as_ref().to_path_buf();
        if create_on_disk {
            fs::create_dir_all(&root_dir)?;
        } else if !fs::symlink_metadata(&root_dir)
            .is_ok_and(|md| !md.file_type().is_symlink() && md.is_dir())
        {
            return Err(BtError::InvalidPath(format!(
                "read-only storage directory does not exist: {}",
                root_dir.display()
            )));
        }
        for tf in &meta.files {
            if !valid_relative_path(&tf.path) {
                return Err(BtError::InvalidPath(format!(
                    "refusing unsafe torrent file path '{}'",
                    tf.path
                )));
            }
        }
        let pieces = meta.piece_table();
        let num_pieces = pieces.len();

        let wanted_files: Vec<bool> = if include_globs.is_empty() {
            vec![true; meta.files.len()]
        } else {
            // Patterns prefixed with `opt:` pull companion metadata files (e.g. `config.json`,
            // `README.md`) alongside required `--quant` weight matches, without letting a bogus
            // `--quant` silently succeed by matching only `README.md`.
            let required_globs: Vec<&str> = include_globs
                .iter()
                .filter(|g| !g.starts_with("opt:"))
                .map(String::as_str)
                .collect();
            let optional_globs: Vec<&str> = include_globs
                .iter()
                .filter_map(|g| g.strip_prefix("opt:"))
                .collect();
            let required_matched: Vec<bool> = meta
                .files
                .iter()
                .map(|f| {
                    required_globs
                        .iter()
                        .any(|g| glob_match_pattern(g, &f.path))
                })
                .collect();
            if !required_globs.is_empty() && !required_matched.iter().any(|&m| m) {
                return Err(BtError::InvalidTorrent(format!(
                    "no files in '{}' matched required pattern(s): {}",
                    meta.name,
                    required_globs.join(", ")
                )));
            }
            let matched: Vec<bool> = meta
                .files
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    required_matched[i]
                        || optional_globs
                            .iter()
                            .any(|g| glob_match_pattern(g, &f.path))
                })
                .collect();
            if !matched.iter().any(|&m| m) {
                return Err(BtError::InvalidTorrent(format!(
                    "no files in '{}' matched --include pattern(s): {}",
                    meta.name,
                    include_globs.join(", ")
                )));
            }
            matched
        };

        let mut wanted = vec![false; num_pieces];
        for (p_idx, p) in pieces.iter().enumerate() {
            if p.slices
                .iter()
                .any(|(file_idx, _, _, _)| wanted_files[*file_idx])
            {
                wanted[p_idx] = true;
            }
        }

        // Create any wanted zero-byte files up front (validating every component against symlinks).
        let storage = Self {
            root_dir,
            meta,
            pieces,
            have: vec![false; num_pieces],
            wanted,
            leaf_hash_cache: VecDeque::with_capacity(MAX_LEAF_CACHE_PIECES),
            forget_epoch: 0,
            piece_layer_tree_cache: HashMap::new(),
            read_fd_cache: global_read_fd_cache(),
            write_fd_cache: Arc::new(StdMutex::new(ReadFdCache::with_capacity(
                MAX_CACHED_WRITE_FDS,
            ))),
            dirty_write_paths: Arc::new(StdMutex::new(HashSet::new())),
            resume_save_lock: Arc::new(StdMutex::new(0)),
            resume_save_gen: Arc::new(AtomicU64::new(0)),
            cow_lock: Arc::new(StdMutex::new(())),
            revoked: Arc::new(AtomicBool::new(false)),
            read_only: !create_on_disk,
        };
        if create_on_disk {
            for (file_idx, tf) in storage.meta.files.iter().enumerate() {
                if tf.length == 0 && wanted_files[file_idx] {
                    let target = storage.file_path(&tf.path)?;
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    create_empty_file_unlinked_nofollow(&target)?;
                }
            }
        }

        Ok(storage)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Permanently mark this storage revoked (during eviction/unpin) and immediately drop cached
    /// read/write file descriptors so in-flight workers cannot re-insert FDs or recreate deleted
    /// archive files.
    pub fn mark_revoked(&self) {
        self.revoked.store(true, Ordering::Release);
        self.read_fd_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_prefix(&self.root_dir);
        self.write_fd_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn meta(&self) -> &TorrentMeta {
        &self.meta
    }

    pub fn pieces(&self) -> &[PieceInfo] {
        &self.pieces
    }

    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    pub fn have_piece(&self, index: u32) -> bool {
        self.have.get(index as usize).copied().unwrap_or(false)
    }

    pub fn is_wanted(&self, index: u32) -> bool {
        self.wanted.get(index as usize).copied().unwrap_or(false)
    }

    pub fn have_count(&self) -> usize {
        self.have.iter().filter(|&&h| h).count()
    }

    pub fn wanted_count(&self) -> usize {
        self.wanted.iter().filter(|&&w| w).count()
    }

    pub fn is_complete(&self) -> bool {
        self.wanted
            .iter()
            .zip(self.have.iter())
            .all(|(&w, &h)| !w || h)
    }

    pub fn bytes_verified(&self) -> u64 {
        self.pieces
            .iter()
            .zip(self.have.iter())
            .filter(|(_, &h)| h)
            .map(|(p, _)| p.payload_length as u64)
            .sum()
    }

    pub fn bytes_wanted(&self) -> u64 {
        self.pieces
            .iter()
            .zip(self.wanted.iter())
            .filter(|(_, &w)| w)
            .map(|(p, _)| p.payload_length as u64)
            .sum()
    }

    /// Encode our `have` bitfield in BitTorrent wire format (MSB first, trailing zero bits).
    pub fn bitfield_bytes(&self) -> Vec<u8> {
        let byte_len = self.have.len().div_ceil(8);
        let mut out = vec![0u8; byte_len];
        for (i, &has) in self.have.iter().enumerate() {
            if has {
                out[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        out
    }

    /// Fast-resume verification: loads the cached bitfield immediately if every file's
    /// `(size, mtime)` matches `.pipe-bt-resume.json`; otherwise falls back to full cryptographic
    /// verification and updates the fast-resume cache.
    pub fn verify_existing_fast_or_full(&mut self) -> Result<usize> {
        if let Some(count) = self.try_load_fast_resume() {
            return Ok(count);
        }
        let verified = self.verify_existing_on_disk()?;
        let _ = self.save_fast_resume();
        Ok(verified)
    }

    /// Non-mutating verification: loads the fast-resume cache if valid, else hashes wanted files
    /// on disk without creating or overwriting `.pipe-bt-resume.json`.
    pub fn verify_existing_readonly(&mut self) -> Result<usize> {
        if let Some(count) = self.try_load_fast_resume() {
            return Ok(count);
        }
        self.verify_existing_on_disk_inner(true)
    }

    /// Dynamically expand this storage's `wanted` bitfield to include all pieces covering
    /// `rel_path` (creating it safely if it is a zero-byte file). Returns `Ok(true)` if at least
    /// one missing piece became newly wanted.
    pub fn want_file(&mut self, rel_path: &str) -> Result<bool> {
        if self.read_only {
            return Err(BtError::Protocol("storage is read-only".into()));
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let matching: Vec<usize> = self
            .meta
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.path == rel_path)
            .map(|(idx, _)| idx)
            .collect();
        if matching.is_empty() {
            return Err(BtError::Other(format!(
                "file '{rel_path}' not in torrent '{}'",
                self.meta.name
            )));
        }
        for &file_idx in &matching {
            let tf = &self.meta.files[file_idx];
            if tf.length == 0 {
                let target = self.file_path(&tf.path)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                create_empty_file_unlinked_nofollow(&target)?;
            }
        }
        let mut needs_download = false;
        for (p_idx, p) in self.pieces.iter().enumerate() {
            if p.slices
                .iter()
                .any(|(file_idx, _, _, _)| matching.contains(file_idx))
            {
                self.wanted[p_idx] = true;
                if !self.have[p_idx] {
                    needs_download = true;
                }
            }
        }
        Ok(needs_download)
    }

    /// Returns `true` when every piece covering `rel_path` has been cryptographically verified
    /// (and, for a zero-byte file, the non-symlink empty file exists on disk).
    pub fn file_pieces_complete(&self, rel_path: &str) -> bool {
        let Some((file_idx, tf)) = self
            .meta
            .files
            .iter()
            .enumerate()
            .find(|(_, f)| f.path == rel_path)
        else {
            return false;
        };
        if tf.length == 0 {
            return self.file_path(&tf.path).ok().is_some_and(|p| {
                fs::symlink_metadata(p)
                    .is_ok_and(|md| !md.file_type().is_symlink() && md.is_file() && md.len() == 0)
            });
        }
        let mut saw_slice = false;
        for (p_idx, p) in self.pieces.iter().enumerate() {
            if p.slices.iter().any(|(fi, _, _, _)| *fi == file_idx) {
                saw_slice = true;
                if !self.have[p_idx] {
                    return false;
                }
            }
        }
        saw_slice
    }

    /// Prepare a full re-hash of every piece this storage holds (see [`ScrubJob`]).
    pub fn prepare_scrub(&self) -> Result<ScrubJob> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        Ok(ScrubJob {
            root_dir: self.root_dir.clone(),
            file_paths: self.meta.files.iter().map(|f| f.path.clone()).collect(),
            pieces: self
                .pieces
                .iter()
                .zip(&self.have)
                .filter(|(_, have)| **have)
                .map(|(p, _)| p.clone())
                .collect(),
            piece_length: self.meta.piece_length,
            is_v2: self.meta.infohash_v2.is_some(),
            fingerprints: self.current_file_fingerprints(),
            revoked: Arc::clone(&self.revoked),
        })
    }

    /// Clear damaged `have` bits under `storage.lock()` and return an optional off-lock
    /// [`FastResumeSaveJob`] whose `execute_checked()` verifies fingerprints and persists
    /// `.pipe-bt-resume.json` in `spawn_blocking` without stalling async workers.
    pub fn prepare_forget_damaged_pieces(
        &mut self,
        outcome: &ScrubOutcome,
    ) -> Result<Option<FastResumeSaveJob>> {
        if !Arc::ptr_eq(&outcome.source, &self.revoked) || outcome.is_stale() {
            return Err(BtError::Protocol(
                "the scrub read a different or closed storage".into(),
            ));
        }
        for &idx in &outcome.bad {
            if let Some(have) = self.have.get_mut(idx as usize) {
                if *have {
                    *have = false;
                    self.forget_epoch = self.forget_epoch.wrapping_add(1);
                }
            }
            self.leaf_hash_cache.retain(|(p, _)| *p != idx);
        }
        if outcome.cancelled || self.read_only {
            return Ok(None);
        }
        let Some(expected) = outcome.fingerprints.clone() else {
            return Ok(None);
        };
        let mut job = self.prepare_save_fast_resume()?;
        job.expected_fingerprints = Some(expected);
        Ok(Some(job))
    }

    /// Stop serving a single piece whose on-disk data failed hash verification (e.g. during
    /// a BEP-52 leaf-hash request). Verifies storage is not revoked and `forget_epoch` still
    /// matches `expected_forget_epoch` so stale jobs cannot forget a freshly repaired piece,
    /// clears `have[piece_idx]`, advances `forget_epoch`, evicts cached leaf hashes and cached
    /// read/write FDs for every slice file covering `piece_idx`, and returns `(was_have,
    /// fast_resume_save_job)` so the caller can persist the updated bitfield off-lock and
    /// immediately re-download the corrupted piece.
    pub fn forget_corrupted_piece(
        &mut self,
        piece_idx: u32,
        expected_forget_epoch: u64,
        save_fast_resume: bool,
    ) -> (bool, Option<FastResumeSaveJob>) {
        if self.revoked.load(Ordering::Acquire) || self.forget_epoch != expected_forget_epoch {
            return (false, None);
        }
        let mut was_have = false;
        if let Some(have) = self.have.get_mut(piece_idx as usize) {
            if *have {
                *have = false;
                self.forget_epoch = self.forget_epoch.wrapping_add(1);
                was_have = true;
            }
        }
        self.leaf_hash_cache.retain(|(p, _)| *p != piece_idx);
        if let Some(piece) = self.pieces.get(piece_idx as usize) {
            let mut read_cache = self.read_fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            let mut write_cache = self
                .write_fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (file_idx, _, _, _) in &piece.slices {
                if let Some(tf) = self.meta.files.get(*file_idx) {
                    let full_path = self.root_dir.join(&tf.path);
                    read_cache.evict_path(&full_path);
                    write_cache.evict_path(&full_path);
                }
            }
        }
        if !was_have || !save_fast_resume {
            return (was_have, None);
        }
        let job = self.prepare_save_fast_resume().ok();
        (true, job)
    }

    /// Stop claiming the pieces a scrub found damaged, so they are served no more and fetched
    /// again. Returns `true` if the fast-resume snapshot now records exactly that, so a restart
    /// trusts every other piece without hashing it again; `false` if the files changed since
    /// the scrub was prepared, in which case only a full verification can be trusted.
    pub fn forget_damaged_pieces(&mut self, outcome: &ScrubOutcome) -> Result<bool> {
        match self.prepare_forget_damaged_pieces(outcome)? {
            Some(job) => job.execute_checked(),
            None => Ok(false),
        }
    }

    /// Prepare an off-lock fast-resume persistence job under `storage.lock()` so `sync_data()?`,
    /// file fingerprinting, and `.pipe-bt-resume.json` write execute in `spawn_blocking`.
    pub fn prepare_save_fast_resume(&self) -> Result<FastResumeSaveJob> {
        if self.read_only {
            return Err(BtError::Protocol("storage is read-only".into()));
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let dirty_fds = self
            .write_fd_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_entries();
        let save_gen = self
            .resume_save_gen
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        Ok(FastResumeSaveJob {
            root_dir: self.root_dir.clone(),
            infohash_v2: self.meta.infohash_v2_hex(),
            infohash_v1: self.meta.infohash_v1_hex(),
            piece_count: self.pieces.len(),
            bitfield_hex: hex::encode(self.bitfield_bytes()),
            file_paths: self.meta.files.iter().map(|f| f.path.clone()).collect(),
            dirty_fds,
            write_fd_cache: Arc::clone(&self.write_fd_cache),
            dirty_write_paths: Arc::clone(&self.dirty_write_paths),
            resume_save_lock: Arc::clone(&self.resume_save_lock),
            save_gen,
            latest_save_gen: Arc::clone(&self.resume_save_gen),
            drain_write_fds_on_success: self.is_complete(),
            expected_fingerprints: None,
            revoked: Arc::clone(&self.revoked),
        })
    }

    /// Persist a fast-resume bitfield + file `(size, mtime)` snapshot at `<root>/.pipe-bt-resume.json`.
    pub fn save_fast_resume(&self) -> Result<()> {
        self.prepare_save_fast_resume()?.execute()
    }

    fn try_load_fast_resume(&mut self) -> Option<usize> {
        let path = self.root_dir.join(FAST_RESUME_FILE);
        let raw = read_regular_file_bounded_nofollow(
            &path,
            MAX_FAST_RESUME_BYTES,
            "fast-resume metadata",
        )
        .ok()?;
        let resume: FastResumeData = serde_json::from_slice(&raw).ok()?;
        if resume.infohash_v2 != self.meta.infohash_v2_hex()
            || resume.infohash_v1 != self.meta.infohash_v1_hex()
            || resume.piece_count != self.pieces.len()
        {
            return None;
        }
        let current_files = self.current_file_fingerprints()?;
        let fingerprints_match = resume.files.len() == current_files.len()
            && resume
                .files
                .iter()
                .zip(current_files.iter())
                .all(|(saved, cur)| saved.matches(cur));
        if !fingerprints_match
            || (resume.files.is_empty() && self.meta.files.iter().any(|f| f.length > 0))
        {
            return None;
        }
        let bf = hex::decode(&resume.bitfield_hex).ok()?;
        let mut count = 0usize;
        for (i, slot) in self.have.iter_mut().enumerate() {
            let has = crate::peer_wire::bitfield_has(&bf, i);
            *slot = has;
            if has {
                count += 1;
            }
        }
        Some(count)
    }

    fn current_file_fingerprints(&self) -> Option<Vec<FileFingerprint>> {
        let paths: Vec<String> = self.meta.files.iter().map(|f| f.path.clone()).collect();
        collect_file_fingerprints(&self.root_dir, &paths)
    }

    /// Scan files already present on disk and populate the verified `have` bitfield.
    pub fn verify_existing_on_disk(&mut self) -> Result<usize> {
        self.verify_existing_on_disk_inner(false)
    }

    fn verify_existing_on_disk_inner(&mut self, only_wanted: bool) -> Result<usize> {
        // A file longer than the torrent says could hide trailing data: none of its pieces
        // count. A shorter one is a download that stopped before its last piece was written
        // (pieces are written in place, so a crash or `kill -9` leaves the file short): the
        // pieces it already holds in full still count, so they are not fetched again.
        let mut usable_len = Vec::with_capacity(self.meta.files.len());
        for tf in &self.meta.files {
            let len = self
                .file_path(&tf.path)
                .ok()
                .and_then(|p| fs::symlink_metadata(p).ok())
                .filter(|md| !md.file_type().is_symlink() && md.is_file() && md.len() <= tf.length)
                .map(|md| md.len());
            usable_len.push(len);
        }
        let mut candidates = Vec::new();
        for idx in 0..self.pieces.len() {
            if only_wanted && !self.wanted[idx] {
                continue;
            }
            let on_disk =
                self.pieces[idx]
                    .slices
                    .iter()
                    .all(|(file_idx, file_offset, _, slice_len)| {
                        usable_len
                            .get(*file_idx)
                            .copied()
                            .flatten()
                            .is_some_and(|len| {
                                file_offset.saturating_add(u64::from(*slice_len)) <= len
                            })
                    });
            if on_disk {
                candidates.push(idx);
            }
        }
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(candidates.len().max(1));
        let mut verified = 0usize;
        let max_piece_cap = self.meta.piece_length.min(32 * 1024 * 1024) as usize;
        if candidates.len() < 4 || workers <= 1 {
            let mut buf = Vec::with_capacity(max_piece_cap);
            for idx in candidates {
                if self.read_piece_into(idx as u32, &mut buf).is_ok()
                    && self.verify_piece_buffer(idx as u32, &buf)
                {
                    self.have[idx] = true;
                    verified += 1;
                }
            }
        } else {
            use std::sync::atomic::AtomicUsize;
            let next_pos = AtomicUsize::new(0);
            let ok_flags: Vec<AtomicBool> = (0..candidates.len())
                .map(|_| AtomicBool::new(false))
                .collect();
            let this: &Self = self;
            let cand_ref = &candidates;
            let flags_ref = &ok_flags;
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        let mut buf = Vec::with_capacity(max_piece_cap);
                        loop {
                            let pos = next_pos.fetch_add(1, Ordering::Relaxed);
                            if pos >= cand_ref.len() {
                                break;
                            }
                            let idx = cand_ref[pos];
                            if this.read_piece_into(idx as u32, &mut buf).is_ok()
                                && this.verify_piece_buffer(idx as u32, &buf)
                            {
                                flags_ref[pos].store(true, Ordering::Relaxed);
                            }
                        }
                    });
                }
            });
            for (pos, idx) in candidates.into_iter().enumerate() {
                if ok_flags[pos].load(Ordering::Relaxed) {
                    self.have[idx] = true;
                    verified += 1;
                }
            }
        }
        Ok(verified)
    }

    /// Verify raw piece payload bytes against BEP-52 SHA-256 (authoritative for all v2/hybrid
    /// torrents; skips legacy SHA-1 completely when SHA-256 is present). Falls back to BEP-3 v1
    /// SHA-1 only for explicitly opt-in standalone v1-only torrents (`PIPE_BT_ALLOW_LEGACY_V1_SHA1=1`).
    pub fn verify_piece_buffer(&self, piece_idx: u32, data: &[u8]) -> bool {
        let Some(p) = self.pieces.get(piece_idx as usize) else {
            return false;
        };
        verify_piece_info_buffer(
            p,
            self.meta.piece_length,
            data,
            self.meta.infohash_v2.is_some(),
        )
    }

    /// Phase 1 of off-lock verified piece write: snapshot piece metadata and target file layout
    /// under `storage.lock()` with zero disk I/O or crypto hashing.
    pub fn prepare_write_piece(&self, piece_idx: u32) -> Result<PieceWriteJob> {
        if self.read_only {
            return Err(BtError::Protocol("storage is read-only".into()));
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        let p = self
            .pieces
            .get(piece_idx as usize)
            .ok_or_else(|| BtError::Protocol(format!("piece {piece_idx} out of range")))?
            .clone();
        let mut slices = Vec::with_capacity(p.slices.len());
        for &(file_idx, file_offset, piece_offset, slice_len) in &p.slices {
            let tf = &self.meta.files[file_idx];
            slices.push((
                tf.path.clone(),
                tf.length,
                file_offset,
                piece_offset,
                slice_len,
            ));
        }
        Ok(PieceWriteJob {
            root_dir: self.root_dir.clone(),
            piece_idx,
            piece_length: self.meta.piece_length,
            is_v2: self.meta.infohash_v2.is_some(),
            piece: p,
            slices,
            write_fd_cache: Arc::clone(&self.write_fd_cache),
            dirty_write_paths: Arc::clone(&self.dirty_write_paths),
            cow_lock: Arc::clone(&self.cow_lock),
            revoked: Arc::clone(&self.revoked),
        })
    }

    /// Phase 2 of off-lock verified piece write: mark `piece_idx` as verified in memory and
    /// invalidate any stale cached leaf hashes. Write FDs stay cached until `save_fast_resume()`
    /// / `FastResumeSaveJob::execute()` flushes them with `sync_data()?` on completion so
    /// writeback errors are never swallowed ahead of persisting `.pipe-bt-resume.json`.
    pub fn commit_written_piece(&mut self, piece_idx: u32) -> bool {
        let Some(slot) = self.have.get_mut(piece_idx as usize) else {
            return false;
        };
        let was_new = !*slot;
        *slot = true;
        self.leaf_hash_cache.retain(|(p, _)| *p != piece_idx);
        was_new
    }

    /// Verify and write a completed piece to disk, marking it `have`.
    pub fn write_verified_piece(&mut self, piece_idx: u32, data: &[u8]) -> Result<bool> {
        let job = self.prepare_write_piece(piece_idx)?;
        job.verify_and_write(data)?;
        Ok(self.commit_written_piece(piece_idx))
    }

    /// Returns true if `(offset, length)` terminates at either the piece's real payload boundary
    /// (`payload_length`, used by BEP-52/hybrid peers) or its padded v1 boundary (`piece_length`).
    pub fn is_piece_tail_request(&self, piece_idx: u32, offset: u32, length: u32) -> bool {
        let Some(p) = self.pieces.get(piece_idx as usize) else {
            return false;
        };
        let Some(end) = offset.checked_add(length) else {
            return false;
        };
        let v1_end = if p.v1_zero_padded {
            self.meta.piece_length as u32
        } else {
            p.payload_length
        };
        end == p.payload_length || end == v1_end
    }

    /// Phase 1 of off-lock block upload read: validate range and snapshot covering file slices
    /// under `storage.lock()` with zero syscalls or disk I/O.
    pub fn prepare_read_block(
        &self,
        piece_idx: u32,
        offset: u32,
        length: u32,
    ) -> Result<BlockReadJob> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        if !self.have_piece(piece_idx) {
            return Err(BtError::Protocol(format!(
                "requested piece {piece_idx} is not available"
            )));
        }
        let p = self
            .pieces
            .get(piece_idx as usize)
            .ok_or_else(|| BtError::Protocol(format!("piece {piece_idx} out of range")))?;
        let max_len = if p.v1_zero_padded {
            self.meta.piece_length as u32
        } else {
            p.payload_length
        };
        let end = offset
            .checked_add(length)
            .ok_or_else(|| BtError::Protocol("block range overflow".into()))?;
        if end > max_len || length == 0 || length > MAX_SERVED_BLOCK_BYTES {
            return Err(BtError::Protocol(format!(
                "invalid block request piece={piece_idx} offset={offset} len={length}"
            )));
        }
        let req_start = offset as usize;
        let req_end = end as usize;
        let mut slices = Vec::with_capacity(1);
        for (file_idx, file_offset, piece_offset, slice_len) in &p.slices {
            let slice_start = *piece_offset as usize;
            let slice_end = slice_start + *slice_len as usize;
            if slice_end <= req_start || slice_start >= req_end {
                continue;
            }
            let overlap_start = slice_start.max(req_start);
            let overlap_end = slice_end.min(req_end);
            let delta_in_slice = (overlap_start - slice_start) as u64;
            let tf = &self.meta.files[*file_idx];
            slices.push((
                tf.path.clone(),
                *file_offset + delta_in_slice,
                overlap_start - req_start,
                overlap_end - req_start,
            ));
        }
        Ok(BlockReadJob {
            root_dir: self.root_dir.clone(),
            length: length as usize,
            slices,
            fd_cache: Arc::clone(&self.read_fd_cache),
            revoked: Arc::clone(&self.revoked),
        })
    }

    /// Read a block `(piece_idx, offset, length)` for uploading to a peer.
    /// Zero-fills trailing BEP-47 padding bytes if a legacy v1 peer requests into padding.
    pub fn read_block(&self, piece_idx: u32, offset: u32, length: u32) -> Result<Vec<u8>> {
        self.prepare_read_block(piece_idx, offset, length)?
            .execute()
    }

    /// Answer a BEP-52 `hash_request` for a file's `pieces_root` (base layer 0 = 16 KiB blocks,
    /// or piece layer). Returns concatenated 32-byte hashes (requested hashes + proof uncles).
    /// Caches computed 16 KiB leaf hashes for up to `MAX_LEAF_CACHE_PIECES` hot pieces to prevent
    /// repeated full-piece disk read + SHA-256 CPU amplification from abusive peers.
    pub fn answer_hash_request(
        &mut self,
        pieces_root: &[u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    ) -> Result<Vec<u8>> {
        match self.prepare_hash_request(pieces_root, base_layer, index, length, proof_layers)? {
            HashRequestWork::Ready(bytes) => Ok(bytes),
            HashRequestWork::ComputePiece(job) => {
                let leaves = job.compute_leaves()?;
                self.finish_hash_request(job, leaves)
            }
        }
    }

    /// Split phase 1 of `answer_hash_request` so callers on an async runtime can perform
    /// uncached piece disk I/O + SHA-256 hashing inside `spawn_blocking` without holding
    /// the storage mutex.
    pub fn prepare_hash_request(
        &mut self,
        pieces_root: &[u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    ) -> Result<HashRequestWork> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(BtError::Protocol("storage revoked".into()));
        }
        if length == 0
            || !length.is_power_of_two()
            || !index.is_multiple_of(length)
            || proof_layers > 32
        {
            return Err(BtError::Protocol(
                "invalid BEP-52 hash_request alignment or proof depth".into(),
            ));
        }
        let matching_files: Vec<(u32, u32, u64)> = self
            .meta
            .files
            .iter()
            .filter(|f| f.pieces_root == Some(*pieces_root))
            .map(|f| (f.first_piece, f.piece_count, f.length))
            .collect();
        if matching_files.is_empty() {
            return Err(BtError::Protocol(
                "unknown pieces_root in hash_request".into(),
            ));
        }

        let blocks_per_piece = (self.meta.piece_length / BLOCK_SIZE as u64) as u32;
        let piece_layer_level = blocks_per_piece.trailing_zeros();

        if base_layer == piece_layer_level {
            if length > 512 {
                return Err(BtError::Protocol(
                    "BEP-52 hash_request length exceeds 512".into(),
                ));
            }
            let layer =
                self.meta.piece_layers.get(pieces_root).ok_or_else(|| {
                    BtError::Protocol("no piece layer for single-piece file".into())
                })?;
            let start = index as usize;
            let end = start
                .checked_add(length as usize)
                .ok_or_else(|| BtError::Protocol("hash_request range overflow".into()))?
                .min(layer.len());
            if start >= layer.len() {
                return Err(BtError::Protocol("hash_request index out of bounds".into()));
            }
            let skip_levels = length.trailing_zeros() as usize;
            let available_uncles: Vec<[u8; 32]> = if proof_layers > 0 {
                let pad = subtree_zero_hash(blocks_per_piece as usize);
                self.cached_piece_layer_uncles(pieces_root, start, pad)
                    .into_iter()
                    .skip(skip_levels)
                    .collect()
            } else {
                Vec::new()
            };
            let layer = self
                .meta
                .piece_layers
                .get(pieces_root)
                .expect("validated above");
            if (proof_layers as usize) > available_uncles.len() {
                return Err(BtError::Protocol(
                    "BEP-52 proof_layers exceeds piece-layer tree height".into(),
                ));
            }
            let mut out = Vec::with_capacity(((end - start) + proof_layers as usize) * 32);
            for h in &layer[start..end] {
                out.extend_from_slice(h);
            }
            for u in available_uncles.into_iter().take(proof_layers as usize) {
                out.extend_from_slice(&u);
            }
            return Ok(HashRequestWork::Ready(out));
        }

        if base_layer == 0 {
            if length > 512 || length > blocks_per_piece {
                return Err(BtError::Protocol(
                    "BEP-52 leaf hash_request exceeds single piece or 512-hash cap".into(),
                ));
            }
            let local_piece = index / blocks_per_piece;
            // Pick a matching file where `local_piece < tf.piece_count` AND we have the verified piece.
            let mut chosen: Option<(u32, u64)> = None;
            let mut in_bounds_any = false;
            for &(tf_first_piece, tf_piece_count, tf_length) in &matching_files {
                if local_piece < tf_piece_count {
                    in_bounds_any = true;
                    if let Some(gp) = tf_first_piece.checked_add(local_piece) {
                        if self.have_piece(gp) {
                            chosen = Some((gp, tf_length));
                            break;
                        }
                    }
                }
            }
            if !in_bounds_any {
                return Err(BtError::Protocol(
                    "BEP-52 hash_request piece index out of file bounds".into(),
                ));
            }
            let (global_piece, tf_length) =
                chosen.ok_or_else(|| BtError::Protocol("piece not yet verified on disk".into()))?;
            let p = self
                .pieces
                .get(global_piece as usize)
                .ok_or_else(|| BtError::Protocol("hash_request piece out of range".into()))?;

            let local_start = (index % blocks_per_piece) as usize;
            let local_end = local_start
                .checked_add(length as usize)
                .ok_or_else(|| BtError::Protocol("hash_request block overflow".into()))?;
            let expected_leaf_count = if p.is_single_piece_file {
                (p.payload_length as usize)
                    .div_ceil(BLOCK_SIZE)
                    .max(1)
                    .next_power_of_two()
            } else {
                blocks_per_piece as usize
            };
            if local_start >= expected_leaf_count || local_end > expected_leaf_count {
                return Err(BtError::Protocol(
                    "BEP-52 leaf hash_request exceeds piece leaf tree".into(),
                ));
            }
            let is_single_piece_file =
                p.is_single_piece_file || tf_length <= self.meta.piece_length;
            let piece_uncles = expected_leaf_count
                .trailing_zeros()
                .saturating_sub(length.trailing_zeros());
            let upper_uncles = if is_single_piece_file {
                0
            } else {
                self.meta.piece_layers.get(pieces_root).map_or(0, |layer| {
                    if layer.len() <= 1 {
                        0
                    } else {
                        layer.len().next_power_of_two().trailing_zeros()
                    }
                })
            };
            if proof_layers > piece_uncles.saturating_add(upper_uncles) {
                return Err(BtError::Protocol(
                    "BEP-52 proof_layers exceeds file Merkle tree height".into(),
                ));
            }

            let job = LeafHashJob {
                pieces_root: *pieces_root,
                global_piece,
                local_piece,
                local_start,
                local_end,
                length,
                proof_layers,
                blocks_per_piece,
                is_single_piece_file,
                payload_length: p.payload_length,
                piece_length: self.meta.piece_length,
                expected_sha256: p.sha256,
                forget_epoch: self.forget_epoch,
                slice_files: Vec::new(),
                read_fd_cache: self.read_fd_cache.clone(),
                revoked: self.revoked.clone(),
            };

            if let Some(pos) = self
                .leaf_hash_cache
                .iter()
                .position(|(gp, _)| *gp == global_piece)
            {
                if pos + 1 != self.leaf_hash_cache.len() {
                    let entry = self.leaf_hash_cache.remove(pos).expect("valid index");
                    self.leaf_hash_cache.push_back(entry);
                }
                let leaves = self.leaf_hash_cache.back().expect("non-empty").1.clone();
                return Ok(HashRequestWork::Ready(
                    self.format_leaf_hash_response(&job, &leaves)?,
                ));
            }

            let mut slice_files = Vec::with_capacity(p.slices.len());
            for &(file_idx, file_offset, piece_offset, slice_len) in &p.slices {
                let tf = &self.meta.files[file_idx];
                let target = self.file_path(&tf.path)?;
                slice_files.push((target, file_offset, piece_offset, slice_len));
            }
            let mut compute_job = job;
            compute_job.slice_files = slice_files;
            return Ok(HashRequestWork::ComputePiece(compute_job));
        }

        Err(BtError::Protocol(format!(
            "unsupported BEP-52 base_layer {base_layer}"
        )))
    }

    /// Split phase 2 of `answer_hash_request`: store newly computed leaf hashes in LRU cache
    /// and format the response with exact BEP-52 uncle proofs.
    pub fn finish_hash_request(
        &mut self,
        job: LeafHashJob,
        leaves: Vec<[u8; 32]>,
    ) -> Result<Vec<u8>> {
        if self.revoked.load(Ordering::Acquire)
            || job.expected_sha256.is_none()
            || !self.have_piece(job.global_piece)
            || self.forget_epoch != job.forget_epoch
        {
            return Err(BtError::Protocol(
                "hash_request piece invalidated or storage revoked while computing leaves".into(),
            ));
        }
        if let Some(pos) = self
            .leaf_hash_cache
            .iter()
            .position(|(gp, _)| *gp == job.global_piece)
        {
            self.leaf_hash_cache.remove(pos);
        } else if self.leaf_hash_cache.len() >= MAX_LEAF_CACHE_PIECES {
            self.leaf_hash_cache.pop_front();
        }
        self.leaf_hash_cache.push_back((job.global_piece, leaves));
        let cached_leaves = self
            .leaf_hash_cache
            .back()
            .expect("leaf cache entry just inserted")
            .1
            .clone();
        self.format_leaf_hash_response(&job, &cached_leaves)
    }

    fn format_leaf_hash_response(
        &mut self,
        job: &LeafHashJob,
        leaves: &[[u8; 32]],
    ) -> Result<Vec<u8>> {
        if job.local_start >= leaves.len() || job.local_end > leaves.len() {
            return Err(BtError::Protocol(
                "BEP-52 leaf hash_request out of leaf tree bounds".into(),
            ));
        }
        let mut all_uncles = Vec::new();
        if job.proof_layers > 0 {
            let skip_levels = job.length.trailing_zeros() as usize;
            let piece_uncles = merkle_uncles(leaves, job.local_start);
            all_uncles.extend(piece_uncles.into_iter().skip(skip_levels));
            if (job.proof_layers as usize) > all_uncles.len() && !job.is_single_piece_file {
                let pad = subtree_zero_hash(job.blocks_per_piece as usize);
                all_uncles.extend(self.cached_piece_layer_uncles(
                    &job.pieces_root,
                    job.local_piece as usize,
                    pad,
                ));
            }
            if (job.proof_layers as usize) > all_uncles.len() {
                return Err(BtError::Protocol(
                    "BEP-52 proof_layers exceeds file Merkle tree height".into(),
                ));
            }
        }
        let mut out = Vec::with_capacity(
            ((job.local_end - job.local_start) + job.proof_layers as usize) * 32,
        );
        for h in &leaves[job.local_start..job.local_end] {
            out.extend_from_slice(h);
        }
        for u in all_uncles.into_iter().take(job.proof_layers as usize) {
            out.extend_from_slice(&u);
        }
        Ok(out)
    }

    fn cached_piece_layer_uncles(
        &mut self,
        pieces_root: &[u8; 32],
        index: usize,
        pad: [u8; 32],
    ) -> Vec<[u8; 32]> {
        let Some(layer) = self.meta.piece_layers.get(pieces_root) else {
            return Vec::new();
        };
        if layer.len() <= 1 {
            return Vec::new();
        }
        let upper = self
            .piece_layer_tree_cache
            .entry(*pieces_root)
            .or_insert_with(|| build_upper_merkle_levels(layer, pad));
        merkle_uncles_from_upper(layer, upper, index, pad)
    }

    fn read_piece_into(&self, piece_idx: u32, buf: &mut Vec<u8>) -> Result<()> {
        let p = self
            .pieces
            .get(piece_idx as usize)
            .ok_or_else(|| BtError::Protocol(format!("piece {piece_idx} out of range")))?;
        buf.clear();
        buf.resize(p.payload_length as usize, 0);
        for (file_idx, file_offset, piece_offset, slice_len) in &p.slices {
            let tf = &self.meta.files[*file_idx];
            let full_key = self.root_dir.join(&tf.path);
            let (cached, fd_epoch) = self
                .read_fd_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_with_epoch(&full_key);
            let file = match cached {
                Some(f) => f,
                None => {
                    let target = self.file_path(&tf.path)?;
                    let f = open_read_nofollow(&target)?;
                    Self::verify_opened_not_symlink(&target, &f)?;
                    let arc = Arc::new(f);
                    if !self.revoked.load(Ordering::Acquire) {
                        self.read_fd_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert_if_epoch(full_key, Arc::clone(&arc), fd_epoch);
                    }
                    arc
                }
            };
            let start = *piece_offset as usize;
            let end = start + *slice_len as usize;
            if end > buf.len() {
                return Err(BtError::Protocol("piece slice out of bounds".into()));
            }
            read_exact_at_file(&file, &mut buf[start..end], *file_offset)?;
        }
        Ok(())
    }

    fn verify_opened_not_symlink(path: &Path, file: &fs::File) -> Result<()> {
        let lmd = fs::symlink_metadata(path)?;
        if lmd.file_type().is_symlink() || !lmd.is_file() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlink or non-regular file '{}'",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let fmd = file.metadata()?;
            if !fmd.is_file() || fmd.dev() != lmd.dev() || fmd.ino() != lmd.ino() {
                return Err(BtError::InvalidPath(format!(
                    "file changed during open (possible symlink race) at '{}'",
                    path.display()
                )));
            }
        }
        #[cfg(not(unix))]
        let _ = file;
        Ok(())
    }

    fn resolve_safe_file_path(root_dir: &Path, rel: &str) -> Result<PathBuf> {
        if !valid_relative_path(rel) {
            return Err(BtError::InvalidPath(format!("unsafe path '{rel}'")));
        }
        // Reject symlinks on BOTH intermediate parent directories and the leaf target file.
        let mut cur = root_dir.to_path_buf();
        for comp in Path::new(rel).components() {
            cur.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(BtError::InvalidPath(format!(
                        "refusing symlink at '{}'",
                        cur.display()
                    )));
                }
            }
        }
        Ok(cur)
    }

    fn file_path(&self, rel: &str) -> Result<PathBuf> {
        Self::resolve_safe_file_path(&self.root_dir, rel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{pack_path, PackOptions};

    #[test]
    fn discarding_fast_resume_finds_damage_that_kept_size_and_mtime() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..96 * 1024u32).map(|i| (i % 251) as u8).collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        for (idx, chunk) in data.chunks(32 * 1024).enumerate() {
            assert!(storage.write_verified_piece(idx as u32, chunk).unwrap());
        }
        storage.save_fast_resume().unwrap();
        drop(storage);

        // Bit rot: one byte of the middle piece changes, size and mtime do not.
        let file = storage_file(dst.path(), "model.gguf");
        let mtime = fs::metadata(&file).unwrap().modified().unwrap();
        let mut bytes = fs::read(&file).unwrap();
        bytes[40 * 1024] ^= 0xff;
        fs::write(&file, &bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(mtime)
            .unwrap();

        let mut fast = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(
            fast.verify_existing_fast_or_full().unwrap(),
            3,
            "the snapshot trusts size and mtime, so it cannot see this damage"
        );
        drop(fast);

        discard_fast_resume(dst.path()).unwrap();
        discard_fast_resume(dst.path()).unwrap(); // nothing left to discard is fine
        let mut full = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(full.verify_existing_fast_or_full().unwrap(), 2);
        assert!(
            !full.have_piece(1),
            "the damaged piece must be fetched again"
        );
        assert!(full.have_piece(0) && full.have_piece(2));
    }

    /// A 96 KiB file in three 32 KiB pieces, all written and verified, with a fast-resume
    /// snapshot. Returns the source data, the storage directory and the torrent.
    fn complete_three_piece_storage() -> (Vec<u8>, tempfile::TempDir, TorrentMeta) {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..96 * 1024u32).map(|i| (i % 251) as u8).collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        for (idx, chunk) in data.chunks(32 * 1024).enumerate() {
            assert!(storage.write_verified_piece(idx as u32, chunk).unwrap());
        }
        storage.save_fast_resume().unwrap();
        (data, dst, packed.meta)
    }

    /// Flip one byte at `offset` and put the file's mtime back, as bit rot would leave it.
    fn rot_byte_keeping_mtime(file: &Path, offset: usize) {
        let mtime = fs::metadata(file).unwrap().modified().unwrap();
        let mut bytes = fs::read(file).unwrap();
        bytes[offset] ^= 0xff;
        fs::write(file, &bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    #[test]
    fn a_download_killed_part_way_keeps_the_pieces_it_wrote() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..96 * 1024u32).map(|i| (i % 251) as u8).collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(storage.verify_existing_fast_or_full().unwrap(), 0);
        // Pieces 0 and 1 arrive; the process dies before piece 2 (no snapshot is written).
        assert!(storage.write_verified_piece(0, &data[..32 * 1024]).unwrap());
        assert!(storage
            .write_verified_piece(1, &data[32 * 1024..64 * 1024])
            .unwrap());
        drop(storage);
        let file = storage_file(dst.path(), "model.gguf");
        assert_eq!(
            fs::metadata(&file).unwrap().len(),
            64 * 1024,
            "the file is short"
        );

        let mut restarted = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(restarted.verify_existing_fast_or_full().unwrap(), 2);
        assert!(restarted.have_piece(0) && restarted.have_piece(1));
        assert!(!restarted.have_piece(2));
        drop(restarted);

        // A file longer than the torrent says still counts for nothing.
        let mut long = data.clone();
        long.extend_from_slice(b"trailing");
        fs::write(&file, &long).unwrap();
        crate::storage::discard_fast_resume(dst.path()).unwrap();
        let mut oversized = TorrentStorage::open(dst.path(), packed.meta, &[]).unwrap();
        assert_eq!(oversized.verify_existing_fast_or_full().unwrap(), 0);
    }

    #[test]
    fn scrub_finds_silent_damage_and_a_restart_fetches_only_that_piece() {
        let (data, dst, meta) = complete_three_piece_storage();
        let mut storage = TorrentStorage::open(dst.path(), meta.clone(), &[]).unwrap();
        assert_eq!(storage.verify_existing_fast_or_full().unwrap(), 3);
        rot_byte_keeping_mtime(&storage_file(dst.path(), "model.gguf"), 40 * 1024);

        let job = storage.prepare_scrub().unwrap();
        assert_eq!(job.piece_count(), 3);
        assert_eq!(job.byte_count(), data.len() as u64);
        let progress = AtomicU64::new(0);
        let outcome = job.run(&AtomicBool::new(false), &progress, 0);
        assert_eq!(outcome.bad, vec![1]);
        assert_eq!(outcome.checked, 3);
        assert!(!outcome.cancelled && !outcome.is_stale());
        assert_eq!(progress.load(Ordering::Relaxed), 3);

        assert!(
            storage.forget_damaged_pieces(&outcome).unwrap(),
            "the files did not change during the scrub, so the snapshot is rewritten"
        );
        assert!(!storage.have_piece(1));
        assert!(storage.have_piece(0) && storage.have_piece(2));
        drop(storage);
        assert!(outcome.is_stale(), "its storage is closed now");

        // A restart trusts the rewritten snapshot: the two intact pieces without hashing them
        // again, and the damaged one is fetched again.
        let mut reopened = TorrentStorage::open(dst.path(), meta, &[]).unwrap();
        assert_eq!(reopened.verify_existing_fast_or_full().unwrap(), 2);
        assert!(!reopened.have_piece(1));
        assert!(
            reopened.forget_damaged_pieces(&outcome).is_err(),
            "a scrub of another storage must not change this one"
        );
        assert_eq!(reopened.wanted_count(), 3);
    }

    #[test]
    fn scrub_hands_back_the_snapshot_when_files_changed_meanwhile() {
        let (_data, dst, meta) = complete_three_piece_storage();
        let mut storage = TorrentStorage::open(dst.path(), meta, &[]).unwrap();
        assert_eq!(storage.verify_existing_fast_or_full().unwrap(), 3);
        let file = storage_file(dst.path(), "model.gguf");
        let job = storage.prepare_scrub().unwrap();
        // Something writes to the file after the scrub started: its mtime moves.
        let mut bytes = fs::read(&file).unwrap();
        bytes[70 * 1024] ^= 0xff;
        fs::write(&file, &bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        let outcome = job.run(&AtomicBool::new(false), &AtomicU64::new(0), 0);
        assert_eq!(outcome.bad, vec![2]);
        assert!(
            !storage.forget_damaged_pieces(&outcome).unwrap(),
            "only a full verification can be trusted after the files changed"
        );
        assert!(!storage.have_piece(2));
    }

    #[test]
    fn scrub_reads_at_most_its_rate_and_stops_when_cancelled_or_revoked() {
        let (_data, dst, meta) = complete_three_piece_storage();
        let mut storage = TorrentStorage::open(dst.path(), meta, &[]).unwrap();
        assert_eq!(storage.verify_existing_fast_or_full().unwrap(), 3);

        // 96 KiB at 192 KiB/s takes at least half a second.
        let job = storage.prepare_scrub().unwrap();
        let started = Instant::now();
        let outcome = job.run(&AtomicBool::new(false), &AtomicU64::new(0), 192 * 1024);
        assert!(outcome.bad.is_empty() && !outcome.cancelled);
        assert!(
            started.elapsed() >= Duration::from_millis(450),
            "read too fast: {:?}",
            started.elapsed()
        );

        // At 1 KiB/s it would take over a minute; cancelling stops it within a sleep slice.
        let job = storage.prepare_scrub().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let canceller = {
            let cancel = Arc::clone(&cancel);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                cancel.store(true, Ordering::Release);
            })
        };
        let started = Instant::now();
        let outcome = job.run(&cancel, &AtomicU64::new(0), 1024);
        canceller.join().unwrap();
        assert!(outcome.cancelled);
        assert!(outcome.checked < 3);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            !storage.forget_damaged_pieces(&outcome).unwrap(),
            "a cancelled scrub proves nothing about the pieces it did not read"
        );
        assert_eq!(storage.verify_existing_fast_or_full().unwrap(), 3);

        // Closing the storage (its swarm stopped) stops a scrub too, even one waiting for its
        // read budget.
        let job = storage.prepare_scrub().unwrap();
        let revoked = Arc::clone(&storage.revoked);
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            revoked.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let outcome = job.run(&AtomicBool::new(false), &AtomicU64::new(0), 1024);
        closer.join().unwrap();
        assert!(outcome.cancelled && outcome.is_stale());
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(storage.prepare_scrub().is_err());
    }

    fn storage_file(root: &Path, name: &str) -> PathBuf {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().is_some_and(|n| n == name) {
                    return path;
                }
            }
        }
        panic!("{name} not found under {}", root.display());
    }

    #[test]
    fn write_verify_and_read_blocks_and_merkle_proofs() {
        let src = tempfile::tempdir().unwrap();
        let data = vec![0x77u8; 70 * 1024];
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(storage.piece_count(), 3);
        assert!(!storage.is_complete());

        // Reject tampered piece
        let mut bad = data[..32 * 1024].to_vec();
        bad[5] ^= 0x01;
        assert!(storage.write_verified_piece(0, &bad).is_err());

        // Write all 3 pieces
        for (idx, chunk) in data.chunks(32 * 1024).enumerate() {
            assert!(storage.write_verified_piece(idx as u32, chunk).unwrap());
        }
        assert!(storage.is_complete());
        assert_eq!(storage.bytes_verified(), data.len() as u64);

        // Re-open fresh storage and verify resume detection + fast-resume cache
        let mut resumed = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(resumed.verify_existing_fast_or_full().unwrap(), 3);
        assert!(resumed.is_complete());
        assert!(dst.path().join(FAST_RESUME_FILE).exists());

        // Second restart hits fast-resume directly
        let mut fast = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(fast.verify_existing_fast_or_full().unwrap(), 3);
        assert!(fast.is_complete());

        // Read exact sub-range blocks across both mid-piece offsets and the 6 KiB final piece
        let blk0 = resumed.read_block(1, 0, BLOCK_SIZE as u32).unwrap();
        assert_eq!(blk0, &data[32 * 1024..48 * 1024]);
        let blk1 = resumed
            .read_block(1, BLOCK_SIZE as u32, BLOCK_SIZE as u32)
            .unwrap();
        assert_eq!(blk1, &data[48 * 1024..64 * 1024]);
        let tail_blk = resumed.read_block(2, 0, 6 * 1024).unwrap();
        assert_eq!(tail_blk, &data[64 * 1024..]);
        assert!(resumed.read_block(2, 0, BLOCK_SIZE as u32).is_err());
        let root = packed.meta.files[0].pieces_root.unwrap();
        let hashes = resumed.answer_hash_request(&root, 0, 0, 2, 0).unwrap();
        assert_eq!(hashes.len(), 64);

        // Security: reject giant OOM-inducing BEP-52 HashRequest length and excessive proof_layers
        assert!(resumed
            .answer_hash_request(&root, 0, 0, 1 << 30, 0)
            .is_err());
        assert!(resumed.answer_hash_request(&root, 1, 0, 1024, 0).is_err());
        assert!(resumed.answer_hash_request(&root, 0, 0, 2, 100).is_err());

        // Non-matching --include glob must fail explicitly rather than silently succeeding
        let empty_dst = tempfile::tempdir().unwrap();
        assert!(TorrentStorage::open(
            empty_dst.path(),
            packed.meta.clone(),
            &["*.safetensors".into()]
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn storage_rejects_intermediate_and_leaf_symlinks() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("weights")).unwrap();
        let data = vec![0x42u8; 32 * 1024];
        fs::write(src.path().join("weights/model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let outside = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        // Plant an intermediate directory symlink pointing outside `--out`
        std::os::unix::fs::symlink(outside.path(), dst.path().join("weights")).unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert!(
            storage.write_verified_piece(0, &data).is_err(),
            "writing through an intermediate symlink directory must be refused"
        );
        assert!(
            !outside.path().join("model.gguf").exists(),
            "no file must be created outside destination root"
        );
    }

    #[test]
    fn answer_hash_request_serves_repeat_leaf_queries_from_bounded_lru_cache() {
        let src = tempfile::tempdir().unwrap();
        let data = vec![0x5Au8; 64 * 1024];
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        for (idx, chunk) in data.chunks(32 * 1024).enumerate() {
            storage.write_verified_piece(idx as u32, chunk).unwrap();
        }
        let root = packed.meta.files[0].pieces_root.unwrap();

        // First call computes & caches piece 0 leaves.
        let first = storage.answer_hash_request(&root, 0, 0, 2, 0).unwrap();
        assert_eq!(first.len(), 64);

        // Remove underlying file on disk: second call MUST still succeed directly from LRU cache
        // with zero disk reads or re-hashing.
        fs::remove_file(dst.path().join("model.gguf")).unwrap();
        let cached = storage.answer_hash_request(&root, 0, 0, 2, 0).unwrap();
        assert_eq!(cached, first);
    }

    #[cfg(unix)]
    #[test]
    fn fast_resume_rejects_leaf_symlink_substitution() {
        let src = tempfile::tempdir().unwrap();
        let data = vec![0x33u8; 32 * 1024];
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        storage.write_verified_piece(0, &data).unwrap();
        storage.save_fast_resume().unwrap();

        // Move the real file outside and replace with a symlink preserving exact size & mtime.
        let outside = tempfile::tempdir().unwrap();
        let external_file = outside.path().join("model.gguf");
        fs::rename(dst.path().join("model.gguf"), &external_file).unwrap();
        std::os::unix::fs::symlink(&external_file, dst.path().join("model.gguf")).unwrap();

        let mut reopened = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(
            reopened.verify_existing_fast_or_full().unwrap(),
            0,
            "fast-resume and full verification must both reject leaf symlinks"
        );
        assert!(!reopened.is_complete());
    }

    #[test]
    fn answer_hash_request_serves_pair_plus_uncles_and_rejects_out_of_bounds_without_panic() {
        let src = tempfile::tempdir().unwrap();
        // 128 KiB file with 64 KiB pieces => 4 blocks/piece, 2 pieces.
        let data: Vec<u8> = (0..128 * 1024).map(|i| ((i * 13) % 251) as u8).collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(64 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        for (idx, chunk) in data.chunks(64 * 1024).enumerate() {
            storage.write_verified_piece(idx as u32, chunk).unwrap();
        }
        let root = packed.meta.files[0].pieces_root.unwrap();

        // Request pair (blocks 2,3) of piece 0 with 1 proof layer => 2 leaves + 1 uncle = 96 bytes
        let resp = storage.answer_hash_request(&root, 0, 2, 2, 1).unwrap();
        assert_eq!(resp.len(), 96);
        let h0: [u8; 32] = resp[0..32].try_into().unwrap();
        let h1: [u8; 32] = resp[32..64].try_into().unwrap();
        let uncle: [u8; 32] = resp[64..96].try_into().unwrap();
        let right_parent = crate::merkle::hash_pair(&h0, &h1);
        let piece_hash = crate::merkle::hash_pair(&uncle, &right_parent);
        assert_eq!(
            Some(piece_hash),
            packed.meta.piece_layers[&root].first().copied()
        );

        // Out-of-bounds leaf index or piece index MUST return Err (never panic)
        assert!(storage.answer_hash_request(&root, 0, 1024, 2, 0).is_err());
        assert!(storage.answer_hash_request(&root, 2, 1024, 2, 0).is_err());
    }

    #[test]
    fn selective_quant_globs_require_weight_match_and_include_optional_metadata() {
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("README.md"), b"# model card").unwrap();
        fs::write(src.path().join("config.json"), b"{}").unwrap();
        fs::write(src.path().join("Model-q4_k_m.gguf"), vec![0x11u8; 40_000]).unwrap();
        fs::write(src.path().join("Model-Q8_0.gguf"), vec![0x22u8; 40_000]).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let ok_globs = vec![
            "ci:*Q4_K_M*.gguf".to_string(),
            "opt:ci:*.json".to_string(),
            "opt:ci:*.md".to_string(),
        ];
        let storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &ok_globs).unwrap();
        // Should want Model-q4_k_m.gguf + README.md + config.json, NOT Model-Q8_0.gguf
        let q8_file = packed
            .meta
            .files
            .iter()
            .find(|f| f.path == "Model-Q8_0.gguf")
            .unwrap();
        assert!(!storage.is_wanted(q8_file.first_piece));
        let q4_file = packed
            .meta
            .files
            .iter()
            .find(|f| f.path == "Model-q4_k_m.gguf")
            .unwrap();
        assert!(storage.is_wanted(q4_file.first_piece));

        // Nonexistent quant MUST error even though README.md matches `opt:ci:*.md`
        let bad_globs = vec!["ci:*IQ2_XXS*.gguf".to_string(), "opt:ci:*.md".to_string()];
        assert!(TorrentStorage::open(dst.path(), packed.meta, &bad_globs).is_err());
    }

    #[test]
    fn v2_storage_refuses_sha1_fallback_and_caps_hash_request_length() {
        let data = vec![0x33u8; 32 * 1024];
        let mut sha1_arr = [0u8; 20];
        use sha1::{Digest as _, Sha1};
        sha1_arr.copy_from_slice(&Sha1::digest(&data));
        let p = PieceInfo {
            index: 0,
            payload_length: data.len() as u32,
            sha1: Some(sha1_arr),
            sha256: None,
            slices: vec![],
            is_single_piece_file: true,
            v1_zero_padded: false,
        };
        // Legacy v1-only torrent may verify with SHA-1
        assert!(verify_piece_info_buffer(&p, 32 * 1024, &data, false));
        // BEP-52 v2/hybrid torrent MUST NOT fall back to SHA-1 when SHA-256 hash is absent!
        assert!(
            !verify_piece_info_buffer(&p, 32 * 1024, &data, true),
            "v2 torrent must never silently fall back to SHA-1"
        );

        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("model.bin"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        storage.write_verified_piece(0, &data).unwrap();
        let root = packed.meta.files[0].pieces_root.unwrap();
        assert!(
            storage.prepare_hash_request(&root, 0, 0, 1024, 0).is_err(),
            "prepare_hash_request must enforce 512-hash cap"
        );
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_cow_hardlink_repair_preserves_all_pieces_and_evicts_read_fd_cache() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::sync::{Arc, Barrier};

        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..96 * 1024u32)
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        // External cache file has valid piece 0 and damaged pieces 1 & 2, read-only (0444),
        // hardlinked into torrent storage (`nlink == 2`).
        let ext = tempfile::tempdir().unwrap();
        let ext_file = ext.path().join("model.gguf");
        let mut damaged = data.clone();
        damaged[32 * 1024 + 17] ^= 0xff;
        damaged[64 * 1024 + 29] ^= 0xff;
        fs::write(&ext_file, &damaged).unwrap();
        fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o444)).unwrap();

        let dst = tempfile::tempdir().unwrap();
        let dst_file = dst.path().join(&packed.meta.files[0].path);
        if let Some(parent) = dst_file.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::hard_link(&ext_file, &dst_file).unwrap();
        assert_eq!(fs::metadata(&dst_file).unwrap().nlink(), 2);

        let mut storage = TorrentStorage::open(dst.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(storage.verify_existing_on_disk().unwrap(), 1);
        assert!(storage.have_piece(0));
        assert!(!storage.have_piece(1) && !storage.have_piece(2));

        // Warm `global_read_fd_cache()` with the PRE-COW hardlinked inode!
        let blk0 = storage.read_block(0, 0, 16 * 1024).unwrap();
        assert_eq!(blk0, &data[..16 * 1024]);

        // Repair pieces 1 & 2 concurrently via two independent `PieceWriteJob`s.
        let job1 = storage.prepare_write_piece(1).unwrap();
        let job2 = storage.prepare_write_piece(2).unwrap();
        let p1_bytes = data[32 * 1024..64 * 1024].to_vec();
        let p2_bytes = data[64 * 1024..].to_vec();
        let barrier = Arc::new(Barrier::new(2));
        let b1 = barrier.clone();
        let t1 = std::thread::spawn(move || {
            b1.wait();
            job1.verify_and_write(&p1_bytes)
        });
        let b2 = barrier.clone();
        let t2 = std::thread::spawn(move || {
            b2.wait();
            job2.verify_and_write(&p2_bytes)
        });
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
        assert!(storage.commit_written_piece(1));
        assert!(storage.commit_written_piece(2));
        storage.save_fast_resume().unwrap();

        // External hardlink MUST remain completely untouched and unlinked from storage (`nlink == 1`).
        assert_eq!(fs::metadata(&ext_file).unwrap().nlink(), 1);
        assert_eq!(fs::read(&ext_file).unwrap(), damaged);

        // Repaired file MUST contain BOTH concurrently repaired pieces.
        assert_eq!(fs::read(&dst_file).unwrap(), data);

        // `BlockReadJob` MUST see the newly repaired bytes (stale pre-COW read FD evicted).
        assert_eq!(
            storage.read_block(1, 0, 16 * 1024).unwrap(),
            &data[32 * 1024..48 * 1024]
        );
        assert_eq!(
            storage.read_block(2, 0, 16 * 1024).unwrap(),
            &data[64 * 1024..80 * 1024]
        );
    }

    #[test]
    fn open_readonly_rejects_piece_writes_fast_resume_and_want_file() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 29 + 7) % 251) as u8)
            .collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let mut ro = TorrentStorage::open_readonly(src.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(ro.verify_existing_readonly().unwrap(), 2);
        assert!(ro.prepare_write_piece(0).is_err());
        assert!(ro.prepare_save_fast_resume().is_err());
        assert!(ro.want_file(&packed.meta.files[0].path).is_err());
        assert!(!src.path().join(".pipe-bt-resume.json").exists());
    }

    #[test]
    fn open_preserves_zero_byte_file_mtime_and_fast_resume() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 19 + 3) % 251) as u8)
            .collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        fs::write(src.path().join("__init__.py"), b"").unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let mut st1 = TorrentStorage::open(src.path(), packed.meta.clone(), &[]).unwrap();
        assert_eq!(st1.verify_existing_fast_or_full().unwrap(), 2);
        let init_path = src.path().join("__init__.py");
        let mtime_before = fs::symlink_metadata(&init_path)
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));

        // Re-opening storage MUST keep the existing 0-byte file untouched so `try_load_fast_resume`
        // hits immediately without re-hashing the archive.
        let mut st2 = TorrentStorage::open(src.path(), packed.meta.clone(), &[]).unwrap();
        let mtime_after = fs::symlink_metadata(&init_path)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime_before, mtime_after);
        assert_eq!(st2.try_load_fast_resume(), Some(2));
    }
}
