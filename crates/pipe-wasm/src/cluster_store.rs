//! Cluster-scoped shared host state (`ShredStore` bounded ring buffer, `ClusterKv`
//! service/ContactInfo port registry with per-owner cleanup, and streaming bounded
//! read-only HTTP snapshot file server with Range + Slowloris protection).
//!
//! Co-located composable WASM programs sharing a `cluster_namespace` (e.g. `"solana:testnet"`
//! or `"solana:mainnet-beta"`) communicate strictly through these bounded host structures
//! without ever exposing raw host filesystem paths or private keys to guests.

use crate::error::{Result, WasmError};
use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use pipe_bittorrent::rate_limit::RateLimiter;
use rand::RngCore;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};

const MAX_KV_KEYS: usize = 256;
const MAX_KV_KEYS_PER_OWNER: usize = 32;
pub(crate) const MAX_KV_VALUE_BYTES: usize = 16 * 1024;
const MAX_SHRED_BYTES: usize = 2048;
/// Conservative per-entry host overhead (HashMap bucket + Bytes + VecDeque + BTreeSet node)
/// so 1-byte shreds cannot bypass `max_bytes` by 100x+ and OOM the host daemon.
const SHRED_ENTRY_OVERHEAD_BYTES: usize = 160;
const MAX_HTTP_SNAPSHOT_ROUTES: usize = 32;
const MAX_CONCURRENT_HTTP_CONNS: usize = 32;
const MAX_HTTP_CONNS_PER_IP: usize = 4;
const MAX_HTTP_REQ_PER_MIN_PER_IP: u32 = 120;
const MAX_HTTP_RPM_BUCKETS: usize = 4096;
const HTTP_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_THROUGHPUT_WINDOW: Duration = Duration::from_secs(15);
const HTTP_STREAM_MIN_DURATION: Duration = Duration::from_secs(600);
const HTTP_STREAM_MAX_DURATION: Duration = Duration::from_secs(12 * 3600);
const HTTP_MIN_THROUGHPUT_BPS: u64 = 32 * 1024;

fn snapshot_stream_max_duration(len_bytes: u64, min_throughput_bps: u64) -> Duration {
    let bps = min_throughput_bps.max(1);
    let secs = (len_bytes / bps).clamp(
        HTTP_STREAM_MIN_DURATION.as_secs(),
        HTTP_STREAM_MAX_DURATION.as_secs(),
    );
    Duration::from_secs(secs)
}

/// Process-wide reader-writer lock serializing scratch-directory mutations (`pipe_file_write`,
/// `pipe_http_fetch_verified_file`, `pipe_file_remove`, which take `.write()`) against read-only
/// opens (`WorkloadHttpServer` snapshot opens + `OpenFdDiskTracker::acquire`, and
/// `pipe_file_verify_sha256`, which take `.read()`). This closes the open-FD disk quota TOCTOU
/// window while allowing concurrent HTTP snapshot opens without serializing readers on a Mutex.
pub(crate) fn scratch_write_lock() -> &'static RwLock<()> {
    static LOCK: std::sync::OnceLock<RwLock<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| RwLock::new(()))
}

struct SnapshotIpRpmLimiter {
    buckets: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl SnapshotIpRpmLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, raw_ip: IpAddr) -> bool {
        if raw_ip.is_loopback() {
            return true;
        }
        let ip = normalize_snapshot_ip(raw_ip);
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((start, count)) = map.get_mut(&ip) {
            if now.duration_since(*start) >= window {
                *start = now;
                *count = 1;
                return true;
            }
            if *count >= MAX_HTTP_REQ_PER_MIN_PER_IP {
                return false;
            }
            *count += 1;
            return true;
        }
        if map.len() >= MAX_HTTP_RPM_BUCKETS {
            map.retain(|_, (start, _)| now.duration_since(*start) < window);
            if map.len() >= MAX_HTTP_RPM_BUCKETS {
                if let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_ip);
                }
            }
        }
        map.insert(ip, (now, 1));
        true
    }
}

fn normalize_snapshot_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
            }
        }
        v4 => v4,
    }
}

struct SnapshotIpConnGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: Option<IpAddr>,
}

impl SnapshotIpConnGuard {
    fn try_acquire(
        counts: &Arc<Mutex<HashMap<IpAddr, usize>>>,
        raw_ip: IpAddr,
        max_per_ip: usize,
    ) -> Option<Self> {
        if raw_ip.is_loopback() {
            return Some(Self {
                counts: counts.clone(),
                ip: None,
            });
        }
        let ip = normalize_snapshot_ip(raw_ip);
        let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
        let cnt = map.entry(ip).or_insert(0);
        if *cnt >= max_per_ip {
            return None;
        }
        *cnt += 1;
        Some(Self {
            counts: counts.clone(),
            ip: Some(ip),
        })
    }
}

impl Drop for SnapshotIpConnGuard {
    fn drop(&mut self) {
        if let Some(ip) = self.ip.take() {
            let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cnt) = map.get_mut(&ip) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&ip);
                }
            }
        }
    }
}

/// Bounded ring-buffered verified shred store shared across co-located WASM modules
/// (e.g. a writer workload puts shreds; a read-only reader workload serves them with zero duplication).
pub struct ShredStore {
    max_bytes: usize,
    used_bytes: usize,
    entries: HashMap<(u64, u32, bool), Bytes>,
    order: VecDeque<(u64, u32, bool, usize)>,
    slot_data_indices: HashMap<u64, BTreeSet<u32>>,
    highest_data_index: BTreeMap<u64, u32>,
    total_puts: u64,
    total_evictions: u64,
}

impl ShredStore {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(64 * 1024),
            used_bytes: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
            slot_data_indices: HashMap::new(),
            highest_data_index: BTreeMap::new(),
            total_puts: 0,
            total_evictions: 0,
        }
    }

    pub fn contains(&self, slot: u64, index: u32, is_code: bool) -> bool {
        self.entries.contains_key(&(slot, index, is_code))
    }

    pub fn put(&mut self, slot: u64, index: u32, is_code: bool, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > MAX_SHRED_BYTES {
            return Err(WasmError::Policy(format!(
                "shred length {} out of bounds (1..={MAX_SHRED_BYTES})",
                data.len()
            )));
        }
        let key = (slot, index, is_code);
        // Verified shreds for a given `(slot, index, is_code)` are immutable: deduplicate on
        // ingest so duplicate Turbine/Relay packets never copy bytes, bloat `order`, or cause
        // premature eviction of newer entries.
        if self.entries.contains_key(&key) {
            return Ok(());
        }
        let entry_cost = data.len().saturating_add(SHRED_ENTRY_OVERHEAD_BYTES);
        self.entries.insert(key, Bytes::copy_from_slice(data));
        self.used_bytes = self.used_bytes.saturating_add(entry_cost);
        self.order.push_back((slot, index, is_code, entry_cost));
        self.total_puts = self.total_puts.saturating_add(1);
        if !is_code {
            self.slot_data_indices
                .entry(slot)
                .or_default()
                .insert(index);
            self.highest_data_index
                .entry(slot)
                .and_modify(|h| *h = (*h).max(index))
                .or_insert(index);
        }
        let max_entries = (self.max_bytes / 256).max(256);
        while self.used_bytes > self.max_bytes || self.entries.len() > max_entries {
            let Some((es, ei, ec, cost)) = self.order.pop_front() else {
                break;
            };
            if self.entries.remove(&(es, ei, ec)).is_some() {
                self.used_bytes = self.used_bytes.saturating_sub(cost);
                self.total_evictions = self.total_evictions.saturating_add(1);
                if !ec {
                    if let Some(indices) = self.slot_data_indices.get_mut(&es) {
                        indices.remove(&ei);
                        if indices.is_empty() {
                            self.slot_data_indices.remove(&es);
                            self.highest_data_index.remove(&es);
                        } else if self.highest_data_index.get(&es) == Some(&ei) {
                            if let Some(&new_hi) = indices.iter().next_back() {
                                self.highest_data_index.insert(es, new_hi);
                            }
                        }
                    }
                }
            }
        }
        while self.highest_data_index.len() > 100_000 {
            if let Some(oldest_slot) = self.highest_data_index.keys().next().copied() {
                self.highest_data_index.remove(&oldest_slot);
                self.slot_data_indices.remove(&oldest_slot);
            } else {
                break;
            }
        }
        Ok(())
    }

    pub fn get(&self, slot: u64, index: u32, is_code: bool) -> Option<Bytes> {
        self.entries.get(&(slot, index, is_code)).cloned()
    }

    pub fn highest_data_index(&self, slot: u64) -> Option<u32> {
        self.highest_data_index.get(&slot).copied()
    }

    pub fn stats(&self) -> (usize, usize, u64, u64) {
        (
            self.entries.len(),
            self.used_bytes,
            self.total_puts,
            self.total_evictions,
        )
    }
}

/// Shared cluster namespace coordinating co-located WASM modules (`shred_store` + `kv`).
/// Uses `RwLock` for `shred_store` so parallel repair readers never block each other, and
/// tracks `ClusterKv` entry owners so stopping/revoking a module purges stale advertised ports.
pub struct ClusterNamespace {
    pub name: String,
    pub shred_store: RwLock<ShredStore>,
    pub kv: RwLock<HashMap<String, (String, Vec<u8>)>>,
    /// Shared ephemeral 32-byte Ed25519 identity seed for co-located `shred_store` workloads in
    /// this cluster (so co-located workloads share the exact same cluster identity pubkey with
    /// zero startup race).
    cluster_identity_seed: [u8; 32],
}

impl ClusterNamespace {
    pub fn new(name: String, max_shred_bytes: usize) -> Self {
        let mut cluster_identity_seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut cluster_identity_seed);
        Self {
            name,
            shred_store: RwLock::new(ShredStore::new(max_shred_bytes)),
            kv: RwLock::new(HashMap::new()),
            cluster_identity_seed,
        }
    }

    pub fn identity_seed(&self) -> &[u8; 32] {
        &self.cluster_identity_seed
    }

    pub fn kv_set(&self, key: &str, value: &[u8]) -> Result<()> {
        self.kv_set_owned("", key, value)
    }

    pub fn kv_set_owned(&self, owner_assignment_id: &str, key: &str, value: &[u8]) -> Result<()> {
        if key.is_empty() || key.len() > 128 || value.len() > MAX_KV_VALUE_BYTES {
            return Err(WasmError::Policy("cluster_kv key/value exceeds cap".into()));
        }
        let mut map = self.kv.write().unwrap_or_else(|e| e.into_inner());
        if let Some((existing_owner, _)) = map.get(key) {
            // Prevent co-located workloads from hijacking another workload's advertised KV keys
            // (e.g. `port:serve_repair`, `port:snapshot_http`, `snapshot:slot`).
            if !existing_owner.is_empty()
                && !owner_assignment_id.is_empty()
                && existing_owner != owner_assignment_id
            {
                return Err(WasmError::Policy(
                    "cluster_kv key is owned by another workload".into(),
                ));
            }
        } else {
            if map.len() >= MAX_KV_KEYS {
                return Err(WasmError::Policy("cluster_kv key limit reached".into()));
            }
            if !owner_assignment_id.is_empty() {
                let owner_count = map
                    .values()
                    .filter(|(o, _)| o == owner_assignment_id)
                    .count();
                if owner_count >= MAX_KV_KEYS_PER_OWNER {
                    return Err(WasmError::Policy(
                        "per-workload cluster_kv key limit reached".into(),
                    ));
                }
            }
        }
        map.insert(
            key.to_owned(),
            (owner_assignment_id.to_owned(), value.to_vec()),
        );
        Ok(())
    }

    pub fn kv_get(&self, key: &str) -> Option<Vec<u8>> {
        self.kv
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .map(|(_, v)| v.clone())
    }

    pub fn kv_clear_owner(&self, owner_assignment_id: &str) {
        if owner_assignment_id.is_empty() {
            return;
        }
        let mut map = self.kv.write().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (owner, _)| owner != owner_assignment_id);
    }
}

/// Registry of cluster namespaces owned by the Pipe WASM supervisor.
/// Holds `Weak<ClusterNamespace>` references so retired namespaces/isolated assignments free their
/// 64 MiB `ShredStore` immediately once the last member workload stops.
pub struct ClusterRegistry {
    max_shred_bytes_per_cluster: usize,
    clusters: Mutex<HashMap<String, Weak<ClusterNamespace>>>,
}

impl ClusterRegistry {
    pub fn new(max_shred_bytes_per_cluster: usize) -> Self {
        Self {
            max_shred_bytes_per_cluster: max_shred_bytes_per_cluster.max(1024 * 1024),
            clusters: Mutex::new(HashMap::new()),
        }
    }

    pub fn get_or_create(&self, name: &str) -> Arc<ClusterNamespace> {
        let norm = name.trim().to_ascii_lowercase();
        let mut map = self.clusters.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, w| w.strong_count() > 0);
        if let Some(existing) = map.get(&norm).and_then(Weak::upgrade) {
            return existing;
        }
        let arc = Arc::new(ClusterNamespace::new(
            norm.clone(),
            self.max_shred_bytes_per_cluster,
        ));
        map.insert(norm, Arc::downgrade(&arc));
        arc
    }
}

/// Bounded streaming read-only HTTP file server for WASM workloads with `capabilities.http_serve`
/// (e.g. serving large read-only archive files over HTTP with Range support).
/// Enforces max concurrent connections, HTTP header read timeouts, constant 64 KiB/stream RAM,
/// HTTP `Range` support, and per-chunk upload rate limiting.
pub struct WorkloadHttpServer {
    local_addr: SocketAddr,
    routes: Arc<RwLock<HashMap<String, (PathBuf, PathBuf)>>>,
    shutdown_tx: watch::Sender<bool>,
}

/// Inode-deduplicated tracker of disk bytes held open by active HTTP snapshot readers so
/// concurrent readers streaming the same snapshot file count 1x its allocated size rather than
/// `N * file_size` (which would falsely block atomic snapshot rotation under `max_disk_bytes`),
/// optionally propagating opens to a supervisor-wide parent tracker for aggregate node quotas.
///
/// The supervisor-wide tracker additionally carries the node-wide count of scratch bytes that
/// in-flight streaming downloads have reserved but not written yet (see
/// [`OpenFdDiskTracker::reserve_inflight`]), so concurrent downloads started by different
/// workloads cannot each claim the whole remaining node disk budget.
#[derive(Default)]
pub struct OpenFdDiskTracker {
    open_inodes: Mutex<HashMap<(u64, u64), (u64, usize)>>,
    parent: Option<Arc<OpenFdDiskTracker>>,
    inflight_reserved_bytes: AtomicU64,
}

impl OpenFdDiskTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_parent(parent: Arc<OpenFdDiskTracker>) -> Self {
        Self {
            open_inodes: Mutex::new(HashMap::new()),
            parent: Some(parent),
            inflight_reserved_bytes: AtomicU64::new(0),
        }
    }

    /// Scratch bytes currently reserved by in-flight streaming downloads and not yet on disk.
    pub fn inflight_reserved_bytes(&self) -> u64 {
        self.inflight_reserved_bytes.load(Ordering::Acquire)
    }

    /// Reserve `bytes` of scratch space for a download that is about to start. The caller must
    /// hold the scratch write lock while it computes the available space and takes the
    /// reservation, so two downloads can never be granted the same bytes. The returned guard
    /// gives back whatever it still holds when it is dropped, however the download ends.
    pub fn reserve_inflight(self: &Arc<Self>, bytes: u64) -> InflightDiskReservation {
        self.inflight_reserved_bytes
            .fetch_add(bytes, Ordering::AcqRel);
        InflightDiskReservation {
            tracker: self.clone(),
            held: bytes,
        }
    }

    pub fn acquire(
        self: &Arc<Self>,
        inode_key: (u64, u64),
        allocated_bytes: u64,
    ) -> OpenFileBytesGuard {
        let mut map = self.open_inodes.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(inode_key)
            .and_modify(|(sz, refs)| {
                *sz = (*sz).max(allocated_bytes);
                *refs = refs.saturating_add(1);
            })
            .or_insert((allocated_bytes, 1));
        drop(map);
        let parent_guard = self
            .parent
            .as_ref()
            .map(|p| Box::new(p.acquire(inode_key, allocated_bytes)));
        OpenFileBytesGuard {
            tracker: self.clone(),
            inode_key,
            _parent_guard: parent_guard,
        }
    }

    pub fn total_bytes(&self) -> u64 {
        let map = self.open_inodes.lock().unwrap_or_else(|e| e.into_inner());
        map.values()
            .fold(0u64, |acc, (sz, _)| acc.saturating_add(*sz))
    }

    /// Sum allocated bytes ONLY for open inodes that are NOT currently present in `linked_inodes`,
    /// accurately charging unlinked (or about-to-be-replaced) open files without double-counting
    /// files already counted on disk.
    pub fn bytes_excluding(&self, linked_inodes: &std::collections::HashSet<(u64, u64)>) -> u64 {
        let map = self.open_inodes.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(k, _)| !linked_inodes.contains(k))
            .fold(0u64, |acc, (_, (sz, _))| acc.saturating_add(*sz))
    }
}

/// RAII share of [`OpenFdDiskTracker::inflight_reserved_bytes`] held by one streaming download.
pub struct InflightDiskReservation {
    tracker: Arc<OpenFdDiskTracker>,
    held: u64,
}

impl InflightDiskReservation {
    /// Bytes this reservation still holds.
    pub fn held_bytes(&self) -> u64 {
        self.held
    }

    /// Give back everything above `bytes`. A reservation only ever shrinks: as downloaded bytes
    /// reach the disk they are counted by directory usage instead, and once the final size is
    /// known the unused remainder is no longer needed.
    pub fn shrink_to(&mut self, bytes: u64) {
        if bytes < self.held {
            self.tracker
                .inflight_reserved_bytes
                .fetch_sub(self.held - bytes, Ordering::AcqRel);
            self.held = bytes;
        }
    }
}

impl Drop for InflightDiskReservation {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

pub struct OpenFileBytesGuard {
    tracker: Arc<OpenFdDiskTracker>,
    inode_key: (u64, u64),
    _parent_guard: Option<Box<OpenFileBytesGuard>>,
}

impl Drop for OpenFileBytesGuard {
    fn drop(&mut self) {
        let mut map = self
            .tracker
            .open_inodes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((_, refs)) = map.get_mut(&self.inode_key) {
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                map.remove(&self.inode_key);
            }
        }
    }
}

pub(crate) fn inode_key_for_metadata(md: &std::fs::Metadata, path: &Path) -> (u64, u64) {
    #[cfg(unix)]
    {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        (md.dev(), md.ino())
    }
    #[cfg(not(unix))]
    {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        path.hash(&mut h);
        (h.finish(), md.len())
    }
}

/// Wrapper around `TcpStream` enforcing `HTTP_STREAM_SEND_TIMEOUT` AND a sliding 15-second
/// minimum throughput floor (`HTTP_MIN_THROUGHPUT_BPS`, excluding server-side rate-limiter waits)
/// so burst-then-trickle slow-drain clients cannot bank early credit to defeat `write_timer` and
/// pin snapshot HTTP slots.
struct WriteTimeoutTcpStream {
    inner: TcpStream,
    window_start: Option<Instant>,
    window_bytes: u64,
    window_pause_ms_baseline: u64,
    rate_limit_pause_ms: Arc<AtomicU64>,
    min_throughput_bps: u64,
    write_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl WriteTimeoutTcpStream {
    fn new(inner: TcpStream, min_throughput_bps: u64, rate_limit_pause_ms: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            window_start: None,
            window_bytes: 0,
            window_pause_ms_baseline: 0,
            rate_limit_pause_ms,
            min_throughput_bps,
            write_timer: None,
        }
    }

    fn check_min_throughput(&mut self) -> std::io::Result<()> {
        let Some(started) = self.window_start else {
            return Ok(());
        };
        let wall_ms = started.elapsed().as_millis() as u64;
        let window_ms = HTTP_THROUGHPUT_WINDOW.as_millis() as u64;
        if wall_ms < window_ms {
            return Ok(());
        }
        let paused_ms = self
            .rate_limit_pause_ms
            .load(Ordering::Acquire)
            .saturating_sub(self.window_pause_ms_baseline);
        let net_ms = wall_ms.saturating_sub(paused_ms);
        if net_ms >= window_ms {
            let min_bytes = self.min_throughput_bps.saturating_mul(net_ms) / 1000;
            if self.window_bytes < min_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "snapshot HTTP client drain throughput below minimum floor",
                ));
            }
            self.window_start = Some(Instant::now());
            self.window_bytes = 0;
            self.window_pause_ms_baseline = self.rate_limit_pause_ms.load(Ordering::Acquire);
        }
        Ok(())
    }
}

impl AsyncRead for WriteTimeoutTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteTimeoutTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.window_start.is_none() {
            self.window_start = Some(Instant::now());
            self.window_pause_ms_baseline = self.rate_limit_pause_ms.load(Ordering::Acquire);
        }
        if let Err(err) = self.check_min_throughput() {
            return Poll::Ready(Err(err));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.window_bytes = self.window_bytes.saturating_add(n as u64);
                self.write_timer = None;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.write_timer = None;
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                let timer = self
                    .write_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(HTTP_STREAM_SEND_TIMEOUT)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "snapshot HTTP client write stalled",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Err(err) = self.check_min_throughput() {
            return Poll::Ready(Err(err));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                self.write_timer = None;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timer = self
                    .write_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(HTTP_STREAM_SEND_TIMEOUT)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "snapshot HTTP client flush stalled",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl WorkloadHttpServer {
    pub async fn start(
        bind_addr: SocketAddr,
        upload_limiter: Arc<RateLimiter>,
    ) -> Result<Arc<Self>> {
        Self::start_with_limits(
            bind_addr,
            upload_limiter,
            None,
            Arc::new(OpenFdDiskTracker::new()),
        )
        .await
    }

    pub async fn start_with_limits(
        bind_addr: SocketAddr,
        upload_limiter: Arc<RateLimiter>,
        egress_limiter: Option<Arc<RateLimiter>>,
        open_fd_tracker: Arc<OpenFdDiskTracker>,
    ) -> Result<Arc<Self>> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let routes: Arc<RwLock<HashMap<String, (PathBuf, PathBuf)>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
        let ip_conns: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let ip_rpm = Arc::new(SnapshotIpRpmLimiter::new());

        let routes_bg = routes.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, peer_addr)) = accepted else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                };
                if !ip_rpm.allow(peer_addr.ip()) {
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nodelay(true);
                let Some(ip_guard) = SnapshotIpConnGuard::try_acquire(
                    &ip_conns,
                    peer_addr.ip(),
                    MAX_HTTP_CONNS_PER_IP,
                ) else {
                    drop(stream);
                    continue;
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(ip_guard);
                    drop(stream);
                    continue;
                };
                let routes_conn = routes_bg.clone();
                let limiter_conn = upload_limiter.clone();
                let egress_conn = egress_limiter.clone();
                let open_tracker_conn = open_fd_tracker.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                let req_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ip_guard = ip_guard;
                    let _permit = permit;
                    if *conn_shutdown.borrow() {
                        return;
                    }
                    let upload_bps = limiter_conn.rate_bps();
                    let egress_bps = egress_conn.as_ref().map_or(0, |l| l.rate_bps());
                    let effective_bps = match (upload_bps, egress_bps) {
                        (0, 0) => 0,
                        (a, 0) => a,
                        (0, b) => b,
                        (a, b) => a.min(b),
                    };
                    let min_throughput_bps = if effective_bps > 0 {
                        HTTP_MIN_THROUGHPUT_BPS
                            .min(effective_bps / (2 * MAX_CONCURRENT_HTTP_CONNS as u64))
                            .max(4096)
                    } else {
                        HTTP_MIN_THROUGHPUT_BPS
                    };
                    let rate_limit_pause_ms = Arc::new(AtomicU64::new(0));
                    let rate_limit_pause_svc = rate_limit_pause_ms.clone();
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let r = routes_conn.clone();
                        let lim = limiter_conn.clone();
                        let egr = egress_conn.clone();
                        let ot = open_tracker_conn.clone();
                        let sh = req_shutdown.clone();
                        let rl_pause = rate_limit_pause_svc.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_snapshot_http(
                                    req,
                                    r,
                                    lim,
                                    egr,
                                    ot,
                                    sh,
                                    rl_pause,
                                    min_throughput_bps,
                                )
                                .await,
                            )
                        }
                    });
                    // Disable HTTP/1.1 keep-alive AND wrap the transport with a write-progress
                    // timeout + sliding rate-limit-aware throughput floor + wall-clock cap so
                    // Slowloris clients cannot pin snapshot slots while throttled honest downloads
                    // succeed.
                    let guarded =
                        WriteTimeoutTcpStream::new(stream, min_throughput_bps, rate_limit_pause_ms);
                    let conn = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HTTP_HEADER_TIMEOUT)
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(guarded), svc);
                    tokio::select! {
                        _ = tokio::time::timeout(HTTP_STREAM_MAX_DURATION, conn) => {}
                        _ = conn_shutdown.changed() => {}
                    }
                });
            }
        });

        Ok(Arc::new(Self {
            local_addr,
            routes,
            shutdown_tx,
        }))
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn register_file(&self, route: &str, root_dir: &Path, rel_path: &str) -> Result<u16> {
        if !route.starts_with('/') || route.len() > 128 || route.contains("..") {
            return Err(WasmError::Policy(format!(
                "invalid HTTP serve route '{route}'"
            )));
        }
        let rel = Path::new(rel_path);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(WasmError::Policy(
                "refusing path traversal in HTTP served file".into(),
            ));
        }
        let canon_root = std::fs::canonicalize(root_dir)?;
        let full = root_dir.join(rel);
        let md = std::fs::symlink_metadata(&full)?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(WasmError::Policy(
                "refusing symlink or non-regular file in HTTP serve".into(),
            ));
        }
        let canon_full = std::fs::canonicalize(&full)?;
        if !canon_full.starts_with(&canon_root) {
            return Err(WasmError::Policy(
                "refusing HTTP served file escaping workload scratch directory".into(),
            ));
        }
        let mut map = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_HTTP_SNAPSHOT_ROUTES && !map.contains_key(route) {
            return Err(WasmError::Policy(
                "maximum served HTTP routes reached".into(),
            ));
        }
        map.insert(route.to_owned(), (canon_root, canon_full));
        Ok(self.local_addr.port())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct ChannelStreamBody {
    rx: mpsc::Receiver<std::io::Result<Frame<Bytes>>>,
}

impl Body for ChannelStreamBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn simple_resp(status: StatusCode, ct: &'static str, body: Bytes) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ct)
        .body(Full::new(body).map_err(|never| match never {}).boxed())
        .unwrap()
}

fn parse_single_byte_range(hdr: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = hdr.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || total_len == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total_len - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

#[allow(clippy::too_many_arguments)]
async fn handle_snapshot_http(
    req: Request<Incoming>,
    routes: Arc<RwLock<HashMap<String, (PathBuf, PathBuf)>>>,
    upload_limiter: Arc<RateLimiter>,
    egress_limiter: Option<Arc<RateLimiter>>,
    open_fd_tracker: Arc<OpenFdDiskTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
    rate_limit_pause_ms: Arc<AtomicU64>,
    min_throughput_bps: u64,
) -> Response<BoxBody> {
    let method = req.method().clone();
    if !matches!(method, Method::GET | Method::HEAD) {
        return simple_resp(StatusCode::METHOD_NOT_ALLOWED, "text/plain", Bytes::new());
    }
    let path = req.uri().path().to_owned();
    let entry = {
        let map = routes.read().unwrap_or_else(|e| e.into_inner());
        map.get(&path).cloned()
    };
    let Some((canon_root, file_path)) = entry else {
        return simple_resp(
            StatusCode::NOT_FOUND,
            "text/plain",
            Bytes::from_static(b"not found"),
        );
    };
    // Validate symlink/containment, open the file with `O_NOFOLLOW`, read its fd metadata, and
    // register its inode in `open_fd_tracker` atomically under `scratch_write_lock()` so a
    // concurrent `pipe_file_write` / `pipe_http_fetch_verified_file` rename or `pipe_file_remove`
    // can NEVER slip between `open()` and `open_fd_tracker.acquire()` (closing the open-FD TOCTOU).
    enum OpenError {
        NotFound,
        Forbidden,
    }
    let open_tracker_bg = open_fd_tracker.clone();
    let file_path_bg = file_path.clone();
    let canon_root_bg = canon_root.clone();
    let opened = tokio::task::spawn_blocking(
        move || -> std::result::Result<(std::fs::File, u64, OpenFileBytesGuard), OpenError> {
            let _read_guard = scratch_write_lock()
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let md = std::fs::symlink_metadata(&file_path_bg).map_err(|_| OpenError::NotFound)?;
            if md.file_type().is_symlink() || !md.is_file() {
                return Err(OpenError::Forbidden);
            }
            let canon_now =
                std::fs::canonicalize(&file_path_bg).map_err(|_| OpenError::NotFound)?;
            if !canon_now.starts_with(&canon_root_bg) {
                return Err(OpenError::Forbidden);
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let file = opts.open(&file_path_bg).map_err(|_| OpenError::NotFound)?;
            let open_md = file.metadata().map_err(|_| OpenError::NotFound)?;
            if !open_md.is_file() {
                return Err(OpenError::Forbidden);
            }
            let total_len = open_md.len();
            let inode_key = inode_key_for_metadata(&open_md, &file_path_bg);
            let alloc_bytes = total_len.div_ceil(4096).max(1).saturating_mul(4096);
            let fd_bytes_guard = open_tracker_bg.acquire(inode_key, alloc_bytes);
            Ok((file, total_len, fd_bytes_guard))
        },
    )
    .await;
    let (std_file, total_len, fd_bytes_guard) = match opened {
        Ok(Ok(v)) => v,
        Ok(Err(OpenError::Forbidden)) => {
            return simple_resp(StatusCode::FORBIDDEN, "text/plain", Bytes::new());
        }
        Ok(Err(OpenError::NotFound)) | Err(_) => {
            return simple_resp(StatusCode::NOT_FOUND, "text/plain", Bytes::new());
        }
    };
    let mut file = tokio::fs::File::from_std(std_file);
    let range_hdr = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let (status, start, len, content_range) = if let Some(ref rh) = range_hdr {
        match parse_single_byte_range(rh, total_len) {
            Some((s, e)) => (
                StatusCode::PARTIAL_CONTENT,
                s,
                e - s + 1,
                Some(format!("bytes {s}-{e}/{total_len}")),
            ),
            None => {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
                    .body(
                        Full::new(Bytes::new())
                            .map_err(|never| match never {})
                            .boxed(),
                    )
                    .unwrap();
            }
        }
    } else {
        (StatusCode::OK, 0, total_len, None)
    };

    if method == Method::HEAD {
        let mut b = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CONTENT_LENGTH, len.to_string());
        if let Some(cr) = content_range {
            b = b.header(header::CONTENT_RANGE, cr);
        }
        return b
            .body(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
    }

    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return simple_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain",
            Bytes::new(),
        );
    }

    // Stream file in 64 KiB chunks with bounded channel backpressure, immediate cancellation on
    // client disconnect (`tx.closed()` / `SendError`) or server shutdown, size- and rate-derived
    // deadline (supporting multi-GiB Solana snapshots while bounding slow transfers), and
    // cancellable per-chunk node upload + workload egress rate limiting.
    let stream_max_duration = snapshot_stream_max_duration(len, min_throughput_bps);
    let (tx, rx) = mpsc::channel::<std::io::Result<Frame<Bytes>>>(4);
    tokio::spawn(async move {
        let _fd_bytes_guard = fd_bytes_guard;
        let deadline = tokio::time::Instant::now() + stream_max_duration;
        let mut remaining = len;
        let mut buf = vec![0u8; HTTP_STREAM_CHUNK_BYTES];
        while remaining > 0 {
            if tx.is_closed() || *shutdown_rx.borrow() {
                break;
            }
            let Some(rem_total) = deadline.checked_duration_since(tokio::time::Instant::now())
            else {
                let _ = tx.try_send(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "snapshot transfer exceeded maximum duration",
                )));
                break;
            };
            let to_read = usize::try_from(remaining)
                .unwrap_or(buf.len())
                .min(buf.len());
            match file.read(&mut buf[..to_read]).await {
                Ok(0) => break,
                Ok(n) => {
                    remaining -= n as u64;
                    let wait_started = Instant::now();
                    let acquired = tokio::select! {
                        _ = async {
                            upload_limiter.acquire(n).await;
                            if let Some(ref egr) = egress_limiter {
                                egr.acquire(n).await;
                            }
                        } => true,
                        _ = tx.closed() => false,
                        _ = shutdown_rx.changed() => false,
                        _ = tokio::time::sleep(rem_total) => false,
                    };
                    if !acquired {
                        break;
                    }
                    let wait_ms = wait_started.elapsed().as_millis() as u64;
                    if wait_ms > 0 {
                        rate_limit_pause_ms.fetch_add(wait_ms, Ordering::Release);
                    }
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    let send_timeout = rem_total.min(HTTP_STREAM_SEND_TIMEOUT);
                    match tokio::time::timeout(send_timeout, tx.send(Ok(Frame::data(chunk)))).await
                    {
                        Ok(Ok(())) => {}
                        _ => break,
                    }
                }
                Err(err) => {
                    let _ = tx.try_send(Err(err));
                    break;
                }
            }
        }
    });

    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len.to_string());
    if let Some(cr) = content_range {
        b = b.header(header::CONTENT_RANGE, cr);
    }
    b.body(ChannelStreamBody { rx }.boxed()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shred_store_bounds_memory_tracks_highest_index_and_evicts_oldest() {
        let mut store = ShredStore::new(64 * 1024);
        let payload = vec![0xabu8; 1024];
        for i in 0..80u32 {
            store.put(100, i, false, &payload).unwrap();
        }
        assert_eq!(store.highest_data_index(100), Some(79));
        let (count, used, puts, evictions) = store.stats();
        assert_eq!(puts, 80);
        assert!(evictions > 0);
        assert!(used <= 64 * 1024);
        assert!(count <= 64);
        assert!(store.get(100, 79, false).is_some());
        assert!(store.get(100, 0, false).is_none());
        // Duplicate puts must be no-ops (no order-queue bloat or premature eviction)
        let before = store.stats();
        for _ in 0..50 {
            store.put(100, 79, false, &payload).unwrap();
        }
        assert_eq!(store.stats(), before);
        assert!(store.get(100, 79, false).is_some());
    }

    #[test]
    fn cluster_kv_clears_only_revoked_owner_keys() {
        let ns = ClusterNamespace::new("solana:testnet".into(), 64 * 1024);
        ns.kv_set_owned("sol-shreds", "port:tvu", b"8001").unwrap();
        ns.kv_set_owned("sol-repair", "port:serve_repair", b"8003")
            .unwrap();
        // Cross-program overwrite isolation: another program cannot hijack an existing owner's key
        assert!(
            ns.kv_set_owned("sol-repair", "port:tvu", b"9999").is_err(),
            "foreign workload must not overwrite another workload's ClusterKv key"
        );
        assert_eq!(ns.kv_get("port:tvu").as_deref(), Some(b"8001".as_slice()));
        // Owner can still update its own key
        ns.kv_set_owned("sol-shreds", "port:tvu", b"8002").unwrap();
        assert_eq!(ns.kv_get("port:tvu").as_deref(), Some(b"8002".as_slice()));
        ns.kv_clear_owner("sol-repair");
        assert_eq!(ns.kv_get("port:tvu").as_deref(), Some(b"8002".as_slice()));
        assert!(ns.kv_get("port:serve_repair").is_none());
    }

    #[test]
    fn shred_store_accounts_per_entry_overhead_against_tiny_shred_flood() {
        let mut store = ShredStore::new(64 * 1024);
        // Tiny 1-byte shreds must charge struct/index overhead (not just 1 byte!) so thousands of
        // tiny shreds cannot exceed the 64 KiB memory budget.
        for i in 0..1000u32 {
            store.put(1, i, false, b"x").unwrap();
        }
        let (count, used, _, evictions) = store.stats();
        assert!(used <= 64 * 1024);
        assert!(
            evictions > 0,
            "tiny shreds must trigger eviction via per-entry overhead accounting"
        );
        assert!(
            count <= 600,
            "count={count} should be tightly bounded by overhead"
        );
    }

    #[test]
    fn byte_range_parser_handles_standard_suffix_and_rejects_invalid() {
        assert_eq!(parse_single_byte_range("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(
            parse_single_byte_range("bytes=500-", 1000),
            Some((500, 999))
        );
        assert_eq!(
            parse_single_byte_range("bytes=-100", 1000),
            Some((900, 999))
        );
        assert_eq!(parse_single_byte_range("bytes=1000-1010", 1000), None);
        assert_eq!(parse_single_byte_range("bytes=10-5", 1000), None);
    }

    #[test]
    fn snapshot_http_per_ip_guard_blocks_slowloris_monopolization() {
        let counts: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let ip_a: IpAddr = "198.51.100.5".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.7".parse().unwrap();
        let mut guards = Vec::new();
        for _ in 0..MAX_HTTP_CONNS_PER_IP {
            guards.push(
                SnapshotIpConnGuard::try_acquire(&counts, ip_a, MAX_HTTP_CONNS_PER_IP).unwrap(),
            );
        }
        assert!(SnapshotIpConnGuard::try_acquire(&counts, ip_a, MAX_HTTP_CONNS_PER_IP).is_none());
        assert!(SnapshotIpConnGuard::try_acquire(&counts, ip_b, MAX_HTTP_CONNS_PER_IP).is_some());
        guards.pop();
        assert!(SnapshotIpConnGuard::try_acquire(&counts, ip_a, MAX_HTTP_CONNS_PER_IP).is_some());
    }

    #[test]
    fn open_fd_disk_tracker_deduplicates_concurrent_readers_by_inode() {
        let tracker = Arc::new(OpenFdDiskTracker::new());
        let g1 = tracker.acquire((1, 42), 64 * 1024 * 1024);
        let g2 = tracker.acquire((1, 42), 64 * 1024 * 1024);
        let g3 = tracker.acquire((1, 99), 16 * 1024 * 1024);
        assert_eq!(tracker.total_bytes(), 80 * 1024 * 1024);
        drop(g1);
        assert_eq!(tracker.total_bytes(), 80 * 1024 * 1024);
        drop(g2);
        assert_eq!(tracker.total_bytes(), 16 * 1024 * 1024);
        drop(g3);
        assert_eq!(tracker.total_bytes(), 0);
    }

    #[test]
    fn inflight_disk_reservation_only_shrinks_and_is_released_on_drop() {
        let tracker = Arc::new(OpenFdDiskTracker::new());
        assert_eq!(tracker.inflight_reserved_bytes(), 0);
        let mut a = tracker.reserve_inflight(1_000);
        let b = tracker.reserve_inflight(500);
        assert_eq!(tracker.inflight_reserved_bytes(), 1_500);

        a.shrink_to(400);
        assert_eq!(a.held_bytes(), 400);
        assert_eq!(tracker.inflight_reserved_bytes(), 900);
        // Growing is not possible: a larger target is ignored.
        a.shrink_to(10_000);
        assert_eq!(a.held_bytes(), 400);
        assert_eq!(tracker.inflight_reserved_bytes(), 900);

        drop(b);
        assert_eq!(tracker.inflight_reserved_bytes(), 400);

        // Released when the holder unwinds, too.
        let tracker_panic = tracker.clone();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = tracker_panic.reserve_inflight(7_000);
            assert_eq!(tracker_panic.inflight_reserved_bytes(), 7_400);
            std::panic::resume_unwind(Box::new("download task died"));
        }));
        assert!(unwound.is_err());
        assert_eq!(tracker.inflight_reserved_bytes(), 400);

        drop(a);
        assert_eq!(tracker.inflight_reserved_bytes(), 0);
    }
}
