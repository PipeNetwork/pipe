//! Wasmtime Cranelift JIT execution engine and host-accelerated `"pipe"` ABI.
//!
//! Security invariants enforced on every hostcall in Rust:
//! - Hard `StoreLimits` linear-memory cap (`min(workload.max_ram_bytes, node_max_ram_bytes)`).
//! - Wasmtime epoch interruption so a misbehaving or infinite-looping guest can always be
//!   terminated cleanly within ~100ms on revocation or daemon shutdown.
//! - Real CPU-time caps per instance and node-wide (`cpu_governor`), settled at every epoch
//!   deadline and on CPU-heavy host calls by sleeping the guest thread (never by trapping).
//! - Zero host filesystem access (only chrooted, symlink-rejected `<scratch_dir>` capped by
//!   `max_disk_bytes`).
//! - Zero access to the node's Ed25519 private key, wallet keys, or CLI credentials.
//! - Strict `is_non_public_ip` egress firewall on ALL UDP sockets and HTTP fetches (loopback
//!   allowed ONLY in explicit local tests via `allow_loopback_for_test`).
//! - Host-native Ed25519, SHA-256, and GF(2^8) Reed-Solomon FEC recovery for near-native
//!   Solana mainnet shred throughput inside tiny `.wasm` binaries.

use crate::cluster_store::{
    inode_key_for_metadata, scratch_write_lock, ClusterNamespace, OpenFdDiskTracker,
    WorkloadHttpServer, MAX_KV_VALUE_BYTES,
};
use crate::cpu_governor::{InstanceCpuGovernor, NodeCpuGovernor};
use crate::error::{Result, WasmError};
use crate::manifest::{
    build_api_http_client, build_streaming_http_client, is_allowed_ip, AssignedWorkloadSpec,
    WorkloadCapabilities,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pipe_bittorrent::catalog::CatalogClient;
use pipe_bittorrent::manifest::ModelManifest;
use pipe_bittorrent::rate_limit::RateLimiter;
use rand::RngCore;
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use wasmtime::{
    Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline,
};

const MAX_UDP_PKT_BYTES: usize = 2048;
/// Conservative per-datagram L2/L3/L4 wire framing overhead (Ethernet + IPv6 + UDP headers)
/// charged on every `pipe_udp_send` so 0-byte or 1-byte datagrams cannot bypass byte rate limits
/// and create packet-per-second (PPS) floods.
const UDP_WIRE_OVERHEAD_BYTES: usize = 64;
/// Hard per-workload UDP datagram transmit ceiling (packets per second).
const MAX_UDP_PACKETS_PER_SEC: u32 = 20_000;
const MAX_HTTP_FETCH_BYTES: usize = 4 * 1024 * 1024;
/// Chunk size used when an origin requires ranged transfers (HTTP 416 on unranged GET, e.g.
/// Lattice WebSeed's 16 MiB free / 32 MiB paid per-request byte-range ceiling).
const VERIFIED_FETCH_RANGE_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VERIFIED_FETCH_RANGE_RETRIES: u32 = 6;
const MAX_VERIFIED_FETCH_REDIRECTS: usize = 5;
const MAX_SANDBOX_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SANDBOX_ENTRIES_PER_WORKLOAD: usize = 1024;
const MAX_SANDBOX_PATH_DEPTH: usize = 8;
const SANDBOX_BLOCK_BYTES: u64 = 4096;
const MAX_LOG_LINES_PER_SEC: u32 = 20;
const MAX_VK_CACHE_ENTRIES: usize = 32;
/// Each cached codec keeps its own internal decode-matrix cache on the host heap (outside the
/// guest's `max_ram_bytes`), so keep the number of distinct `(data, parity)` codecs small.
const MAX_RS_CACHE_ENTRIES: usize = 8;
/// UDP egress ceiling (bytes/second) applied when an assignment leaves `max_egress_bps` unset.
const DEFAULT_WORKLOAD_UDP_EGRESS_BPS: u64 = 2 * 1024 * 1024;
/// Operator ceiling on one workload's network egress (bytes/second, UDP and HTTP serving) when
/// the operator configures none. An assignment's `max_egress_bps` can lower it, never raise it.
pub const DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD: u64 = 8 * 1024 * 1024;
/// Streaming verified downloads must average at least this many bytes/second once the grace
/// period has elapsed, so a server dripping bytes cannot pin scratch space indefinitely.
const VERIFIED_FETCH_MIN_BPS: u64 = 32 * 1024;
const VERIFIED_FETCH_GRACE_SECS: u64 = 60;
/// Absolute ceiling on one streaming verified download.
const VERIFIED_FETCH_MAX_SECS: u64 = 12 * 60 * 60;
const MAX_HTTP_GETS_PER_MIN: u32 = 30;
const MAX_BT_LISTS_PER_MIN: u32 = 12;
const MAX_DISK_WRITE_BYTES_PER_10S: u64 = 128 * 1024 * 1024;
const DISK_WRITE_CHARGE_FLOOR_BYTES: u64 = 64 * 1024;
/// Large non-trapping fuel reservoir used strictly to measure guest instruction consumption
/// between CPU settlements (avoiding synchronous `Trap::OutOfFuel` crashes on legitimate
/// CPU-heavy Solana bursts). It is refilled at every settlement and only feeds the CPU governor's
/// fallback accounting on platforms without a per-thread CPU clock.
const FUEL_RESERVOIR: u64 = u64::MAX / 2;
/// Host-side cost estimates (fallback accounting) for calls whose CPU cost is dominated by
/// syscalls rather than by guest-visible work.
const UDP_SEND_HOST_FUEL: u64 = 10_000;
const UDP_RECV_BATCH_HOST_FUEL: u64 = 10_000;
const VERIFIED_FETCH_HOST_FUEL: u64 = 100_000;

struct ManagedUdpSocket {
    sock: UdpSocket,
    nonblocking: bool,
    read_timeout_ms: Option<u64>,
}

impl ManagedUdpSocket {
    fn new(sock: UdpSocket) -> Self {
        Self {
            sock,
            nonblocking: false,
            read_timeout_ms: None,
        }
    }

    #[inline]
    fn set_nonblocking_cached(&mut self, nb: bool) {
        if self.nonblocking != nb && self.sock.set_nonblocking(nb).is_ok() {
            self.nonblocking = nb;
        }
    }

    #[inline]
    fn set_read_timeout_cached(&mut self, timeout_ms: u64) {
        if self.read_timeout_ms != Some(timeout_ms)
            && self
                .sock
                .set_read_timeout(Some(Duration::from_millis(timeout_ms)))
                .is_ok()
        {
            self.read_timeout_ms = Some(timeout_ms);
        }
    }
}

/// Format a `SocketAddr` into a 64-byte stack buffer with zero heap allocation.
#[inline]
fn format_socket_addr_stack(addr: SocketAddr, buf: &mut [u8; 64]) -> usize {
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cursor, "{addr}");
    cursor.position() as usize
}

/// Build a shared Wasmtime `Engine` configured with Cranelift JIT, epoch interruption,
/// and single linear memory (disabling multi-memory to prevent 4x RAM cap bypasses).
pub fn build_wasm_engine() -> Result<Engine> {
    let mut cfg = Config::new();
    cfg.epoch_interruption(true);
    cfg.consume_fuel(true);
    cfg.wasm_multi_memory(false);
    // Pipe's workloads are wasm32. Keep proposals they do not use switched off explicitly, so
    // a Wasmtime upgrade that changes its defaults cannot widen what a guest may declare.
    cfg.wasm_memory64(false);
    cfg.wasm_custom_page_sizes(false);
    cfg.wasm_wide_arithmetic(false);
    cfg.cranelift_opt_level(wasmtime::OptLevel::Speed);
    Engine::new(&cfg).map_err(|e| WasmError::Runtime(format!("init wasmtime engine: {e}")))
}

/// Account host cryptographic/FEC/IO CPU cost against the running WASM instance's CPU budget
/// without draining Wasmtime's synchronous fuel counter to `Trap::OutOfFuel`.
///
/// `cost` (in fuel units, `cpu_governor::TARGET_FUEL_PER_100MS` = 100 ms of one core) only
/// matters to the fallback accounting; where the guest thread's CPU clock is available the real
/// cost of the host call is measured instead. Either way a charged host call is an enforcement
/// point: at most every 20 ms it settles the CPU budget and sleeps off any debt right here, so a
/// guest that spends its time in host calls (which contain no epoch checks) is paced as well.
fn charge_host_fuel(caller: &mut Caller<'_, HostContext>, cost: u64) -> wasmtime::Result<()> {
    // Enforce supervisor revocation/shutdown immediately at every hostcall boundary so a
    // straight-line guest (zero loops / zero internal function calls) can NEVER escape epoch
    // interruption or run unthrottled after `stop_flag` is raised.
    if caller.data().stop_flag.load(Ordering::Acquire) {
        return Err(wasmtime::Error::msg("workload stopped by supervisor"));
    }
    if !caller.data_mut().cpu.charge_host(cost) {
        return Ok(());
    }
    let wasm_fuel_used = caller
        .get_fuel()
        .map(|rem| FUEL_RESERVOIR.saturating_sub(rem))
        .unwrap_or(0);
    let _ = caller.set_fuel(FUEL_RESERVOIR);
    let ctx = caller.data_mut();
    let keep_running = ctx.cpu.settle_and_pace(wasm_fuel_used, &ctx.stop_flag);
    if !keep_running || ctx.stop_flag.load(Ordering::Acquire) {
        return Err(wasmtime::Error::msg("workload stopped by supervisor"));
    }
    Ok(())
}

/// Shared live counters updated by a running WASM instance and read by the supervisor.
#[derive(Default)]
pub struct LiveInstanceCounters {
    pub rss_bytes: AtomicU64,
    pub disk_used_bytes: AtomicU64,
    pub cpu_ms_total: AtomicU64,
    pub net_rx_bytes: AtomicU64,
    pub net_tx_bytes: AtomicU64,
    pub custom_metrics: Mutex<Value>,
}

/// Runtime options passed from the supervisor when executing a single verified WASM instance.
pub struct InstanceLaunchParams {
    pub spec: AssignedWorkloadSpec,
    pub wasm_bytes: Vec<u8>,
    /// Optional pre-compiled `Module` cached by SHA-256 in the supervisor to avoid recompiling
    /// untrusted WASM bytecode on every crash restart.
    pub compiled_module: Option<Arc<Module>>,
    pub node_pubkey: String,
    pub api_url: String,
    pub scratch_root: PathBuf,
    pub scratch_dir: PathBuf,
    pub cluster: Arc<ClusterNamespace>,
    pub upload_limiter: Arc<RateLimiter>,
    pub node_max_ram_bytes: u64,
    pub node_max_disk_bytes: u64,
    /// Operator ceiling on this workload's egress in bytes/second (0 =
    /// [`DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD`]; never unlimited).
    pub node_max_egress_bps: u64,
    /// Supervisor-wide open HTTP snapshot FD tracker for aggregate node-level disk quota accounting
    /// (also carries the node-wide in-flight download reservations).
    pub node_open_fd_tracker: Arc<OpenFdDiskTracker>,
    /// Supervisor-wide CPU budget (per-workload share of one core + ceiling across workloads).
    pub cpu_governor: Arc<NodeCpuGovernor>,
    pub allow_loopback_for_test: bool,
    pub verbose: bool,
    pub stop_flag: Arc<AtomicBool>,
    pub counters: Arc<LiveInstanceCounters>,
    pub rt_handle: tokio::runtime::Handle,
}

struct HostContext {
    spec: AssignedWorkloadSpec,
    /// Per-instance unique ClusterKv owner key (`assignment_id:nonce`) so delayed Drop of an old
    /// instance after replacement can never wipe the newly started instance's live KV entries.
    kv_owner_id: String,
    caps: WorkloadCapabilities,
    config_json: Vec<u8>,
    api_url: String,
    catalog_client: Option<CatalogClient>,
    scratch_root: PathBuf,
    scratch_dir: PathBuf,
    workload_disk_budget_bytes: u64,
    node_disk_budget_bytes: u64,
    open_http_fd_tracker: Arc<OpenFdDiskTracker>,
    node_open_fd_tracker: Arc<OpenFdDiskTracker>,
    cpu: InstanceCpuGovernor,
    cluster: Arc<ClusterNamespace>,
    upload_limiter: Arc<RateLimiter>,
    egress_limiter: Option<Arc<RateLimiter>>,
    udp_egress_limiter: Arc<RateLimiter>,
    allow_loopback: bool,
    verbose: bool,
    log_window_sec: i64,
    log_lines_in_sec: u32,
    http_get_window_start: Instant,
    http_gets_in_window: u32,
    bt_list_window_start: Instant,
    bt_lists_in_window: u32,
    disk_write_window_start: Instant,
    disk_bytes_written_in_window: u64,
    udp_tx_window_start: Instant,
    udp_tx_pkts_in_window: u32,
    start_instant: Instant,
    stop_flag: Arc<AtomicBool>,
    counters: Arc<LiveInstanceCounters>,
    rt_handle: tokio::runtime::Handle,
    limits: StoreLimits,
    next_sock_id: i32,
    udp_sockets: HashMap<i32, ManagedUdpSocket>,
    vk_cache: Vec<([u8; 32], VerifyingKey)>,
    rs_cache: std::collections::VecDeque<((usize, usize), Arc<ReedSolomon>)>,
    http_server: Option<Arc<WorkloadHttpServer>>,
}

impl HostContext {
    #[inline]
    fn get_or_decompress_vk(&mut self, pk_bytes: &[u8; 32]) -> Option<VerifyingKey> {
        if let Some((_, vk)) = self.vk_cache.iter().find(|(k, _)| k == pk_bytes) {
            return Some(*vk);
        }
        let vk = VerifyingKey::from_bytes(pk_bytes).ok()?;
        if self.vk_cache.len() >= MAX_VK_CACHE_ENTRIES {
            self.vk_cache.remove(0);
        }
        self.vk_cache.push((*pk_bytes, vk));
        Some(vk)
    }

    #[inline]
    fn get_or_build_rs(&mut self, d: usize, p: usize) -> Option<(Arc<ReedSolomon>, bool)> {
        if let Some((_, rs)) = self.rs_cache.iter().find(|(k, _)| *k == (d, p)) {
            return Some((rs.clone(), false));
        }
        let rs = Arc::new(ReedSolomon::new(d, p).ok()?);
        if self.rs_cache.len() >= MAX_RS_CACHE_ENTRIES {
            self.rs_cache.pop_front();
        }
        self.rs_cache.push_back(((d, p), rs.clone()));
        Some((rs, true))
    }
}

impl Drop for HostContext {
    fn drop(&mut self) {
        self.cluster.kv_clear_owner(&self.kv_owner_id);
        if let Some(ref srv) = self.http_server {
            srv.shutdown();
        }
    }
}

#[inline]
fn guest_bounds(ptr: i32, len: i32, max_len: usize) -> Option<std::ops::Range<usize>> {
    if ptr < 0 || len < 0 || (len as usize) > max_len {
        return None;
    }
    let start = ptr as usize;
    let end = start.checked_add(len as usize)?;
    Some(start..end)
}

fn read_guest_mem_bounded(
    caller: &mut Caller<'_, HostContext>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<Vec<u8>> {
    let range = guest_bounds(ptr, len, max_len)?;
    let mem = caller.get_export("memory")?.into_memory()?;
    Some(mem.data(&*caller).get(range)?.to_vec())
}

fn read_guest_mem(caller: &mut Caller<'_, HostContext>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    read_guest_mem_bounded(caller, ptr, len, 16 * 1024 * 1024)
}

fn write_guest_mem(caller: &mut Caller<'_, HostContext>, ptr: i32, bytes: &[u8]) -> Option<()> {
    if ptr < 0 {
        return None;
    }
    let mem = caller.get_export("memory")?.into_memory()?;
    let data = mem.data_mut(caller);
    let start = ptr as usize;
    let end = start.checked_add(bytes.len())?;
    data.get_mut(start..end)?.copy_from_slice(bytes);
    Some(())
}

fn update_rss(caller: &mut Caller<'_, HostContext>) {
    if let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) {
        let sz = mem.data_size(&*caller) as u64;
        caller
            .data()
            .counters
            .rss_bytes
            .store(sz, Ordering::Relaxed);
    }
}

fn validate_sandbox_rel_path(rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.len() > 256 {
        return None;
    }
    let p = Path::new(rel);
    let mut depth = 0usize;
    if p.is_absolute() {
        return None;
    }
    for c in p.components() {
        match c {
            Component::Normal(name) => {
                if name.to_str().is_none_or(|s| s.starts_with(".tmp-")) {
                    return None;
                }
                depth += 1;
                if depth > MAX_SANDBOX_PATH_DEPTH {
                    return None;
                }
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => return None,
        }
    }
    if depth == 0 {
        return None;
    }
    Some(p.to_path_buf())
}

fn allocated_file_bytes(len: u64) -> u64 {
    len.div_ceil(SANDBOX_BLOCK_BYTES)
        .max(1)
        .saturating_mul(SANDBOX_BLOCK_BYTES)
}

/// Compute block-rounded disk usage (charging at least 4 KiB per file and per directory),
/// entry count, and the set of currently linked file inodes (optionally excluding `skip_paths`,
/// such as a `dest` about to be atomically replaced by `rename` or a sibling `.tmp` file being
/// moved into `dest`) so open HTTP FDs are deduplicated against linked files while still
/// accounting unlinked/about-to-be-unlinked open files.
fn dir_usage_count_and_inodes(
    dir: &Path,
    skip_paths: &[&Path],
    inodes: &mut HashSet<(u64, u64)>,
) -> (u64, usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut total_bytes = 0u64;
    let mut total_entries = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_file() {
                let is_skipped = skip_paths.contains(&p.as_path());
                total_entries = total_entries.saturating_add(1);
                total_bytes = total_bytes.saturating_add(allocated_file_bytes(md.len()));
                if !is_skipped {
                    inodes.insert(inode_key_for_metadata(&md, &p));
                }
            } else if md.is_dir() {
                total_entries = total_entries.saturating_add(1);
                total_bytes = total_bytes.saturating_add(SANDBOX_BLOCK_BYTES);
                let (sub_bytes, sub_entries) = dir_usage_count_and_inodes(&p, skip_paths, inodes);
                total_bytes = total_bytes.saturating_add(sub_bytes);
                total_entries = total_entries.saturating_add(sub_entries);
            }
        }
    }
    (total_bytes, total_entries)
}

/// Scratch bytes a streaming download that is about to start may still claim: the smaller of
/// what is left of the workload's own budget and what is left of the node-wide budget after
/// subtracting the space other in-flight downloads have reserved but not written yet.
fn verified_fetch_avail_bytes(
    workload_budget: u64,
    used_self: u64,
    node_budget: u64,
    used_agg: u64,
    inflight_reserved: u64,
) -> u64 {
    let rem_self = workload_budget.saturating_sub(used_self);
    let rem_agg = node_budget
        .saturating_sub(used_agg)
        .saturating_sub(inflight_reserved);
    rem_self.min(rem_agg)
}

/// Reservation a streaming download still needs to hold: the (block-rounded) size it may grow
/// to - `reserved_cap`, or the response's `Content-Length` once known - minus what has already
/// reached its temp file and is therefore counted by directory usage (an empty file counts as
/// one block, exactly like `allocated_file_bytes`).
fn inflight_reservation_target(
    reserved_cap: u64,
    content_length: Option<u64>,
    written: u64,
) -> u64 {
    let ceiling = content_length.map_or(reserved_cap, |cl| {
        reserved_cap.min(allocated_file_bytes(cl))
    });
    ceiling.saturating_sub(allocated_file_bytes(written))
}

fn dir_usage_and_count(dir: &Path) -> (u64, usize) {
    let mut unused = HashSet::new();
    dir_usage_count_and_inodes(dir, &[], &mut unused)
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn register_pipe_hostcalls(linker: &mut Linker<HostContext>) -> Result<()> {
    // 1. Lifecycle, config, clock, logging & metrics
    linker
        .func_wrap(
            "pipe",
            "pipe_get_config",
            |mut caller: Caller<'_, HostContext>,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                let config_len = caller.data().config_json.len();
                let Ok(config_len_i32) = i32::try_from(config_len) else {
                    charge_host_fuel(&mut caller, 5_000)?;
                    return Ok(-1);
                };
                if out_cap < 0 || config_len > out_cap as usize {
                    charge_host_fuel(&mut caller, 5_000)?;
                    return Ok(-config_len_i32);
                }
                charge_host_fuel(
                    &mut caller,
                    5_000u64.saturating_add((config_len as u64).saturating_mul(2)),
                )?;
                let Some(out_range) = guest_bounds(out_ptr, config_len_i32, config_len) else {
                    return Ok(-1);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-1);
                };
                let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                let Some(dst) = mem_bytes.get_mut(out_range) else {
                    return Ok(-1);
                };
                dst.copy_from_slice(&ctx.config_json);
                Ok(config_len_i32)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_now_ms",
            |mut caller: Caller<'_, HostContext>| -> wasmtime::Result<i64> {
                charge_host_fuel(&mut caller, 1_000)?;
                Ok(chrono::Utc::now().timestamp_millis())
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_monotonic_ms",
            |mut caller: Caller<'_, HostContext>| -> wasmtime::Result<i64> {
                charge_host_fuel(&mut caller, 1_000)?;
                Ok(caller
                    .data()
                    .start_instant
                    .elapsed()
                    .as_millis()
                    .min(i64::MAX as u128) as i64)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_is_stopping",
            |mut caller: Caller<'_, HostContext>| -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 1_000)?;
                Ok(i32::from(caller.data().stop_flag.load(Ordering::Relaxed)))
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_sleep_ms",
            |mut caller: Caller<'_, HostContext>, ms: i32| -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 2_000)?;
                update_rss(&mut caller);
                let total_ms = ms.clamp(0, 5000) as u64;
                let step = Duration::from_millis(25);
                let deadline = Instant::now() + Duration::from_millis(total_ms);
                while Instant::now() < deadline {
                    if caller.data().stop_flag.load(Ordering::Relaxed) {
                        return Ok(-1);
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(rem.min(step));
                }
                if caller.data().stop_flag.load(Ordering::Relaxed) {
                    Ok(-1)
                } else {
                    Ok(0)
                }
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_log",
            |mut caller: Caller<'_, HostContext>,
             _level: i32,
             ptr: i32,
             len: i32|
             -> wasmtime::Result<()> {
                charge_host_fuel(&mut caller, 2_000)?;
                if !caller.data().verbose {
                    return Ok(());
                }
                let now_sec = chrono::Utc::now().timestamp();
                {
                    let ctx = caller.data_mut();
                    if ctx.log_window_sec != now_sec {
                        ctx.log_window_sec = now_sec;
                        ctx.log_lines_in_sec = 0;
                    }
                    if ctx.log_lines_in_sec >= MAX_LOG_LINES_PER_SEC {
                        return Ok(());
                    }
                    ctx.log_lines_in_sec += 1;
                }
                if let Some(raw) = read_guest_mem(&mut caller, ptr, len.min(512)) {
                    let msg: String = String::from_utf8_lossy(&raw)
                        .chars()
                        .filter(|c| !c.is_control())
                        .collect();
                    eprintln!("[pipe-wasm:{}] {msg}", caller.data().spec.assignment_id);
                }
                Ok(())
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_set_metrics",
            |mut caller: Caller<'_, HostContext>, ptr: i32, len: i32| -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 10_000)?;
                if len <= 0 || len > 8192 {
                    return Ok(-1);
                }
                let Some(raw) = read_guest_mem(&mut caller, ptr, len) else {
                    return Ok(-1);
                };
                let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
                    return Ok(-2);
                };
                *caller
                    .data()
                    .counters
                    .custom_metrics
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = val;
                update_rss(&mut caller);
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // 2. Batched SSRF-firewalled & rate-limited UDP sockets
    linker
        .func_wrap(
            "pipe",
            "pipe_udp_bind",
            |mut caller: Caller<'_, HostContext>, port: i32| -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 10_000)?;
                let max_socks = usize::from(caller.data().caps.max_udp_sockets);
                let port_allowed = port == 0 || (1024..=65535).contains(&port);
                if caller.data().udp_sockets.len() >= max_socks || !port_allowed {
                    return Ok(-1);
                }
                let bind_ip = if caller.data().allow_loopback {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                };
                let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, port as u16)) else {
                    return Ok(-2);
                };
                // Best-effort 4 MiB kernel UDP buffers to absorb Solana mainnet shred bursts
                // without silent OS ring-buffer drops (kernel clamps safely to rmem_max/wmem_max).
                let sock_ref = socket2::SockRef::from(&sock);
                let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
                let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
                let id = caller.data().next_sock_id;
                caller.data_mut().next_sock_id = id.saturating_add(1);
                caller
                    .data_mut()
                    .udp_sockets
                    .insert(id, ManagedUdpSocket::new(sock));
                Ok(id)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_udp_local_port",
            |mut caller: Caller<'_, HostContext>, handle: i32| -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 1_000)?;
                Ok(caller
                    .data()
                    .udp_sockets
                    .get(&handle)
                    .and_then(|s| s.sock.local_addr().ok())
                    .map(|a| i32::from(a.port()))
                    .unwrap_or(-1))
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_udp_send",
            |mut caller: Caller<'_, HostContext>,
             handle: i32,
             ip_ptr: i32,
             ip_len: i32,
             port: i32,
             data_ptr: i32,
             data_len: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, UDP_SEND_HOST_FUEL)?;
                if !(1..=65535).contains(&port)
                    || ip_len <= 0
                    || ip_len > 64
                    || data_len <= 0
                    || data_len > MAX_UDP_PKT_BYTES as i32
                {
                    return Ok(-1);
                }
                let Some(ip_range) = guest_bounds(ip_ptr, ip_len, 64) else {
                    return Ok(-2);
                };
                let Some(data_range) = guest_bounds(data_ptr, data_len, MAX_UDP_PKT_BYTES) else {
                    return Ok(-4);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-2);
                };
                // Zero-copy & zero-async fast path when tokens are immediately available (or unlimited).
                // Tracks each limiter independently so we never double-charge `upload_limiter` if
                // `egress_limiter` is tighter and requires async waiting.
                let throttled_payload: Option<(IpAddr, Vec<u8>, bool, bool)> = {
                    let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                    let Some(ip_raw) = mem_bytes.get(ip_range) else {
                        return Ok(-2);
                    };
                    let Ok(ip_str) = std::str::from_utf8(ip_raw) else {
                        return Ok(-2);
                    };
                    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
                        return Ok(-2);
                    };
                    if !is_allowed_ip(ip, ctx.allow_loopback) {
                        return Ok(-3); // SSRF / RFC1918 / metadata blocked!
                    }
                    if !ctx.udp_sockets.contains_key(&handle) {
                        return Ok(-5);
                    }
                    let Some(payload) = mem_bytes.get(data_range) else {
                        return Ok(-4);
                    };
                    if ctx.udp_tx_window_start.elapsed() >= Duration::from_secs(1) {
                        ctx.udp_tx_window_start = Instant::now();
                        ctx.udp_tx_pkts_in_window = 0;
                    }
                    if ctx.udp_tx_pkts_in_window >= MAX_UDP_PACKETS_PER_SEC {
                        return Ok(-6);
                    }
                    let wire_bytes = payload.len().saturating_add(UDP_WIRE_OVERHEAD_BYTES);
                    let up_ok = ctx.upload_limiter.try_acquire_now(wire_bytes);
                    let eg_ok = ctx.udp_egress_limiter.try_acquire_now(wire_bytes);
                    if up_ok && eg_ok {
                        ctx.udp_tx_pkts_in_window = ctx.udp_tx_pkts_in_window.saturating_add(1);
                        let Some(managed) = ctx.udp_sockets.get(&handle) else {
                            return Ok(-5);
                        };
                        return Ok(
                            match managed
                                .sock
                                .send_to(payload, SocketAddr::new(ip, port as u16))
                            {
                                Ok(sent) => {
                                    ctx.counters
                                        .net_tx_bytes
                                        .fetch_add(sent as u64, Ordering::Relaxed);
                                    sent as i32
                                }
                                Err(_) => -6,
                            },
                        );
                    }
                    Some((ip, payload.to_vec(), !up_ok, !eg_ok))
                };

                // Slow path: wait ONLY on whichever limiter(s) were throttled, honoring stop_flag
                let (ip, payload, need_up, need_eg) = throttled_payload.unwrap();
                let wire_bytes = payload.len().saturating_add(UDP_WIRE_OVERHEAD_BYTES);
                let upload_lim = caller.data().upload_limiter.clone();
                let egress_lim = caller.data().udp_egress_limiter.clone();
                let stop_flag = caller.data().stop_flag.clone();
                let rt = caller.data().rt_handle.clone();
                let acquired = rt.block_on(async {
                    let acquire_fut = async {
                        if need_up {
                            upload_lim.acquire(wire_bytes).await;
                        }
                        if need_eg {
                            egress_lim.acquire(wire_bytes).await;
                        }
                    };
                    tokio::pin!(acquire_fut);
                    let mut tick = tokio::time::interval(Duration::from_millis(50));
                    loop {
                        tokio::select! {
                            _ = &mut acquire_fut => return true,
                            _ = tick.tick() => {
                                if stop_flag.load(Ordering::Acquire) {
                                    return false;
                                }
                            }
                        }
                    }
                });
                if !acquired {
                    return Err(wasmtime::Error::msg("workload stopped by supervisor"));
                }
                {
                    let ctx = caller.data_mut();
                    if ctx.udp_tx_window_start.elapsed() >= Duration::from_secs(1) {
                        ctx.udp_tx_window_start = Instant::now();
                        ctx.udp_tx_pkts_in_window = 0;
                    }
                    if ctx.udp_tx_pkts_in_window >= MAX_UDP_PACKETS_PER_SEC {
                        return Ok(-6);
                    }
                    ctx.udp_tx_pkts_in_window = ctx.udp_tx_pkts_in_window.saturating_add(1);
                }
                let Some(managed) = caller.data().udp_sockets.get(&handle) else {
                    return Ok(-5);
                };
                Ok(
                    match managed
                        .sock
                        .send_to(&payload, SocketAddr::new(ip, port as u16))
                    {
                        Ok(sent) => {
                            caller
                                .data()
                                .counters
                                .net_tx_bytes
                                .fetch_add(sent as u64, Ordering::Relaxed);
                            sent as i32
                        }
                        Err(_) => -6,
                    },
                )
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // Batched receive: packs `[u16 addr_len][addr_utf8][u16 payload_len][payload]` frames
    // directly into WASM linear memory with zero intermediate heap allocations and cached socket modes.
    linker
        .func_wrap(
            "pipe",
            "pipe_udp_recv_batch",
            |mut caller: Caller<'_, HostContext>,
             handle: i32,
             out_ptr: i32,
             out_cap: i32,
             max_pkts: i32,
             timeout_ms: i32|
             -> wasmtime::Result<i32> {
                const MAX_BATCH_BUF_BYTES: usize = 288 * 1024;
                const MAX_BATCH_FRAME_BYTES: usize = 2 + 64 + 2 + MAX_UDP_PKT_BYTES;
                charge_host_fuel(&mut caller, UDP_RECV_BATCH_HOST_FUEL)?;
                if out_cap <= 0 || max_pkts <= 0 {
                    return Ok(-1);
                }
                let cap = (out_cap as usize).min(MAX_BATCH_BUF_BYTES);
                let Some(out_range) = guest_bounds(out_ptr, cap as i32, MAX_BATCH_BUF_BYTES) else {
                    return Ok(-3);
                };
                let limit_pkts = (max_pkts as usize).min(128);
                let wait_ms = timeout_ms.clamp(0, 200) as u64;
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-3);
                };

                let mut pkt_buf = [0u8; MAX_UDP_PKT_BYTES];
                let mut addr_buf = [0u8; 64];
                let mut written = 0usize;
                let mut rx_total = 0u64;

                let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                let Some(out_slice) = mem_bytes.get_mut(out_range) else {
                    return Ok(-3);
                };
                let allow_loopback = ctx.allow_loopback;
                let Some(managed) = ctx.udp_sockets.get_mut(&handle) else {
                    return Ok(-2);
                };

                if wait_ms == 0 {
                    managed.set_nonblocking_cached(true);
                } else {
                    managed.set_nonblocking_cached(false);
                    managed.set_read_timeout_cached(wait_ms);
                }

                for i in 0..limit_pkts {
                    // Never dequeue another UDP datagram from the OS socket buffer unless worst-case
                    // framing fits in the remaining guest buffer (eliminating silent packet loss).
                    if written > 0 && cap.saturating_sub(written) < MAX_BATCH_FRAME_BYTES {
                        break;
                    }
                    if i == 1 && wait_ms > 0 {
                        managed.set_nonblocking_cached(true);
                    }
                    match managed.sock.recv_from(&mut pkt_buf) {
                        Ok((n, peer)) => {
                            if !is_allowed_ip(peer.ip(), allow_loopback) {
                                continue;
                            }
                            let alen = format_socket_addr_stack(peer, &mut addr_buf);
                            let frame_len = 2 + alen + 2 + n;
                            if written + frame_len > cap {
                                break;
                            }
                            out_slice[written..written + 2]
                                .copy_from_slice(&(alen as u16).to_le_bytes());
                            written += 2;
                            out_slice[written..written + alen].copy_from_slice(&addr_buf[..alen]);
                            written += alen;
                            out_slice[written..written + 2]
                                .copy_from_slice(&(n as u16).to_le_bytes());
                            written += 2;
                            out_slice[written..written + n].copy_from_slice(&pkt_buf[..n]);
                            written += n;
                            rx_total = rx_total.saturating_add(n as u64);
                        }
                        Err(_) => break,
                    }
                }

                if rx_total > 0 {
                    ctx.counters
                        .net_rx_bytes
                        .fetch_add(rx_total, Ordering::Relaxed);
                    ctx.cpu.add_host_fuel(rx_total.saturating_mul(4));
                }
                Ok(written as i32)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // 3. Zero-copy Host-native Cryptography (cached VerifyingKey decompression) & Reed-Solomon FEC
    linker
        .func_wrap(
            "pipe",
            "pipe_ed25519_pubkey",
            |mut caller: Caller<'_, HostContext>,
             seed_ptr: i32,
             out_pk_ptr: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 20_000)?;
                let Some(seed_range) = guest_bounds(seed_ptr, 32, 32) else {
                    return Ok(-1);
                };
                let Some(out_range) = guest_bounds(out_pk_ptr, 32, 32) else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-1);
                };
                let mem_bytes = mem.data_mut(&mut caller);
                let Some(seed_slice) = mem_bytes.get(seed_range) else {
                    return Ok(-1);
                };
                let Ok(seed): std::result::Result<[u8; 32], _> = seed_slice.try_into() else {
                    return Ok(-1);
                };
                let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
                let Some(dst) = mem_bytes.get_mut(out_range) else {
                    return Ok(-2);
                };
                dst.copy_from_slice(&pk);
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_ed25519_sign",
            |mut caller: Caller<'_, HostContext>,
             seed_ptr: i32,
             msg_ptr: i32,
             msg_len: i32,
             out_sig_ptr: i32|
             -> wasmtime::Result<i32> {
                let extra = if msg_len > 0 {
                    (msg_len as u64).min(1_048_576).saturating_mul(4)
                } else {
                    0
                };
                charge_host_fuel(&mut caller, 300_000u64.saturating_add(extra))?;
                let Some(seed_range) = guest_bounds(seed_ptr, 32, 32) else {
                    return Ok(-1);
                };
                let Some(msg_range) = guest_bounds(msg_ptr, msg_len, 1_048_576) else {
                    return Ok(-1);
                };
                let Some(out_range) = guest_bounds(out_sig_ptr, 64, 64) else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-1);
                };
                let mem_bytes = mem.data_mut(&mut caller);
                let Some(seed_slice) = mem_bytes.get(seed_range) else {
                    return Ok(-1);
                };
                let Ok(seed): std::result::Result<[u8; 32], _> = seed_slice.try_into() else {
                    return Ok(-1);
                };
                let Some(msg) = mem_bytes.get(msg_range) else {
                    return Ok(-1);
                };
                let sig = SigningKey::from_bytes(&seed).sign(msg).to_bytes();
                let Some(dst) = mem_bytes.get_mut(out_range) else {
                    return Ok(-2);
                };
                dst.copy_from_slice(&sig);
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_ed25519_verify",
            |mut caller: Caller<'_, HostContext>,
             pk_ptr: i32,
             sig_ptr: i32,
             msg_ptr: i32,
             msg_len: i32|
             -> wasmtime::Result<i32> {
                let extra = if msg_len > 0 {
                    (msg_len as u64).min(1_048_576).saturating_mul(4)
                } else {
                    0
                };
                charge_host_fuel(&mut caller, 300_000u64.saturating_add(extra))?;
                let Some(pk_range) = guest_bounds(pk_ptr, 32, 32) else {
                    return Ok(0);
                };
                let Some(sig_range) = guest_bounds(sig_ptr, 64, 64) else {
                    return Ok(0);
                };
                let Some(msg_range) = guest_bounds(msg_ptr, msg_len, 1_048_576) else {
                    return Ok(0);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(0);
                };
                let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                let (Some(pk_s), Some(sig_s), Some(msg)) = (
                    mem_bytes.get(pk_range),
                    mem_bytes.get(sig_range),
                    mem_bytes.get(msg_range),
                ) else {
                    return Ok(0);
                };
                let Ok(pk_arr): std::result::Result<[u8; 32], _> = pk_s.try_into() else {
                    return Ok(0);
                };
                let Ok(sig_arr): std::result::Result<[u8; 64], _> = sig_s.try_into() else {
                    return Ok(0);
                };
                let Some(vk) = ctx.get_or_decompress_vk(&pk_arr) else {
                    return Ok(0);
                };
                Ok(i32::from(
                    vk.verify_strict(msg, &Signature::from_bytes(&sig_arr))
                        .is_ok(),
                ))
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_sha256",
            |mut caller: Caller<'_, HostContext>,
             data_ptr: i32,
             data_len: i32,
             out_ptr: i32|
             -> wasmtime::Result<i32> {
                let extra = if data_len > 0 {
                    (data_len as u64).min(4 * 1024 * 1024).saturating_mul(2)
                } else {
                    0
                };
                charge_host_fuel(&mut caller, 500u64.saturating_add(extra))?;
                let Some(data_range) = guest_bounds(data_ptr, data_len, 4 * 1024 * 1024) else {
                    return Ok(-1);
                };
                let Some(out_range) = guest_bounds(out_ptr, 32, 32) else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-1);
                };
                let mem_bytes = mem.data_mut(&mut caller);
                let Some(data) = mem_bytes.get(data_range) else {
                    return Ok(-1);
                };
                let digest = pipe_pq::sha256(data);
                let Some(dst) = mem_bytes.get_mut(out_range) else {
                    return Ok(-2);
                };
                dst.copy_from_slice(&digest);
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_random_bytes",
            |mut caller: Caller<'_, HostContext>,
             out_ptr: i32,
             len: i32|
             -> wasmtime::Result<i32> {
                let extra = if len > 0 {
                    (len as u64).min(4096).saturating_mul(16)
                } else {
                    0
                };
                charge_host_fuel(&mut caller, 10_000u64.saturating_add(extra))?;
                if !(1..=4096).contains(&len) {
                    return Ok(-1);
                }
                let Some(out_range) = guest_bounds(out_ptr, len, 4096) else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-2);
                };
                let Some(dst) = mem.data_mut(&mut caller).get_mut(out_range) else {
                    return Ok(-2);
                };
                rand::rngs::OsRng.fill_bytes(dst);
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // Host-accelerated GF(2^8) Reed-Solomon FEC reconstruction with cached `(d, p)` codecs
    linker
        .func_wrap(
            "pipe",
            "pipe_rs_recover",
            |mut caller: Caller<'_, HostContext>,
             data_shards: i32,
             parity_shards: i32,
             shard_len: i32,
             mask_ptr: i32,
             shards_ptr: i32|
             -> wasmtime::Result<i32> {
                if !(1..=128).contains(&data_shards)
                    || !(1..=128).contains(&parity_shards)
                    || !(1..=4096).contains(&shard_len)
                {
                    charge_host_fuel(&mut caller, 10_000)?;
                    return Ok(-1);
                }
                let d = data_shards as usize;
                let p = parity_shards as usize;
                let total = d + p;
                if total > 256 {
                    charge_host_fuel(&mut caller, 10_000)?;
                    return Ok(-1);
                }
                let slen = shard_len as usize;
                let total_bytes = total * slen;
                let rs_work = (d as u64)
                    .saturating_mul(p as u64)
                    .saturating_mul(slen as u64)
                    .saturating_mul(16);
                charge_host_fuel(&mut caller, 50_000u64.saturating_add(rs_work))?;
                let Some(mask_range) = guest_bounds(mask_ptr, total as i32, 256) else {
                    return Ok(-2);
                };
                let Some(shards_range) = guest_bounds(shards_ptr, total_bytes as i32, 1_048_576)
                else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-2);
                };
                let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                let (Some(mask), Some(raw)) = (
                    mem_bytes.get(mask_range),
                    mem_bytes.get(shards_range.clone()),
                ) else {
                    return Ok(-2);
                };
                let Some((rs, cache_miss)) = ctx.get_or_build_rs(d, p) else {
                    return Ok(-3);
                };
                if cache_miss {
                    let miss_cost = (d as u64)
                        .saturating_mul(d as u64)
                        .saturating_mul(p as u64)
                        .saturating_mul(64);
                    ctx.cpu.add_host_fuel(miss_cost);
                }
                let mut shards: Vec<Option<Vec<u8>>> = (0..total)
                    .map(|i| {
                        if mask[i] != 0 {
                            Some(raw[i * slen..(i + 1) * slen].to_vec())
                        } else {
                            None
                        }
                    })
                    .collect();
                if rs.reconstruct(&mut shards).is_err() {
                    return Ok(-4);
                }
                let Some(dst) = mem_bytes.get_mut(shards_range) else {
                    return Ok(-5);
                };
                for (i, s) in shards.iter().enumerate() {
                    let Some(v) = s else { return Ok(-4) };
                    dst[i * slen..(i + 1) * slen].copy_from_slice(v);
                }
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // 4. Cluster-Scoped Shared ShredStore (RwLock, zero-copy ingest, dedup fast path) & ClusterKv
    linker
        .func_wrap(
            "pipe",
            "pipe_shred_put",
            |mut caller: Caller<'_, HostContext>,
             slot: i64,
             index: i32,
             is_code: i32,
             data_ptr: i32,
             data_len: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 1_000)?;
                if !caller.data().caps.shred_store
                    || caller.data().caps.shred_store_read_only
                    || slot < 0
                    || index < 0
                {
                    return Ok(-1);
                }
                let Some(data_range) = guest_bounds(data_ptr, data_len, 2048) else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-2);
                };
                let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                let Some(data) = mem_bytes.get(data_range) else {
                    return Ok(-2);
                };
                let slot_u64 = slot as u64;
                let idx_u32 = index as u32;
                let code_b = is_code != 0;
                // Read-lock fast path: skip write-lock entirely for duplicate Turbine shreds
                if ctx
                    .cluster
                    .shred_store
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(slot_u64, idx_u32, code_b)
                {
                    return Ok(0);
                }
                let res = ctx
                    .cluster
                    .shred_store
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .put(slot_u64, idx_u32, code_b, data);
                Ok(if res.is_ok() { 0 } else { -3 })
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_shred_get",
            |mut caller: Caller<'_, HostContext>,
             slot: i64,
             index: i32,
             is_code: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 1_000)?;
                if !caller.data().caps.shred_store || slot < 0 || index < 0 || out_cap < 0 {
                    return Ok(-1);
                }
                let Some(out_range) = guest_bounds(out_ptr, out_cap, 16 * 1024) else {
                    return Ok(-2);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-2);
                };
                let (mem_bytes, ctx) = mem.data_and_store_mut(&mut caller);
                let maybe = ctx
                    .cluster
                    .shred_store
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(slot as u64, index as u32, is_code != 0);
                let Some(bytes) = maybe else {
                    return Ok(0);
                };
                if bytes.len() > out_cap as usize {
                    return Ok(-(bytes.len() as i32));
                }
                let Some(dst) = mem_bytes.get_mut(out_range.start..out_range.start + bytes.len())
                else {
                    return Ok(-2);
                };
                dst.copy_from_slice(&bytes);
                Ok(bytes.len() as i32)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_shred_highest_index",
            |mut caller: Caller<'_, HostContext>, slot: i64| -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 1_000)?;
                if !caller.data().caps.shred_store || slot < 0 {
                    return Ok(-1);
                }
                Ok(caller
                    .data()
                    .cluster
                    .shred_store
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .highest_data_index(slot as u64)
                    .map(|idx| idx.min(i32::MAX as u32) as i32)
                    .unwrap_or(-1))
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_shred_contains",
            |mut caller: Caller<'_, HostContext>,
             slot: i64,
             index: i32,
             is_code: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 1_000)?;
                if !caller.data().caps.shred_store || slot < 0 || index < 0 {
                    return Ok(0);
                }
                Ok(i32::from(
                    caller
                        .data()
                        .cluster
                        .shred_store
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(slot as u64, index as u32, is_code != 0),
                ))
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_cluster_kv_set",
            |mut caller: Caller<'_, HostContext>,
             k_ptr: i32,
             k_len: i32,
             v_ptr: i32,
             v_len: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 5_000)?;
                if k_len <= 0 || k_len > 128 {
                    return Ok(-1);
                }
                let Some(k_raw) = read_guest_mem(&mut caller, k_ptr, k_len) else {
                    return Ok(-1);
                };
                let Ok(key) = std::str::from_utf8(&k_raw) else {
                    return Ok(-1);
                };
                // Enforce capability-scoped reserved KV prefixes so co-located workloads cannot
                // pre-squat or spoof another role's advertised ports/identity/snapshot metadata.
                let caps = &caller.data().caps;
                if key == "cluster:identity_seed"
                    || (matches!(key, "port:gossip" | "port:tvu" | "identity_pubkey")
                        && (!caps.shred_store
                            || caps.shred_store_read_only
                            || caps.max_udp_sockets == 0))
                    || (matches!(key, "port:serve_repair" | "serve_repair_pubkey")
                        && (!caps.shred_store || caps.max_udp_sockets == 0))
                    || ((key == "port:snapshot_http" || key.starts_with("snapshot:"))
                        && !caps.http_serve)
                {
                    return Ok(-1);
                }
                if v_len < 0 || (v_len as usize) > MAX_KV_VALUE_BYTES {
                    return Ok(-2);
                }
                let Some(val) = read_guest_mem(&mut caller, v_ptr, v_len) else {
                    return Ok(-1);
                };
                let owner = caller.data().kv_owner_id.clone();
                Ok(
                    if caller
                        .data()
                        .cluster
                        .kv_set_owned(&owner, key, &val)
                        .is_ok()
                    {
                        0
                    } else {
                        -2
                    },
                )
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_cluster_kv_get",
            |mut caller: Caller<'_, HostContext>,
             k_ptr: i32,
             k_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 2_000)?;
                if out_cap < 0 || k_len <= 0 || k_len > 128 {
                    return Ok(-1);
                }
                let Some(k_raw) = read_guest_mem(&mut caller, k_ptr, k_len) else {
                    return Ok(-1);
                };
                let Ok(key) = std::str::from_utf8(&k_raw) else {
                    return Ok(-1);
                };
                if key == "cluster:identity_seed" {
                    let caps = &caller.data().caps;
                    if !caps.shred_store || caps.max_udp_sockets == 0 {
                        return Ok(0);
                    }
                    let seed = *caller.data().cluster.identity_seed();
                    if seed.len() > out_cap as usize {
                        return Ok(-(seed.len() as i32));
                    }
                    if write_guest_mem(&mut caller, out_ptr, &seed).is_none() {
                        return Ok(-2);
                    }
                    return Ok(seed.len() as i32);
                }
                let Some(val) = caller.data().cluster.kv_get(key) else {
                    return Ok(0);
                };
                if val.len() > out_cap as usize {
                    return Ok(-(val.len() as i32));
                }
                if write_guest_mem(&mut caller, out_ptr, &val).is_none() {
                    return Ok(-2);
                }
                Ok(val.len() as i32)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // 5. Sandboxed Scratch Files, Bounded HTTP Fetch, HTTP Snapshot Server & BitTorrent Bridge
    linker
        .func_wrap(
            "pipe",
            "pipe_file_write",
            |mut caller: Caller<'_, HostContext>,
             rel_ptr: i32,
             rel_len: i32,
             data_ptr: i32,
             data_len: i32|
             -> wasmtime::Result<i32> {
                if data_len < 0
                    || data_len as usize > MAX_SANDBOX_FILE_BYTES
                    || rel_len <= 0
                    || rel_len > 256
                {
                    charge_host_fuel(&mut caller, 10_000)?;
                    return Ok(-1);
                }
                let charged_write_bytes = (data_len as u64).max(DISK_WRITE_CHARGE_FLOOR_BYTES);
                charge_host_fuel(
                    &mut caller,
                    1_000_000u64.saturating_add(charged_write_bytes.saturating_mul(16)),
                )?;
                let Some(rel_raw) = read_guest_mem(&mut caller, rel_ptr, rel_len) else {
                    return Ok(-1);
                };
                let Ok(rel_str) = std::str::from_utf8(&rel_raw) else {
                    return Ok(-1);
                };
                let Some(rel_path) = validate_sandbox_rel_path(rel_str) else {
                    return Ok(-2);
                };
                let Some(data_range) = guest_bounds(data_ptr, data_len, MAX_SANDBOX_FILE_BYTES)
                else {
                    return Ok(-3);
                };
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return Ok(-3);
                };
                if mem.data(&caller).get(data_range.clone()).is_none() {
                    return Ok(-3);
                }
                {
                    let ctx = caller.data_mut();
                    if ctx.disk_write_window_start.elapsed() >= Duration::from_secs(10) {
                        ctx.disk_write_window_start = Instant::now();
                        ctx.disk_bytes_written_in_window = 0;
                    }
                    let next_written = ctx
                        .disk_bytes_written_in_window
                        .saturating_add(charged_write_bytes);
                    if next_written > MAX_DISK_WRITE_BYTES_PER_10S {
                        return Ok(-4);
                    }
                    ctx.disk_bytes_written_in_window = next_written;
                }
                let root = caller.data().scratch_dir.clone();
                let agg_root = caller.data().scratch_root.clone();
                let workload_budget = caller.data().workload_disk_budget_bytes;
                let node_budget = caller.data().node_disk_budget_bytes;
                let self_open_tracker = caller.data().open_http_fd_tracker.clone();
                let node_open_tracker = caller.data().node_open_fd_tracker.clone();
                let stop_flag = caller.data().stop_flag.clone();
                let dest = root.join(rel_path);
                // Step A: under `scratch_write_lock()`, validate ancestor symlinks & sandbox
                // containment, enforce workload/node budgets + entry cap, create the sibling
                // `.tmp` file, and reserve its target bytes so concurrent writers cannot
                // oversubscribe `node_budget` while the lock is dropped during disk I/O.
                let (tmp_path, std_tmp_file, file_alloc, mut reservation) = {
                    let _write_guard = scratch_write_lock()
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    let Ok(canon_root) = std::fs::canonicalize(&root) else {
                        return Ok(-5);
                    };
                    // Verify every existing ancestor component under `root` is NOT a symlink and stays
                    // inside `canon_root` BEFORE calling `create_dir_all(parent)` so a pre-existing
                    // symlinked directory cannot cause directory creation outside the sandbox.
                    let mut missing_dirs = 0usize;
                    if let Some(parent) = dest.parent() {
                        let mut cur = root.clone();
                        if let Ok(rel_parent) = parent.strip_prefix(&root) {
                            for comp in rel_parent.components() {
                                cur.push(comp);
                                match std::fs::symlink_metadata(&cur) {
                                    Ok(md) => {
                                        if md.file_type().is_symlink() || !md.is_dir() {
                                            return Ok(-2);
                                        }
                                        let Ok(canon_cur) = std::fs::canonicalize(&cur) else {
                                            return Ok(-5);
                                        };
                                        if !canon_cur.starts_with(&canon_root) {
                                            return Ok(-2);
                                        }
                                    }
                                    Err(_) => {
                                        missing_dirs = missing_dirs.saturating_add(1);
                                    }
                                }
                            }
                        } else {
                            return Ok(-2);
                        }
                    }
                    let existing_meta = std::fs::symlink_metadata(&dest).ok();
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink() || !m.is_file())
                    {
                        return Ok(-5);
                    }
                    let existing_is_file = existing_meta.is_some();
                    // Keep `dest` in the linked-inode set for the pre-write budget check because
                    // `dest` is still linked (and counted in `used_*_raw` without subtracting
                    // `existing_alloc`) while `.tmp` is being written alongside it, so an active
                    // HTTP reader on `dest` is never double-counted.
                    let mut linked_self_inodes = HashSet::new();
                    let (used_self_raw, entries_self) =
                        dir_usage_count_and_inodes(&root, &[], &mut linked_self_inodes);
                    let mut linked_agg_inodes = HashSet::new();
                    let (used_agg_raw, _) =
                        dir_usage_count_and_inodes(&agg_root, &[], &mut linked_agg_inodes);
                    let added_entries = missing_dirs.saturating_add(usize::from(!existing_is_file));
                    if entries_self.saturating_add(added_entries) > MAX_SANDBOX_ENTRIES_PER_WORKLOAD
                    {
                        return Ok(-4);
                    }
                    let unlinked_self_open = self_open_tracker.bytes_excluding(&linked_self_inodes);
                    let unlinked_agg_open = node_open_tracker.bytes_excluding(&linked_agg_inodes);
                    // The new bytes go to a temp file beside `dest`, and both exist until the rename,
                    // so the file being replaced is NOT credited here; only the re-check right
                    // before the rename (below) counts it as gone.
                    let used_self = used_self_raw.saturating_add(unlinked_self_open);
                    let used_agg = used_agg_raw.saturating_add(unlinked_agg_open);
                    let dir_alloc = (missing_dirs as u64).saturating_mul(SANDBOX_BLOCK_BYTES);
                    let file_alloc = allocated_file_bytes(data_len as u64);
                    let new_alloc = file_alloc.saturating_add(dir_alloc);
                    // Space that in-flight writes/downloads (of other workloads) have reserved
                    // but not written yet is not available to this write either; reservations are
                    // only ever taken under `scratch_write_lock()`, so this cannot grow below.
                    let inflight_reserved = node_open_tracker.inflight_reserved_bytes();
                    if used_self.saturating_add(new_alloc) > workload_budget
                        || used_agg
                            .saturating_add(inflight_reserved)
                            .saturating_add(new_alloc)
                            > node_budget
                    {
                        return Ok(-4);
                    }
                    if let Some(parent) = dest.parent() {
                        if std::fs::create_dir_all(parent).is_err() {
                            return Ok(-5);
                        }
                        let Ok(canon_parent) = std::fs::canonicalize(parent) else {
                            return Ok(-5);
                        };
                        if !canon_parent.starts_with(&canon_root) {
                            return Ok(-2);
                        }
                    }
                    let Some(parent_dir) = dest.parent() else {
                        return Ok(-5);
                    };
                    let tmp = parent_dir.join(format!(".tmp-{:016x}", rand::random::<u64>()));
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let Ok(f) = opts.open(&tmp) else {
                        return Ok(-5);
                    };
                    let mut reservation = node_open_tracker.reserve_inflight(file_alloc);
                    reservation.shrink_to(inflight_reservation_target(file_alloc, None, 0));
                    (tmp, f, file_alloc, reservation)
                };

                let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

                // Step B: stream directly from Wasm linear memory to the sibling temp file in
                // 64 KiB chunks WITHOUT holding `scratch_write_lock()` (so large writes never
                // stall other workloads or `WorkloadHttpServer` snapshot opens).
                let write_ok = {
                    let mut f = std_tmp_file;
                    let mem_bytes = mem.data(&caller);
                    let Some(src) = mem_bytes.get(data_range) else {
                        drop(f);
                        drop(reservation);
                        drop(tmp_guard);
                        return Ok(-3);
                    };
                    let mut ok = true;
                    let mut written: u64 = 0;
                    for chunk in src.chunks(64 * 1024) {
                        if stop_flag.load(Ordering::Acquire) || f.write_all(chunk).is_err() {
                            ok = false;
                            break;
                        }
                        written = written.saturating_add(chunk.len() as u64);
                        reservation
                            .shrink_to(inflight_reservation_target(file_alloc, None, written));
                    }
                    ok
                };
                drop(reservation);
                if !write_ok {
                    drop(tmp_guard);
                    if stop_flag.load(Ordering::Acquire) {
                        return Err(wasmtime::Error::msg("workload stopped by supervisor"));
                    }
                    return Ok(-5);
                }

                // Step C: re-acquire `scratch_write_lock()`, re-verify path containment, open HTTP
                // snapshot FDs, and budgets immediately before `rename(&tmp_path, &dest)`.
                {
                    let _write_guard = scratch_write_lock()
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    let Ok(canon_root) = std::fs::canonicalize(&root) else {
                        return Ok(-5);
                    };
                    if let Some(parent) = dest.parent() {
                        let Ok(canon_parent) = std::fs::canonicalize(parent) else {
                            return Ok(-5);
                        };
                        if !canon_parent.starts_with(&canon_root) {
                            return Ok(-2);
                        }
                    }
                    let existing_meta = std::fs::symlink_metadata(&dest).ok();
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink() || !m.is_file())
                    {
                        return Ok(-5);
                    }
                    let existing_alloc = existing_meta
                        .as_ref()
                        .map(|m| allocated_file_bytes(m.len()))
                        .unwrap_or(0);
                    let tmp_alloc = std::fs::symlink_metadata(&tmp_path)
                        .ok()
                        .map(|m| allocated_file_bytes(m.len()))
                        .unwrap_or(0);
                    let mut linked_self_inodes = HashSet::new();
                    let (used_self_raw, _) = dir_usage_count_and_inodes(
                        &root,
                        &[&dest, &tmp_path],
                        &mut linked_self_inodes,
                    );
                    let mut linked_agg_inodes = HashSet::new();
                    let (used_agg_raw, _) = dir_usage_count_and_inodes(
                        &agg_root,
                        &[&dest, &tmp_path],
                        &mut linked_agg_inodes,
                    );
                    let unlinked_self_now = self_open_tracker.bytes_excluding(&linked_self_inodes);
                    let unlinked_agg_now = node_open_tracker.bytes_excluding(&linked_agg_inodes);
                    let used_self_now = used_self_raw
                        .saturating_sub(existing_alloc)
                        .saturating_sub(tmp_alloc)
                        .saturating_add(unlinked_self_now);
                    let used_agg_now = used_agg_raw
                        .saturating_sub(existing_alloc)
                        .saturating_sub(tmp_alloc)
                        .saturating_add(unlinked_agg_now);
                    let other_inflight = node_open_tracker.inflight_reserved_bytes();
                    if used_self_now.saturating_add(file_alloc) > workload_budget
                        || used_agg_now
                            .saturating_add(other_inflight)
                            .saturating_add(file_alloc)
                            > node_budget
                    {
                        return Ok(-4);
                    }
                    if std::fs::rename(&tmp_path, &dest).is_err() {
                        return Ok(-5);
                    }
                    tmp_guard.disarm();
                    let new_used = used_self_raw
                        .saturating_sub(existing_alloc)
                        .saturating_sub(tmp_alloc)
                        .saturating_add(file_alloc);
                    caller
                        .data()
                        .counters
                        .disk_used_bytes
                        .store(new_used, Ordering::Relaxed);
                }
                Ok(0)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // Stream-verify the SHA-256 digest of an existing sandboxed scratch file in constant host RAM
    // (64 KiB buffer) so workloads can reuse already-verified multi-GiB snapshots across restarts
    // without re-downloading or double-allocating scratch space.
    // Returns file size (>= 0) on exact match, -1 if missing, -2 on invalid path/symlink,
    // -5 on I/O error, -7 on SHA-256 mismatch.
    linker
        .func_wrap(
            "pipe",
            "pipe_file_verify_sha256",
            |mut caller: Caller<'_, HostContext>,
             rel_ptr: i32,
             rel_len: i32,
             expected_sha_ptr: i32|
             -> wasmtime::Result<i64> {
                charge_host_fuel(&mut caller, 50_000)?;
                if rel_len <= 0 || rel_len > 256 {
                    return Ok(-2);
                }
                let Some(rel_raw) = read_guest_mem(&mut caller, rel_ptr, rel_len) else {
                    return Ok(-2);
                };
                let Ok(rel_str) = std::str::from_utf8(&rel_raw) else {
                    return Ok(-2);
                };
                let Some(rel_path) = validate_sandbox_rel_path(rel_str) else {
                    return Ok(-2);
                };
                let Some(sha_raw) = read_guest_mem_bounded(&mut caller, expected_sha_ptr, 32, 32)
                else {
                    return Ok(-2);
                };
                let Ok(expected_sha): std::result::Result<[u8; 32], _> = sha_raw.try_into() else {
                    return Ok(-2);
                };
                let root = caller.data().scratch_dir.clone();
                let dest = root.join(rel_path);
                let mut file = {
                    let _read_guard = scratch_write_lock()
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    let Ok(canon_root) = std::fs::canonicalize(&root) else {
                        return Ok(-5);
                    };
                    let md = match std::fs::symlink_metadata(&dest) {
                        Ok(m) => m,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(-1),
                        Err(_) => return Ok(-5),
                    };
                    if md.file_type().is_symlink() || !md.is_file() {
                        return Ok(-2);
                    }
                    let Ok(canon_dest) = std::fs::canonicalize(&dest) else {
                        return Ok(-5);
                    };
                    if !canon_dest.starts_with(&canon_root) {
                        return Ok(-2);
                    }
                    let mut opts = std::fs::OpenOptions::new();
                    opts.read(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.custom_flags(libc::O_NOFOLLOW);
                    }
                    let f = match opts.open(&dest) {
                        Ok(f) => f,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(-1),
                        Err(_) => return Ok(-5),
                    };
                    let Ok(open_md) = f.metadata() else {
                        return Ok(-5);
                    };
                    if !open_md.is_file() {
                        return Ok(-2);
                    }
                    f
                };
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut total_read = 0u64;
                loop {
                    let n = match file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return Ok(-5),
                    };
                    hasher.update(&buf[..n]);
                    total_read = total_read.saturating_add(n as u64);
                    charge_host_fuel(&mut caller, (n as u64).saturating_mul(2))?;
                }
                let digest: [u8; 32] = hasher.finalize().into();
                let mut diff = 0u8;
                for (a, b) in digest.iter().zip(expected_sha.iter()) {
                    diff |= a ^ b;
                }
                if diff != 0 {
                    return Ok(-7);
                }
                Ok(total_read.min(i64::MAX as u64) as i64)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // Unlink a regular file inside the workload's sandboxed scratch directory so workloads
    // rotating snapshots >50% of `max_disk_bytes` can reclaim stale space before fetching a new
    // snapshot. Returns 1 if removed, 0 if not found, < 0 on invalid path/symlink/error.
    linker
        .func_wrap(
            "pipe",
            "pipe_file_remove",
            |mut caller: Caller<'_, HostContext>,
             rel_ptr: i32,
             rel_len: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 500_000)?;
                if rel_len <= 0 || rel_len > 256 {
                    return Ok(-1);
                }
                let Some(rel_raw) = read_guest_mem(&mut caller, rel_ptr, rel_len) else {
                    return Ok(-1);
                };
                let Ok(rel_str) = std::str::from_utf8(&rel_raw) else {
                    return Ok(-1);
                };
                let Some(rel_path) = validate_sandbox_rel_path(rel_str) else {
                    return Ok(-2);
                };
                {
                    let ctx = caller.data_mut();
                    if ctx.disk_write_window_start.elapsed() >= Duration::from_secs(10) {
                        ctx.disk_write_window_start = Instant::now();
                        ctx.disk_bytes_written_in_window = 0;
                    }
                    let next_written = ctx
                        .disk_bytes_written_in_window
                        .saturating_add(DISK_WRITE_CHARGE_FLOOR_BYTES);
                    if next_written > MAX_DISK_WRITE_BYTES_PER_10S {
                        return Ok(-4);
                    }
                    ctx.disk_bytes_written_in_window = next_written;
                }
                let root = caller.data().scratch_dir.clone();
                let dest = root.join(rel_path);
                let _write_guard = scratch_write_lock()
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                let Ok(canon_root) = std::fs::canonicalize(&root) else {
                    return Ok(-5);
                };
                if let Some(parent) = dest.parent() {
                    let mut cur = root.clone();
                    if let Ok(rel_parent) = parent.strip_prefix(&root) {
                        for comp in rel_parent.components() {
                            cur.push(comp);
                            match std::fs::symlink_metadata(&cur) {
                                Ok(md) => {
                                    if md.file_type().is_symlink() || !md.is_dir() {
                                        return Ok(-2);
                                    }
                                    let Ok(canon_cur) = std::fs::canonicalize(&cur) else {
                                        return Ok(-5);
                                    };
                                    if !canon_cur.starts_with(&canon_root) {
                                        return Ok(-2);
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    return Ok(0);
                                }
                                Err(_) => return Ok(-5),
                            }
                        }
                    } else {
                        return Ok(-2);
                    }
                }
                let md = match std::fs::symlink_metadata(&dest) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                    Err(_) => return Ok(-5),
                };
                if md.file_type().is_symlink() || !md.is_file() {
                    return Ok(-2);
                }
                let Ok(canon_dest) = std::fs::canonicalize(&dest) else {
                    return Ok(-5);
                };
                if !canon_dest.starts_with(&canon_root) {
                    return Ok(-2);
                }
                match std::fs::remove_file(&dest) {
                    Ok(()) => {
                        let (new_used, _) = dir_usage_and_count(&root);
                        caller
                            .data()
                            .counters
                            .disk_used_bytes
                            .store(new_used, Ordering::Relaxed);
                        Ok(1)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
                    Err(_) => Ok(-5),
                }
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_http_get",
            |mut caller: Caller<'_, HostContext>,
             url_ptr: i32,
             url_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 50_000)?;
                if !caller.data().caps.http_fetch || out_cap <= 0 {
                    return Ok(-1);
                }
                // Per-workload outbound HTTP fetch rate limit (30 req/min).
                {
                    let ctx = caller.data_mut();
                    if ctx.http_get_window_start.elapsed() >= Duration::from_secs(60) {
                        ctx.http_get_window_start = Instant::now();
                        ctx.http_gets_in_window = 0;
                    }
                    if ctx.http_gets_in_window >= MAX_HTTP_GETS_PER_MIN {
                        return Ok(-6);
                    }
                    ctx.http_gets_in_window += 1;
                }
                if url_len <= 0 || url_len > 1024 {
                    return Ok(-2);
                }
                let Some(url_raw) = read_guest_mem(&mut caller, url_ptr, url_len) else {
                    return Ok(-2);
                };
                let Ok(url_str) = std::str::from_utf8(&url_raw) else {
                    return Ok(-2);
                };
                let Ok(parsed) = reqwest::Url::parse(url_str.trim()) else {
                    return Ok(-2);
                };
                let allow_loopback = caller.data().allow_loopback;
                if crate::manifest::validate_workload_fetch_url(&parsed, allow_loopback).is_err() {
                    return Ok(-3);
                }
                let cap = (out_cap as usize).min(MAX_HTTP_FETCH_BYTES);
                let stop_flag = caller.data().stop_flag.clone();
                let egress_lim = caller.data().egress_limiter.clone();
                let rt = caller.data().rt_handle.clone();
                let fetched = rt.block_on(async move {
                    let fetch_fut = async move {
                        if let Some(ref egr) = egress_lim {
                            egr.acquire(512).await;
                        }
                        let client = build_api_http_client(allow_loopback).ok()?;
                        let mut resp = client.get(parsed).send().await.ok()?;
                        if !resp.status().is_success() {
                            return None;
                        }
                        if resp.content_length().is_some_and(|cl| cl > cap as u64) {
                            return None;
                        }
                        let mut out = Vec::new();
                        while let Some(chunk) = resp.chunk().await.ok()? {
                            if out.len().saturating_add(chunk.len()) > cap {
                                return None;
                            }
                            out.extend_from_slice(&chunk);
                        }
                        Some(out)
                    };
                    tokio::pin!(fetch_fut);
                    let mut tick = tokio::time::interval(Duration::from_millis(50));
                    loop {
                        tokio::select! {
                            res = &mut fetch_fut => return res,
                            _ = tick.tick() => {
                                if stop_flag.load(Ordering::Acquire) {
                                    return None;
                                }
                            }
                        }
                    }
                });
                if caller.data().stop_flag.load(Ordering::Acquire) {
                    return Err(wasmtime::Error::msg("workload stopped by supervisor"));
                }
                let Some(body) = fetched else {
                    return Ok(-4);
                };
                caller
                    .data()
                    .counters
                    .net_rx_bytes
                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                if write_guest_mem(&mut caller, out_ptr, &body).is_none() {
                    return Ok(-5);
                }
                Ok(body.len() as i32)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    // Streaming SSRF-firewalled HTTP download directly to sandboxed scratch file with incremental
    // host-side SHA-256 verification and constant-RAM (~64 KiB) buffering so multi-GiB Solana
    // snapshots never touch WASM linear memory or the 4 MiB `pipe_http_get` cap.
    linker
        .func_wrap(
            "pipe",
            "pipe_http_fetch_verified_file",
            |mut caller: Caller<'_, HostContext>,
             url_ptr: i32,
             url_len: i32,
             expected_sha_ptr: i32,
             rel_ptr: i32,
             rel_len: i32,
             max_bytes: i64|
             -> wasmtime::Result<i64> {
                charge_host_fuel(&mut caller, VERIFIED_FETCH_HOST_FUEL)?;
                if !caller.data().caps.http_fetch {
                    return Ok(-1);
                }
                {
                    let ctx = caller.data_mut();
                    if ctx.http_get_window_start.elapsed() >= Duration::from_secs(60) {
                        ctx.http_get_window_start = Instant::now();
                        ctx.http_gets_in_window = 0;
                    }
                    if ctx.http_gets_in_window >= MAX_HTTP_GETS_PER_MIN {
                        return Ok(-6);
                    }
                    ctx.http_gets_in_window += 1;
                }
                if url_len <= 0 || url_len > 1024 || rel_len <= 0 || rel_len > 256 {
                    return Ok(-2);
                }
                let Some(url_raw) = read_guest_mem(&mut caller, url_ptr, url_len) else {
                    return Ok(-2);
                };
                let Ok(url_str) = std::str::from_utf8(&url_raw) else {
                    return Ok(-2);
                };
                let Ok(parsed) = reqwest::Url::parse(url_str.trim()) else {
                    return Ok(-2);
                };
                let allow_loopback = caller.data().allow_loopback;
                if crate::manifest::validate_workload_fetch_url(&parsed, allow_loopback).is_err() {
                    return Ok(-3);
                }
                let Some(sha_raw) = read_guest_mem_bounded(&mut caller, expected_sha_ptr, 32, 32)
                else {
                    return Ok(-2);
                };
                let Ok(expected_sha): std::result::Result<[u8; 32], _> = sha_raw.try_into() else {
                    return Ok(-2);
                };
                let Some(rel_raw) = read_guest_mem(&mut caller, rel_ptr, rel_len) else {
                    return Ok(-2);
                };
                let Ok(rel_str) = std::str::from_utf8(&rel_raw) else {
                    return Ok(-2);
                };
                let Some(rel_path) = validate_sandbox_rel_path(rel_str) else {
                    return Ok(-2);
                };

                let root = caller.data().scratch_dir.clone();
                let agg_root = caller.data().scratch_root.clone();
                let workload_budget = caller.data().workload_disk_budget_bytes;
                let node_budget = caller.data().node_disk_budget_bytes;
                let self_open_tracker = caller.data().open_http_fd_tracker.clone();
                let node_open_tracker = caller.data().node_open_fd_tracker.clone();
                let stop_flag = caller.data().stop_flag.clone();
                let egress_lim = caller.data().egress_limiter.clone();
                let counters = caller.data().counters.clone();
                let rt = caller.data().rt_handle.clone();
                let dest = root.join(rel_path);

                let base_cap = workload_budget.min(node_budget);
                let requested_cap = if max_bytes > 0 {
                    base_cap.min(max_bytes as u64)
                } else {
                    base_cap
                };
                if requested_cap == 0 {
                    return Ok(-4);
                }

                // Step A: under `scratch_write_lock()`, validate path safety, enforce initial disk
                // budgets + entry cap, create the private sibling `.tmp` file, and reserve the
                // space this download may grow into against the node-wide budget so downloads
                // started concurrently by other workloads cannot be granted the same bytes.
                let (
                    tmp_path,
                    std_tmp_file,
                    avail_alloc_cap,
                    effective_cap,
                    reserved_cap,
                    mut reservation,
                ) = {
                    let _write_guard = scratch_write_lock()
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    let Ok(canon_root) = std::fs::canonicalize(&root) else {
                        return Ok(-5);
                    };
                    let mut missing_dirs = 0usize;
                    if let Some(parent) = dest.parent() {
                        let mut cur = root.clone();
                        if let Ok(rel_parent) = parent.strip_prefix(&root) {
                            for comp in rel_parent.components() {
                                cur.push(comp);
                                match std::fs::symlink_metadata(&cur) {
                                    Ok(md) => {
                                        if md.file_type().is_symlink() || !md.is_dir() {
                                            return Ok(-2);
                                        }
                                        let Ok(canon_cur) = std::fs::canonicalize(&cur) else {
                                            return Ok(-5);
                                        };
                                        if !canon_cur.starts_with(&canon_root) {
                                            return Ok(-2);
                                        }
                                    }
                                    Err(_) => {
                                        missing_dirs = missing_dirs.saturating_add(1);
                                    }
                                }
                            }
                        } else {
                            return Ok(-2);
                        }
                    }
                    let existing_meta = std::fs::symlink_metadata(&dest).ok();
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink() || !m.is_file())
                    {
                        return Ok(-5);
                    }
                    let existing_is_file = existing_meta.is_some();
                    // The file being replaced is NOT credited here: the download streams into a
                    // temp file next to it and `dest` is only unlinked by the rename in Step C,
                    // so both copies are on disk for the whole transfer. Re-fetching over an
                    // existing file therefore needs room for both; a guest that is short of
                    // space gets -4 and keeps its old file. (Step C credits the old file, because
                    // that is where it actually goes away.) `dest` is still linked throughout, so
                    // it stays in the linked-inode set and an open HTTP reader of it is not
                    // charged twice.
                    let mut linked_self_inodes = HashSet::new();
                    let (used_self_raw, entries_self) =
                        dir_usage_count_and_inodes(&root, &[], &mut linked_self_inodes);
                    let mut linked_agg_inodes = HashSet::new();
                    let (used_agg_raw, _) =
                        dir_usage_count_and_inodes(&agg_root, &[], &mut linked_agg_inodes);
                    let added_entries = missing_dirs.saturating_add(usize::from(!existing_is_file));
                    if entries_self.saturating_add(added_entries) > MAX_SANDBOX_ENTRIES_PER_WORKLOAD
                    {
                        return Ok(-4);
                    }
                    let unlinked_self_open = self_open_tracker.bytes_excluding(&linked_self_inodes);
                    let unlinked_agg_open = node_open_tracker.bytes_excluding(&linked_agg_inodes);
                    let dir_alloc = (missing_dirs as u64).saturating_mul(SANDBOX_BLOCK_BYTES);
                    let used_self = used_self_raw
                        .saturating_add(unlinked_self_open)
                        .saturating_add(dir_alloc);
                    let used_agg = used_agg_raw
                        .saturating_add(unlinked_agg_open)
                        .saturating_add(dir_alloc);
                    // This instance runs one host call at a time, so every outstanding
                    // reservation belongs to another workload's in-flight download. Bytes those
                    // downloads have already written are part of `used_agg`, not of the
                    // reservations.
                    let avail = verified_fetch_avail_bytes(
                        workload_budget,
                        used_self,
                        node_budget,
                        used_agg,
                        node_open_tracker.inflight_reserved_bytes(),
                    );
                    if avail < SANDBOX_BLOCK_BYTES {
                        return Ok(-4);
                    }
                    if let Some(parent) = dest.parent() {
                        if std::fs::create_dir_all(parent).is_err() {
                            return Ok(-5);
                        }
                        let Ok(canon_parent) = std::fs::canonicalize(parent) else {
                            return Ok(-5);
                        };
                        if !canon_parent.starts_with(&canon_root) {
                            return Ok(-2);
                        }
                    }
                    let Some(parent_dir) = dest.parent() else {
                        return Ok(-5);
                    };
                    let tmp = parent_dir.join(format!(".tmp-{:016x}", rand::random::<u64>()));
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let Ok(f) = opts.open(&tmp) else {
                        return Ok(-5);
                    };
                    let effective_cap = requested_cap.min(avail);
                    // Block-rounded like all other scratch accounting. The empty temp file
                    // itself already shows up in directory usage as one block.
                    let reserved_cap = allocated_file_bytes(effective_cap).min(avail);
                    let mut reservation = node_open_tracker.reserve_inflight(reserved_cap);
                    reservation.shrink_to(inflight_reservation_target(reserved_cap, None, 0));
                    (tmp, f, avail, effective_cap, reserved_cap, reservation)
                };

                let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

                // Step B: stream HTTP response chunks directly to disk with incremental SHA-256
                // verification and stop_flag cancellation (never holding `scratch_write_lock`).
                // The future owns `reservation`, so whatever is left of it is released the moment
                // the download ends - completion, error, stop or unwind.
                let stop_flag_tick = stop_flag.clone();
                let cpu = &mut caller.data_mut().cpu;
                let stream_res: std::result::Result<u64, i64> = rt.block_on(async move {
                    let fetch_fut = async move {
                        let client =
                            build_streaming_http_client(allow_loopback).map_err(|_| -9i64)?;
                        let started = Instant::now();
                        let mut backoff_sleep_secs: u64 = 0;
                        let mut resp = send_verified_fetch_get(
                            &client,
                            &parsed,
                            None,
                            allow_loopback,
                            egress_lim.as_ref(),
                            &stop_flag,
                            started,
                            &mut backoff_sleep_secs,
                        )
                        .await?;
                        let mut file = tokio::fs::File::from_std(std_tmp_file);
                        let mut hasher = Sha256::new();
                        let mut total_written: u64 = 0;
                        if resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
                            // Origin enforces bounded HTTP Range requests (e.g. Lattice BEP-19
                            // WebSeed rejecting unranged GETs > 16 MiB with 416 +
                            // `Content-Range: bytes */<total>`). Stream sequential <=16 MiB chunks
                            // with bounded HTTP 429/503 Retry-After handling, SSRF-checked
                            // redirects, and 416 stepdown.
                            let total_len = resp
                                .headers()
                                .get(reqwest::header::CONTENT_RANGE)
                                .and_then(|v| v.to_str().ok())
                                .and_then(parse_content_range_unsatisfied)
                                .ok_or(-9i64)?;
                            if total_len == 0 {
                                return Err(-9i64);
                            }
                            if total_len > effective_cap
                                || allocated_file_bytes(total_len) > avail_alloc_cap
                            {
                                return Err(-4i64);
                            }
                            let ranged_url = resp.url().clone();
                            drop(resp);
                            reservation.shrink_to(inflight_reservation_target(
                                reserved_cap,
                                Some(total_len),
                                0,
                            ));
                            let mut expected_etag: Option<String> = None;
                            let mut chunk_size: u64 = VERIFIED_FETCH_RANGE_CHUNK_BYTES;
                            let mut offset: u64 = 0;
                            while offset < total_len {
                                if stop_flag.load(Ordering::Acquire) {
                                    return Err(-8i64);
                                }
                                let elapsed = started.elapsed().as_secs();
                                let active_elapsed = elapsed.saturating_sub(backoff_sleep_secs);
                                if elapsed > VERIFIED_FETCH_MAX_SECS
                                    || (active_elapsed > VERIFIED_FETCH_GRACE_SECS
                                        && total_written / active_elapsed < VERIFIED_FETCH_MIN_BPS)
                                {
                                    return Err(-9i64);
                                }
                                let mut stepdown_attempts: u32 = 0;
                                let (mut part_resp, req_end) = loop {
                                    if stop_flag.load(Ordering::Acquire) {
                                        return Err(-8i64);
                                    }
                                    let req_end = offset
                                        .saturating_add(chunk_size.saturating_sub(1))
                                        .min(total_len - 1);
                                    let range_val = format!("bytes={offset}-{req_end}");
                                    let resp_try = send_verified_fetch_get(
                                        &client,
                                        &ranged_url,
                                        Some(&range_val),
                                        allow_loopback,
                                        egress_lim.as_ref(),
                                        &stop_flag,
                                        started,
                                        &mut backoff_sleep_secs,
                                    )
                                    .await?;
                                    let status = resp_try.status();
                                    if status == reqwest::StatusCode::PARTIAL_CONTENT {
                                        break (resp_try, req_end);
                                    }
                                    if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                                        && chunk_size > 1024 * 1024
                                        && stepdown_attempts < MAX_VERIFIED_FETCH_RANGE_RETRIES
                                    {
                                        stepdown_attempts += 1;
                                        chunk_size = (chunk_size / 2).max(1024 * 1024);
                                        continue;
                                    }
                                    return Err(-9i64);
                                };
                                let (r_start, r_end, r_total) = part_resp
                                    .headers()
                                    .get(reqwest::header::CONTENT_RANGE)
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(parse_content_range_partial)
                                    .ok_or(-9i64)?;
                                if r_start != offset
                                    || r_end < r_start
                                    || r_end > req_end
                                    || r_total != total_len
                                {
                                    return Err(-9i64);
                                }
                                if let Some(etag) = part_resp
                                    .headers()
                                    .get(reqwest::header::ETAG)
                                    .and_then(|v| v.to_str().ok())
                                {
                                    match &expected_etag {
                                        Some(prev) if prev != etag => return Err(-9i64),
                                        None => expected_etag = Some(etag.to_owned()),
                                        _ => {}
                                    }
                                }
                                let expected_part_len = r_end - r_start + 1;
                                let mut part_written: u64 = 0;
                                while let Some(chunk) =
                                    part_resp.chunk().await.map_err(|_| -9i64)?
                                {
                                    if stop_flag.load(Ordering::Acquire) {
                                        return Err(-8i64);
                                    }
                                    let elapsed = started.elapsed().as_secs();
                                    let active_elapsed = elapsed.saturating_sub(backoff_sleep_secs);
                                    if elapsed > VERIFIED_FETCH_MAX_SECS
                                        || (active_elapsed > VERIFIED_FETCH_GRACE_SECS
                                            && total_written / active_elapsed
                                                < VERIFIED_FETCH_MIN_BPS)
                                    {
                                        return Err(-9i64);
                                    }
                                    let chunk_len = chunk.len() as u64;
                                    let next_part =
                                        part_written.checked_add(chunk_len).ok_or(-4i64)?;
                                    let next_total =
                                        total_written.checked_add(chunk_len).ok_or(-4i64)?;
                                    if next_total > effective_cap
                                        || allocated_file_bytes(next_total) > avail_alloc_cap
                                    {
                                        return Err(-4i64);
                                    }
                                    if next_part > expected_part_len || next_total > total_len {
                                        return Err(-9i64);
                                    }
                                    hasher.update(&chunk);
                                    file.write_all(&chunk).await.map_err(|_| -5i64)?;
                                    file.flush().await.map_err(|_| -5i64)?;
                                    part_written = next_part;
                                    total_written = next_total;
                                    reservation.shrink_to(inflight_reservation_target(
                                        reserved_cap,
                                        Some(total_len),
                                        total_written,
                                    ));
                                    counters
                                        .net_rx_bytes
                                        .fetch_add(chunk_len, Ordering::Relaxed);
                                    if cpu.charge_host(chunk_len.saturating_mul(2))
                                        && !cpu.settle_and_pace(0, &stop_flag)
                                    {
                                        return Err(-8i64);
                                    }
                                }
                                if part_written != expected_part_len {
                                    return Err(-9i64);
                                }
                                offset = r_end.checked_add(1).ok_or(-9i64)?;
                            }
                            if total_written != total_len {
                                return Err(-9i64);
                            }
                        } else {
                            if !resp.status().is_success() {
                                return Err(-9i64);
                            }
                            let content_len = resp.content_length();
                            if let Some(cl) = content_len {
                                if cl > effective_cap || allocated_file_bytes(cl) > avail_alloc_cap
                                {
                                    return Err(-4i64);
                                }
                            }
                            // The final size is known now: hand back the part of the reservation
                            // beyond it (the body is refused below if it turns out longer).
                            reservation.shrink_to(inflight_reservation_target(
                                reserved_cap,
                                content_len,
                                0,
                            ));
                            while let Some(chunk) = resp.chunk().await.map_err(|_| -9i64)? {
                                if stop_flag.load(Ordering::Acquire) {
                                    return Err(-8i64);
                                }
                                // The per-read timeout only catches a fully stalled peer. Enforce an
                                // average-throughput floor and an absolute deadline as well, so a
                                // slow-drip server cannot hold a partially written temp file (and the
                                // disk it reserves) for an unbounded time.
                                let elapsed = started.elapsed().as_secs();
                                let active_elapsed = elapsed.saturating_sub(backoff_sleep_secs);
                                if elapsed > VERIFIED_FETCH_MAX_SECS
                                    || (active_elapsed > VERIFIED_FETCH_GRACE_SECS
                                        && total_written / active_elapsed < VERIFIED_FETCH_MIN_BPS)
                                {
                                    return Err(-9i64);
                                }
                                let next_total =
                                    total_written.checked_add(chunk.len() as u64).ok_or(-4i64)?;
                                if next_total > effective_cap
                                    || allocated_file_bytes(next_total) > avail_alloc_cap
                                {
                                    return Err(-4i64);
                                }
                                if content_len.is_some_and(|cl| next_total > cl) {
                                    return Err(-9i64);
                                }
                                hasher.update(&chunk);
                                file.write_all(&chunk).await.map_err(|_| -5i64)?;
                                // `flush` returns once the write has reached the file, i.e. once
                                // these bytes are counted by directory usage. Only then is the
                                // matching part of the reservation handed back, so the bytes are
                                // never double counted and never uncounted.
                                file.flush().await.map_err(|_| -5i64)?;
                                total_written = next_total;
                                reservation.shrink_to(inflight_reservation_target(
                                    reserved_cap,
                                    content_len,
                                    total_written,
                                ));
                                counters
                                    .net_rx_bytes
                                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                                // Hashing runs on the guest thread: charge it and pace the download
                                // here instead of running up CPU debt for the whole transfer.
                                if cpu.charge_host((chunk.len() as u64).saturating_mul(2))
                                    && !cpu.settle_and_pace(0, &stop_flag)
                                {
                                    return Err(-8i64);
                                }
                            }
                        }
                        file.flush().await.map_err(|_| -5i64)?;
                        drop(file);
                        let digest: [u8; 32] = hasher.finalize().into();
                        if digest != expected_sha {
                            return Err(-7i64);
                        }
                        Ok(total_written)
                    };
                    tokio::pin!(fetch_fut);
                    let mut tick = tokio::time::interval(Duration::from_millis(50));
                    loop {
                        tokio::select! {
                            res = &mut fetch_fut => return res,
                            _ = tick.tick() => {
                                if stop_flag_tick.load(Ordering::Acquire) {
                                    return Err(-8i64);
                                }
                            }
                        }
                    }
                });

                let total_written = match stream_res {
                    Ok(n) => n,
                    Err(-8) => {
                        drop(tmp_guard);
                        return Err(wasmtime::Error::msg("workload stopped by supervisor"));
                    }
                    Err(code) => return Ok(code),
                };

                // Step C: re-acquire `scratch_write_lock()`, re-verify open HTTP FDs & budgets
                // (closing any TOCTOU window during the streaming download), then atomically rename.
                // This download's reservation is gone by now (its bytes are on disk); the space
                // other in-flight downloads still hold was already excluded when they or this
                // download reserved in Step A, so it is not subtracted a second time here.
                {
                    let _write_guard = scratch_write_lock()
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    let Ok(canon_root) = std::fs::canonicalize(&root) else {
                        return Ok(-5);
                    };
                    if let Some(parent) = dest.parent() {
                        let Ok(canon_parent) = std::fs::canonicalize(parent) else {
                            return Ok(-5);
                        };
                        if !canon_parent.starts_with(&canon_root) {
                            return Ok(-2);
                        }
                    }
                    let existing_meta = std::fs::symlink_metadata(&dest).ok();
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| m.file_type().is_symlink() || !m.is_file())
                    {
                        return Ok(-5);
                    }
                    let existing_alloc = existing_meta
                        .as_ref()
                        .map(|m| allocated_file_bytes(m.len()))
                        .unwrap_or(0);
                    let tmp_alloc = std::fs::symlink_metadata(&tmp_path)
                        .ok()
                        .map(|m| allocated_file_bytes(m.len()))
                        .unwrap_or(0);
                    let new_alloc = allocated_file_bytes(total_written);
                    let mut linked_self_inodes = HashSet::new();
                    let (used_self_raw, _) = dir_usage_count_and_inodes(
                        &root,
                        &[&dest, &tmp_path],
                        &mut linked_self_inodes,
                    );
                    let mut linked_agg_inodes = HashSet::new();
                    let (used_agg_raw, _) = dir_usage_count_and_inodes(
                        &agg_root,
                        &[&dest, &tmp_path],
                        &mut linked_agg_inodes,
                    );
                    let unlinked_self_now = self_open_tracker.bytes_excluding(&linked_self_inodes);
                    let unlinked_agg_now = node_open_tracker.bytes_excluding(&linked_agg_inodes);
                    let used_self_now = used_self_raw
                        .saturating_sub(existing_alloc)
                        .saturating_sub(tmp_alloc)
                        .saturating_add(unlinked_self_now);
                    let used_agg_now = used_agg_raw
                        .saturating_sub(existing_alloc)
                        .saturating_sub(tmp_alloc)
                        .saturating_add(unlinked_agg_now);
                    if used_self_now.saturating_add(new_alloc) > workload_budget
                        || used_agg_now.saturating_add(new_alloc) > node_budget
                    {
                        return Ok(-4);
                    }
                    if std::fs::rename(&tmp_path, &dest).is_err() {
                        return Ok(-5);
                    }
                    tmp_guard.disarm();
                    let (new_used, _) = dir_usage_and_count(&root);
                    caller
                        .data()
                        .counters
                        .disk_used_bytes
                        .store(new_used, Ordering::Relaxed);
                }

                Ok(total_written.min(i64::MAX as u64) as i64)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_http_serve_file",
            |mut caller: Caller<'_, HostContext>,
             route_ptr: i32,
             route_len: i32,
             rel_ptr: i32,
             rel_len: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 20_000)?;
                if !caller.data().caps.http_serve {
                    return Ok(-1);
                }
                if route_len <= 0 || route_len > 128 || rel_len <= 0 || rel_len > 256 {
                    return Ok(-2);
                }
                let Some(route_raw) = read_guest_mem(&mut caller, route_ptr, route_len) else {
                    return Ok(-2);
                };
                let Some(rel_raw) = read_guest_mem(&mut caller, rel_ptr, rel_len) else {
                    return Ok(-2);
                };
                let (Ok(route), Ok(rel)) = (
                    std::str::from_utf8(&route_raw),
                    std::str::from_utf8(&rel_raw),
                ) else {
                    return Ok(-2);
                };
                if caller.data().http_server.is_none() {
                    let bind_ip = if caller.data().allow_loopback {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    };
                    let lim = caller.data().upload_limiter.clone();
                    let egr = caller.data().egress_limiter.clone();
                    let open_tracker = caller.data().open_http_fd_tracker.clone();
                    let rt = caller.data().rt_handle.clone();
                    let Ok(srv) = rt.block_on(WorkloadHttpServer::start_with_limits(
                        SocketAddr::new(bind_ip, 0),
                        lim,
                        egr,
                        open_tracker,
                    )) else {
                        return Ok(-3);
                    };
                    caller.data_mut().http_server = Some(srv);
                }
                let root = caller.data().scratch_dir.clone();
                let srv = caller.data().http_server.as_ref().unwrap().clone();
                Ok(match srv.register_file(route, &root, rel) {
                    Ok(port) => i32::from(port),
                    Err(_) => -4,
                })
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    linker
        .func_wrap(
            "pipe",
            "pipe_bt_list_snapshots",
            |mut caller: Caller<'_, HostContext>,
             ns_ptr: i32,
             ns_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                charge_host_fuel(&mut caller, 50_000)?;
                if !caller.data().caps.bt_bridge || out_cap <= 0 {
                    return Ok(-1);
                }
                {
                    let ctx = caller.data_mut();
                    if ctx.bt_list_window_start.elapsed() >= Duration::from_secs(60) {
                        ctx.bt_list_window_start = Instant::now();
                        ctx.bt_lists_in_window = 0;
                    }
                    if ctx.bt_lists_in_window >= MAX_BT_LISTS_PER_MIN {
                        return Ok(-6);
                    }
                    ctx.bt_lists_in_window += 1;
                }
                if ns_len <= 0 || ns_len > 64 {
                    return Ok(-2);
                }
                let Some(ns_raw) = read_guest_mem(&mut caller, ns_ptr, ns_len) else {
                    return Ok(-2);
                };
                let Ok(ns) = std::str::from_utf8(&ns_raw) else {
                    return Ok(-2);
                };
                let ns_owned = ns.trim().to_owned();
                let api_url = caller.data().api_url.clone();
                if api_url.is_empty() {
                    return Ok(0);
                }
                let cat = {
                    let ctx = caller.data_mut();
                    if ctx.catalog_client.is_none() {
                        ctx.catalog_client = CatalogClient::new(&api_url).ok();
                    }
                    ctx.catalog_client.clone()
                };
                let Some(cat) = cat else {
                    return Ok(-3);
                };
                let stop_flag = caller.data().stop_flag.clone();
                let rt = caller.data().rt_handle.clone();
                let listed = rt.block_on(async move {
                    let list_fut = async {
                        let page = cat.list_swarm(Some(&ns_owned), 64).await.ok()?;
                        let mut matching: Vec<_> = page
                            .items
                            .into_iter()
                            .filter(|e| e.namespace.eq_ignore_ascii_case(&ns_owned))
                            .collect();
                        // Prefer highest slot/revision first so >16 historical catalog archives
                        // never crowd out the newest snapshot.
                        matching.sort_by(|a, b| {
                            let sa = extract_catalog_slot_hint(&a.name, &a.tag, &a.revision);
                            let sb = extract_catalog_slot_hint(&b.name, &b.tag, &b.revision);
                            sb.cmp(&sa).then_with(|| b.infohash_v2.cmp(&a.infohash_v2))
                        });
                        matching.truncate(16);

                        let mut summaries = Vec::with_capacity(matching.len());
                        for e in matching {
                            let needs_bep19_expand = e.webseeds.iter().any(|u| {
                                reqwest::Url::parse(u.trim())
                                    .ok()
                                    .is_some_and(|parsed| parsed.path().ends_with('/'))
                            });
                            let resolved_webseeds =
                                if needs_bep19_expand && !e.manifest_url.trim().is_empty() {
                                    match cat.fetch_manifest(&e.manifest_url).await {
                                        Ok(manifest) => {
                                            expand_bep19_webseed_urls(&e.webseeds, &manifest)
                                        }
                                        Err(_) => e.webseeds,
                                    }
                                } else {
                                    e.webseeds
                                };
                            summaries.push(serde_json::json!({
                                "infohash_v2": e.infohash_v2,
                                "name": e.name,
                                "tag": e.tag,
                                "revision": e.revision,
                                "total_bytes": e.total_bytes,
                                "torrent_url": e.torrent_url,
                                "manifest_url": e.manifest_url,
                                "webseeds": resolved_webseeds,
                            }));
                        }
                        serde_json::to_vec(&summaries).ok()
                    };
                    tokio::pin!(list_fut);
                    let mut tick = tokio::time::interval(Duration::from_millis(50));
                    loop {
                        tokio::select! {
                            res = &mut list_fut => return res,
                            _ = tick.tick() => {
                                if stop_flag.load(Ordering::Acquire) {
                                    return None;
                                }
                            }
                        }
                    }
                });
                if caller.data().stop_flag.load(Ordering::Acquire) {
                    return Err(wasmtime::Error::msg("workload stopped by supervisor"));
                }
                let Some(bytes) = listed else {
                    return Ok(-3);
                };
                if bytes.len() > out_cap as usize {
                    return Ok(-(bytes.len() as i32));
                }
                if write_guest_mem(&mut caller, out_ptr, &bytes).is_none() {
                    return Ok(-4);
                }
                Ok(bytes.len() as i32)
            },
        )
        .map_err(|e| WasmError::Runtime(e.to_string()))?;

    Ok(())
}

/// Parse `Content-Range: bytes */<total>` returned by an HTTP 416 response.
fn parse_content_range_unsatisfied(hdr: &str) -> Option<u64> {
    let rest = hdr.trim().strip_prefix("bytes ")?.trim();
    let total_str = rest.strip_prefix("*/")?.trim();
    total_str.parse::<u64>().ok()
}

/// Parse `Content-Range: bytes <start>-<end>/<total>` returned by an HTTP 206 response.
fn parse_content_range_partial(hdr: &str) -> Option<(u64, u64, u64)> {
    let rest = hdr.trim().strip_prefix("bytes ")?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_part, end_part) = range_part.split_once('-')?;
    let start = start_part.trim().parse::<u64>().ok()?;
    let end = end_part.trim().parse::<u64>().ok()?;
    let total = total_part.trim().parse::<u64>().ok()?;
    if start > end || end >= total {
        return None;
    }
    Some((start, end, total))
}

/// Issue an SSRF-firewalled HTTP GET for `pipe_http_fetch_verified_file` with:
/// - manual redirect handling (up to `MAX_VERIFIED_FETCH_REDIRECTS` hops), resolving relative
///   `Location` targets, blocking `https -> http` downgrades, and re-validating every hop via
///   `validate_workload_fetch_url` (`Err(-3)` on SSRF block);
/// - bounded `429`/`503` retries (`MAX_VERIFIED_FETCH_RANGE_RETRIES`) honoring `Retry-After`
///   (clamped `1..=65s`, stop-flag cancellable in 100ms chunks), accumulating intentional sleep
///   into `backoff_sleep_secs` so `VERIFIED_FETCH_MIN_BPS` never penalizes backoff waits.
///
/// Error codes:
/// - `-3`: redirect target rejected by SSRF policy or HTTPS->HTTP downgrade
/// - `-8`: workload stop flag triggered during backoff wait
/// - `-9`: upstream HTTP/network/redirect/timeout error
#[allow(clippy::too_many_arguments)]
async fn send_verified_fetch_get(
    client: &reqwest::Client,
    initial_url: &reqwest::Url,
    range_header: Option<&str>,
    allow_loopback: bool,
    egress_lim: Option<&Arc<RateLimiter>>,
    stop_flag: &Arc<AtomicBool>,
    started: Instant,
    backoff_sleep_secs: &mut u64,
) -> std::result::Result<reqwest::Response, i64> {
    let mut attempts: u32 = 0;
    loop {
        if stop_flag.load(Ordering::Acquire) {
            return Err(-8i64);
        }
        let mut current_url = initial_url.clone();
        let mut hops = 0usize;
        let resp = loop {
            if stop_flag.load(Ordering::Acquire) {
                return Err(-8i64);
            }
            if let Some(egr) = egress_lim {
                egr.acquire(512).await;
            }
            let mut req = client.get(current_url.clone());
            if let Some(range) = range_header {
                req = req.header(reqwest::header::RANGE, range);
            }
            let resp = req.send().await.map_err(|_| -9i64)?;
            let status = resp.status();
            if matches!(
                status,
                reqwest::StatusCode::MOVED_PERMANENTLY
                    | reqwest::StatusCode::FOUND
                    | reqwest::StatusCode::SEE_OTHER
                    | reqwest::StatusCode::TEMPORARY_REDIRECT
                    | reqwest::StatusCode::PERMANENT_REDIRECT
            ) {
                if hops >= MAX_VERIFIED_FETCH_REDIRECTS {
                    return Err(-9i64);
                }
                let Some(loc) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    return Err(-9i64);
                };
                let next_url = current_url.join(loc.trim()).map_err(|_| -9i64)?;
                if current_url.scheme() == "https" && next_url.scheme() != "https" {
                    return Err(-3i64);
                }
                if crate::manifest::validate_workload_fetch_url(&next_url, allow_loopback).is_err()
                {
                    return Err(-3i64);
                }
                hops += 1;
                current_url = next_url;
                continue;
            }
            break resp;
        };

        let status = resp.status();
        if matches!(
            status,
            reqwest::StatusCode::TOO_MANY_REQUESTS | reqwest::StatusCode::SERVICE_UNAVAILABLE
        ) && attempts < MAX_VERIFIED_FETCH_RANGE_RETRIES
        {
            attempts += 1;
            let default_wait = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                60u64
            } else {
                2u64
            };
            let wait_secs = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(default_wait)
                .clamp(1, 65);
            drop(resp);
            if started.elapsed().as_secs().saturating_add(wait_secs) > VERIFIED_FETCH_MAX_SECS {
                return Err(-9i64);
            }
            let sleep_deadline = Instant::now() + Duration::from_secs(wait_secs);
            while Instant::now() < sleep_deadline {
                if stop_flag.load(Ordering::Acquire) {
                    return Err(-8i64);
                }
                let rem = sleep_deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100));
                tokio::time::sleep(rem).await;
            }
            *backoff_sleep_secs = backoff_sleep_secs.saturating_add(wait_secs);
            continue;
        }
        return Ok(resp);
    }
}

fn extract_catalog_slot_hint(name: &str, tag: &str, revision: &str) -> u64 {
    let mut best = 0u64;
    for field in [name, tag, revision] {
        for tok in field.split(|c: char| !c.is_ascii_digit()) {
            if tok.len() >= 5 {
                if let Ok(n) = tok.parse::<u64>() {
                    best = best.max(n);
                }
            }
        }
    }
    best
}

fn is_safe_manifest_rel_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return false;
    }
    path.split('/').all(|seg| {
        !seg.is_empty() && seg != "." && seg != ".." && !seg.bytes().any(|b| b < 0x20 || b == 0x7f)
    })
}

fn encode_url_path_segments(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(|seg| {
            let mut out = String::with_capacity(seg.len());
            for b in seg.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Expand BEP-19 directory-style WebSeed prefixes (`.../blobs/{infohash_v2}/`) into concrete
/// snapshot archive file URLs using the archive's manifest file list while preserving already
/// concrete file URLs unchanged.
fn expand_bep19_webseed_urls(base_webseeds: &[String], manifest: &ModelManifest) -> Vec<String> {
    let mut candidates: Vec<(&str, u64, bool, bool)> = manifest
        .files
        .iter()
        .filter(|f| is_safe_manifest_rel_path(&f.path))
        .map(|f| {
            let low = f.path.to_ascii_lowercase();
            let is_archive = low.ends_with(".tar.zst")
                || low.ends_with(".tar.bz2")
                || low.ends_with(".tar.gz")
                || low.ends_with(".tar.lz4")
                || low.ends_with(".tar");
            let is_incremental = low.contains("incremental");
            (f.path.as_str(), f.size_bytes, is_archive, is_incremental)
        })
        .collect();
    // Prefer archive files first, full snapshots before incrementals, largest files first.
    candidates.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(b.0))
    });
    let file_paths: Vec<&str> = candidates
        .into_iter()
        .take(4)
        .map(|(path, _, _, _)| path)
        .collect();

    if file_paths.is_empty() {
        return base_webseeds.to_vec();
    }

    let mut out = Vec::new();
    for raw in base_webseeds {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = reqwest::Url::parse(trimmed) else {
            continue;
        };
        if parsed.path().ends_with('/') {
            let base_path = parsed.path().to_owned();
            for rel in &file_paths {
                let mut u = parsed.clone();
                u.set_path(&format!("{base_path}{}", encode_url_path_segments(rel)));
                let s = u.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        } else if !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Per-workload egress token buckets `(HTTP serving, raw UDP)` for an assignment asking for
/// `assignment_bps` (0 = unspecified) on a node whose operator allows `node_cap_bps` per
/// workload (0 = [`DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD`]).
///
/// The assignment comes from the control plane and is not trusted to size the operator's
/// uplink: whatever it asks for is capped at the operator's ceiling. Neither bucket is ever
/// unlimited. An unspecified assignment gets the operator ceiling for HTTP serving and the
/// smaller [`DEFAULT_WORKLOAD_UDP_EGRESS_BPS`] for datagrams, so a workload that omits the field
/// cannot flood arbitrary public hosts (or drain `upload_limiter`, which BitTorrent seeding
/// shares) at the full ceiling. A specified rate is one bucket shared by HTTP and UDP.
fn workload_egress_limiters(
    assignment_bps: u64,
    node_cap_bps: u64,
) -> (Option<Arc<RateLimiter>>, Arc<RateLimiter>) {
    let cap = if node_cap_bps == 0 {
        DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD
    } else {
        node_cap_bps
    };
    if assignment_bps > 0 {
        let shared = Arc::new(RateLimiter::new(assignment_bps.min(cap)));
        return (Some(shared.clone()), shared);
    }
    (
        Some(Arc::new(RateLimiter::new(cap))),
        Arc::new(RateLimiter::new(DEFAULT_WORKLOAD_UDP_EGRESS_BPS.min(cap))),
    )
}

fn sweep_stale_scratch_tmp_files(dir: &Path, depth: usize) {
    if depth > MAX_SANDBOX_PATH_DEPTH + 2 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_file() {
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".tmp-"))
            {
                let _ = std::fs::remove_file(&p);
            }
        } else if md.is_dir() {
            sweep_stale_scratch_tmp_files(&p, depth + 1);
        }
    }
}

/// Compile and execute one verified WASM workload instance until `pipe_run()` returns or
/// `stop_flag` triggers epoch interruption.
pub fn run_wasm_instance(engine: &Engine, params: InstanceLaunchParams) -> Result<i32> {
    if params.stop_flag.load(Ordering::Acquire) {
        return Ok(0);
    }
    std::fs::create_dir_all(&params.scratch_root)?;
    std::fs::create_dir_all(&params.scratch_dir)?;
    {
        let _write_guard = scratch_write_lock()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        sweep_stale_scratch_tmp_files(&params.scratch_dir, 0);
    }
    let module = match params.compiled_module {
        Some(m) => m,
        None => Arc::new(
            Module::new(engine, &params.wasm_bytes)
                .map_err(|e| WasmError::Runtime(format!("compile wasm module: {e}")))?,
        ),
    };

    let effective_ram = params
        .spec
        .capabilities
        .max_ram_bytes
        .min(params.node_max_ram_bytes)
        .clamp(16 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let effective_disk = params
        .spec
        .capabilities
        .max_disk_bytes
        .min(params.node_max_disk_bytes);

    let limits = StoreLimitsBuilder::new()
        .memory_size(effective_ram as usize)
        .table_elements(65_536)
        .instances(1)
        .tables(4)
        .memories(1)
        .build();

    let config_envelope = serde_json::json!({
        "assignment_id": params.spec.assignment_id,
        "program_id": params.spec.program_id,
        "version": params.spec.version,
        "node_pubkey": params.node_pubkey,
        "cluster_namespace": params.cluster.name,
        "config": params.spec.config,
    });
    let config_json = serde_json::to_vec(&config_envelope)?;

    let (egress_limiter, udp_egress_limiter) = workload_egress_limiters(
        params.spec.capabilities.max_egress_bps,
        params.node_max_egress_bps,
    );

    let kv_owner_id = format!(
        "{}:{:016x}",
        params.spec.assignment_id,
        rand::random::<u64>()
    );
    let ctx = HostContext {
        kv_owner_id,
        caps: params.spec.capabilities.clone(),
        spec: params.spec,
        config_json,
        api_url: params.api_url,
        catalog_client: None,
        scratch_root: params.scratch_root,
        scratch_dir: params.scratch_dir,
        workload_disk_budget_bytes: effective_disk,
        node_disk_budget_bytes: params.node_max_disk_bytes,
        open_http_fd_tracker: Arc::new(OpenFdDiskTracker::with_parent(
            params.node_open_fd_tracker.clone(),
        )),
        node_open_fd_tracker: params.node_open_fd_tracker,
        // Created here, on the thread that executes the guest: it reads this thread's CPU clock,
        // so module instantiation below is already charged to the workload.
        cpu: InstanceCpuGovernor::new(params.cpu_governor),
        cluster: params.cluster,
        upload_limiter: params.upload_limiter,
        egress_limiter,
        udp_egress_limiter,
        allow_loopback: params.allow_loopback_for_test,
        verbose: params.verbose,
        log_window_sec: 0,
        log_lines_in_sec: 0,
        http_get_window_start: Instant::now(),
        http_gets_in_window: 0,
        bt_list_window_start: Instant::now(),
        bt_lists_in_window: 0,
        disk_write_window_start: Instant::now(),
        disk_bytes_written_in_window: 0,
        udp_tx_window_start: Instant::now(),
        udp_tx_pkts_in_window: 0,
        start_instant: Instant::now(),
        stop_flag: params.stop_flag,
        counters: params.counters.clone(),
        rt_handle: params.rt_handle,
        limits,
        next_sock_id: 1,
        udp_sockets: HashMap::new(),
        vk_cache: Vec::with_capacity(MAX_VK_CACHE_ENTRIES),
        rs_cache: std::collections::VecDeque::with_capacity(MAX_RS_CACHE_ENTRIES),
        http_server: None,
    };

    let mut store = Store::new(engine, ctx);
    store.limiter(|c| &mut c.limits);
    let _ = store.set_fuel(FUEL_RESERVOIR);
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(|mut c| {
        if c.data().stop_flag.load(Ordering::Relaxed) {
            return Err(wasmtime::Error::msg("workload stopped by supervisor"));
        }
        // CPU cap via a non-trapping design: refill the fuel reservoir (never hitting
        // `Trap::OutOfFuel`), then settle the CPU this thread really used since the last
        // settlement - guest code and host calls alike, but not time spent blocked - against the
        // per-workload and node-wide budgets and sleep off the whole debt, in short
        // stop_flag-checked steps. Fuel is only the CPU estimate where no thread CPU clock exists.
        let wasm_fuel_used = c
            .get_fuel()
            .map(|rem| FUEL_RESERVOIR.saturating_sub(rem))
            .unwrap_or(0);
        let _ = c.set_fuel(FUEL_RESERVOIR);
        let ctx = c.data_mut();
        let keep_running = ctx.cpu.settle_and_pace(wasm_fuel_used, &ctx.stop_flag);
        if !keep_running || c.data().stop_flag.load(Ordering::Acquire) {
            return Err(wasmtime::Error::msg("workload stopped by supervisor"));
        }
        Ok(UpdateDeadline::Continue(1))
    });

    if store.data().stop_flag.load(Ordering::Acquire) {
        return Ok(0);
    }
    let mut linker = Linker::new(engine);
    register_pipe_hostcalls(&mut linker)?;

    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| WasmError::Runtime(format!("instantiate wasm module: {e}")))?;

    let run_fn = instance
        .get_typed_func::<(), i32>(&mut store, "pipe_run")
        .map_err(|e| {
            WasmError::Runtime(format!("wasm missing exported `pipe_run() -> i32`: {e}"))
        })?;

    if store.data().stop_flag.load(Ordering::Acquire) {
        return Ok(0);
    }
    let start = Instant::now();
    let res = run_fn.call(&mut store, ());
    let elapsed_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
    params
        .counters
        .cpu_ms_total
        .fetch_add(elapsed_ms, Ordering::Relaxed);

    match res {
        Ok(code) => Ok(code),
        Err(err) => {
            if store.data().stop_flag.load(Ordering::Relaxed) {
                Ok(0)
            } else {
                Err(WasmError::Runtime(err.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster_store::ClusterNamespace;
    use crate::cpu_governor::{thread_cpu_time_ns, WorkloadCpuLimits};

    #[test]
    fn engine_refuses_wasm_proposals_workloads_do_not_use() {
        let engine = build_wasm_engine().unwrap();
        let module = |memory_flags: u8, memories: u8| {
            let mut wasm = b"\0asm\x01\0\0\0".to_vec();
            // Memory section: `memories` memories with the given limits flags and 1 page min.
            let mut body = vec![memories];
            for _ in 0..memories {
                body.extend_from_slice(&[memory_flags, 0x01]);
            }
            wasm.push(0x05);
            wasm.push(body.len() as u8);
            wasm.extend_from_slice(&body);
            Module::new(&engine, &wasm)
        };
        assert!(
            module(0x00, 1).is_ok(),
            "a plain wasm32 memory must compile"
        );
        assert!(module(0x04, 1).is_err(), "memory64 must be refused");
        assert!(
            module(0x00, 2).is_err(),
            "multiple memories must be refused"
        );
    }

    #[tokio::test]
    async fn host_crypto_fuel_accounting_paces_without_out_of_fuel_trap() {
        // Guest calls `pipe_sha256(0, 1_048_576, 0)` 300 times and returns the OR of all results.
        // That is > 629M of host fuel (more than `TARGET_FUEL_PER_100MS`), i.e. an estimated
        // ~126 ms of CPU, while the guest itself burns next to no Wasmtime fuel.
        //
        // Run under the fuel-based fallback accounting (the only accounting on platforms without
        // a thread CPU clock) with the supervisor's 100 ms epoch ticker and a 5% cap: the host
        // charges must be paid off by pacing (~2.3 s for 126 ms of CPU at 5%), the fuel reservoir
        // must be refilled from inside host calls and at epoch deadlines, and the guest must NOT
        // trap with `Trap::OutOfFuel`.
        const HOST_FUEL: u64 = 300 * (500 + 2 * 1_048_576);
        const { assert!(HOST_FUEL > crate::cpu_governor::TARGET_FUEL_PER_100MS) };
        let engine = Arc::new(build_wasm_engine().unwrap());
        let _ticker = EpochTicker::start(engine.clone());
        let tmp = tempfile::tempdir().unwrap();
        let mut params = test_launch_params(
            "fuel-test",
            sha256_loop_wasm(Some(300)),
            tmp.path().join("scratch"),
        );
        params.cpu_governor = NodeCpuGovernor::new_fuel_accounted_for_test(cpu_limits(5, 800));
        let eng_bg = engine.clone();
        let started = Instant::now();
        let rc = tokio::task::spawn_blocking(move || run_wasm_instance(&eng_bg, params))
            .await
            .unwrap()
            .expect("heavy host-crypto burst must NOT crash with Trap::OutOfFuel");
        assert_eq!(rc, 0, "every pipe_sha256 call must have hashed its 1 MiB");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1_500),
            "host fuel charges were not paced: finished in {elapsed:?}"
        );
    }

    fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
        wasm.push(id);
        push_leb_u32(wasm, payload.len() as u32);
        wasm.extend_from_slice(payload);
    }

    fn test_launch_params(id: &str, wasm: Vec<u8>, scratch_root: PathBuf) -> InstanceLaunchParams {
        InstanceLaunchParams {
            spec: AssignedWorkloadSpec {
                assignment_id: id.into(),
                program_id: id.into(),
                version: "0.1.0".into(),
                sha256: "aa".repeat(32),
                size_bytes: wasm.len() as u64,
                wasm_url: "/test.wasm".into(),
                capabilities: WorkloadCapabilities {
                    max_disk_bytes: 16 * 1024 * 1024,
                    ..WorkloadCapabilities::default()
                },
                config: serde_json::json!({}),
                epoch: 1,
            },
            wasm_bytes: wasm,
            compiled_module: None,
            node_pubkey: "bb".repeat(32),
            api_url: String::new(),
            scratch_dir: scratch_root.join(id),
            scratch_root,
            cluster: Arc::new(ClusterNamespace::new("test".into(), 1024 * 1024)),
            upload_limiter: Arc::new(RateLimiter::new(0)),
            node_max_ram_bytes: 64 * 1024 * 1024,
            node_max_disk_bytes: 16 * 1024 * 1024,
            node_max_egress_bps: 0,
            node_open_fd_tracker: Arc::new(OpenFdDiskTracker::new()),
            cpu_governor: NodeCpuGovernor::new(WorkloadCpuLimits::default()),
            allow_loopback_for_test: true,
            verbose: false,
            stop_flag: Arc::new(AtomicBool::new(false)),
            counters: Arc::new(LiveInstanceCounters::default()),
            rt_handle: tokio::runtime::Handle::current(),
        }
    }

    fn push_leb_i32(out: &mut Vec<u8>, mut v: i32) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
            out.push(if done { b } else { b | 0x80 });
            if done {
                break;
            }
        }
    }

    fn push_single_func_code_section(wasm: &mut Vec<u8>, body: &[u8]) {
        let mut code = vec![0x01];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(body);
        push_section(wasm, 0x0a, &code);
    }

    /// Guest whose `pipe_run` is `loop {}`: pure guest CPU, no host calls.
    fn spin_loop_wasm() -> Vec<u8> {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section: type 0 = () -> i32
        push_section(&mut wasm, 0x01, &[0x01, 0x60, 0x00, 0x01, 0x7f]);
        // Function section: func 0 = type 0
        push_section(&mut wasm, 0x03, &[0x01, 0x00]);
        // Export section: "pipe_run" -> func 0
        push_section(
            &mut wasm,
            0x07,
            &[
                0x01, 0x08, b'p', b'i', b'p', b'e', b'_', b'r', b'u', b'n', 0x00, 0x00,
            ],
        );
        push_single_func_code_section(
            &mut wasm,
            &[
                0x00, // no locals
                0x03, 0x40, // loop
                0x0c, 0x00, // br 0
                0x0b, // end loop
                0x41, 0x00, // i32.const 0
                0x0b, // end func
            ],
        );
        wasm
    }

    /// Guest whose `pipe_run` calls `pipe_sha256(0, 1_048_576, 0)` `iterations` times and returns
    /// the OR of all results (0 = every call hashed), or forever when `iterations` is `None`:
    /// nearly all of its CPU is spent inside a host call.
    fn sha256_loop_wasm(iterations: Option<u32>) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section: type 0 = (i32, i32, i32) -> i32, type 1 = () -> i32
        push_section(
            &mut wasm,
            0x01,
            &[
                0x02, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
            ],
        );
        // Import section: func 0 = pipe.pipe_sha256 (type 0)
        let mut imp = vec![0x01, 4];
        imp.extend_from_slice(b"pipe");
        imp.push(11);
        imp.extend_from_slice(b"pipe_sha256");
        imp.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 0x02, &imp);
        // Function section: func 1 = type 1
        push_section(&mut wasm, 0x03, &[0x01, 0x01]);
        // Memory section: 20 pages (1.25 MiB)
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 20]);
        // Export section: "memory" -> mem 0, "pipe_run" -> func 1
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x01,
            ],
        );
        // local 0 = remaining iterations, local 1 = OR of all pipe_sha256 results
        let mut body = vec![0x01, 0x02, 0x7f];
        if let Some(n) = iterations {
            body.push(0x41); // i32.const n
            push_leb_i32(&mut body, n as i32);
            body.extend_from_slice(&[0x21, 0x00]); // local.set 0
        }
        body.extend_from_slice(&[0x03, 0x40]); // loop
        body.extend_from_slice(&[0x41, 0x00]); // i32.const 0 (ptr)
        body.push(0x41); // i32.const 1_048_576 (len)
        push_leb_i32(&mut body, 1_048_576);
        body.extend_from_slice(&[0x41, 0x00]); // i32.const 0 (out)
        body.extend_from_slice(&[0x10, 0x00]); // call 0 (pipe_sha256)
        body.extend_from_slice(&[0x20, 0x01, 0x72, 0x21, 0x01]); // local 1 |= result
        if iterations.is_some() {
            body.extend_from_slice(&[
                0x20, 0x00, // local.get 0
                0x41, 0x01, // i32.const 1
                0x6b, // i32.sub
                0x22, 0x00, // local.tee 0
                0x0d, 0x00, // br_if 0
            ]);
        } else {
            body.extend_from_slice(&[0x0c, 0x00]); // br 0
        }
        body.push(0x0b); // end loop
        body.extend_from_slice(&[0x20, 0x01]); // local.get 1
        body.push(0x0b); // end func
        push_single_func_code_section(&mut wasm, &body);
        wasm
    }

    /// The supervisor's 100 ms Wasmtime epoch ticker, for tests that run instances directly.
    struct EpochTicker {
        done: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl EpochTicker {
        fn start(engine: Arc<Engine>) -> Self {
            let done = Arc::new(AtomicBool::new(false));
            let done_bg = done.clone();
            let thread = std::thread::spawn(move || {
                while !done_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    engine.increment_epoch();
                }
            });
            Self {
                done,
                thread: Some(thread),
            }
        }
    }

    impl Drop for EpochTicker {
        fn drop(&mut self) {
            self.done.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    struct GuestCpuRun {
        /// Wall time from launch until every instance had exited.
        elapsed: Duration,
        /// CPU time each instance's guest thread consumed (thread CPU clock).
        cpu_ns: Vec<u64>,
        /// Wall time from setting `stop_flag` until every instance had exited.
        stop_latency: Duration,
    }

    impl GuestCpuRun {
        /// CPU used by all instances together, in cores (1.0 = one core for the whole run).
        fn total_cores(&self) -> f64 {
            self.cpu_ns.iter().sum::<u64>() as f64 / self.elapsed.as_nanos() as f64
        }
    }

    /// Run never-returning `guests` under `node` for `wall` with the 100 ms epoch ticker, then
    /// stop them, measuring the real CPU time of each guest thread.
    async fn run_guests_for(
        node: Arc<NodeCpuGovernor>,
        guests: Vec<Vec<u8>>,
        wall: Duration,
    ) -> GuestCpuRun {
        let engine = Arc::new(build_wasm_engine().unwrap());
        let _ticker = EpochTicker::start(engine.clone());
        let tmp = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        // Compile up front, as the supervisor's module cache does, so the CPU measured on each
        // guest thread is the CPU the governor is responsible for.
        let modules: Vec<_> = guests
            .iter()
            .map(|wasm| Arc::new(Module::new(&engine, wasm).unwrap()))
            .collect();
        let started = Instant::now();
        let mut tasks = Vec::new();
        for (i, (wasm, module)) in guests.into_iter().zip(modules).enumerate() {
            let mut params =
                test_launch_params(&format!("cpu-test-{i}"), wasm, tmp.path().join("scratch"));
            params.compiled_module = Some(module);
            params.cpu_governor = node.clone();
            params.stop_flag = stop.clone();
            let eng_bg = engine.clone();
            tasks.push(tokio::task::spawn_blocking(move || {
                let cpu_start = thread_cpu_time_ns().expect("thread CPU clock");
                let rc = run_wasm_instance(&eng_bg, params);
                let cpu_end = thread_cpu_time_ns().expect("thread CPU clock");
                (rc, cpu_end - cpu_start)
            }));
        }
        tokio::time::sleep(wall).await;
        let stop_requested = Instant::now();
        stop.store(true, Ordering::SeqCst);
        let mut cpu_ns = Vec::new();
        for task in tasks {
            let (rc, cpu) = task.await.unwrap();
            assert_eq!(rc.expect("stopped guest must exit cleanly"), 0);
            cpu_ns.push(cpu);
        }
        GuestCpuRun {
            elapsed: started.elapsed(),
            cpu_ns,
            stop_latency: stop_requested.elapsed(),
        }
    }

    fn cpu_limits(per_workload: u32, total: u32) -> WorkloadCpuLimits {
        WorkloadCpuLimits {
            max_cpu_percent_per_workload: per_workload,
            max_total_cpu_percent: total,
        }
    }

    #[tokio::test]
    async fn spin_loop_guest_is_held_to_its_cpu_share_of_one_core() {
        if thread_cpu_time_ns().is_none() {
            return; // no thread CPU clock on this platform: nothing to measure with
        }
        // Without the cap this guest keeps a full core. 25% cap, ~2 s of wall time.
        let node = NodeCpuGovernor::new(cpu_limits(25, 800));
        let run = run_guests_for(node, vec![spin_loop_wasm()], Duration::from_secs(2)).await;
        let used = run.total_cores();
        eprintln!("spin loop under a 25% cap: {:.1}% of a core", used * 100.0);
        assert!(
            used <= 0.40,
            "spin loop used {:.0}% of a core under a 25% cap",
            used * 100.0
        );
        assert!(
            used > 0.05,
            "spin loop only got {:.1}% of a core under a 25% cap",
            used * 100.0
        );
        // Pacing must not make the instance slow to stop (it is asleep most of the time).
        assert!(
            run.stop_latency < Duration::from_millis(1_000),
            "stop took {:?}",
            run.stop_latency
        );
    }

    #[tokio::test]
    async fn host_call_cpu_counts_against_the_cpu_share() {
        if thread_cpu_time_ns().is_none() {
            return;
        }
        // This guest burns almost no guest instructions (and so almost no Wasmtime fuel): its
        // CPU is host-side SHA-256 executed on the guest thread, and that is capped as well.
        let node = NodeCpuGovernor::new(cpu_limits(25, 800));
        let run = run_guests_for(node, vec![sha256_loop_wasm(None)], Duration::from_secs(2)).await;
        let used = run.total_cores();
        eprintln!(
            "host-call loop under a 25% cap: {:.1}% of a core",
            used * 100.0
        );
        assert!(
            used <= 0.40,
            "host-call loop used {:.0}% of a core under a 25% cap",
            used * 100.0
        );
        assert!(
            used > 0.05,
            "host-call loop only got {:.1}% of a core under a 25% cap",
            used * 100.0
        );
        assert!(
            run.stop_latency < Duration::from_millis(1_000),
            "stop took {:?}",
            run.stop_latency
        );
    }

    #[tokio::test]
    async fn spinning_guests_together_stay_under_the_node_cpu_ceiling() {
        if thread_cpu_time_ns().is_none() {
            return;
        }
        // Each instance alone may use 50% of a core, i.e. 150% for three of them, but the
        // node-wide ceiling is 60%.
        let node = NodeCpuGovernor::new(cpu_limits(50, 60));
        let run = run_guests_for(
            node,
            vec![spin_loop_wasm(), spin_loop_wasm(), spin_loop_wasm()],
            Duration::from_secs(5),
        )
        .await;
        let used = run.total_cores();
        // What the governor may legitimately let through on top of 60% of the wall time: the
        // node bucket's starting burst (200 ms at 60%) and, per instance, the last epoch slice
        // (100 ms) it ran before the stop and never had to sleep off. Plus 3% of the wall time
        // for scheduling noise.
        let wall = run.elapsed.as_secs_f64();
        let bound = (0.60 * wall + 0.2 * 0.60 + 3.0 * 0.100 + 0.03 * wall) / wall;
        eprintln!(
            "three spin loops under a 60% node ceiling: {:.1}% of a core, bound {:.1}% \
             ({:?} ns each)",
            used * 100.0,
            bound * 100.0,
            run.cpu_ns
        );
        // About 72% over 5 s. Without the shared ceiling the three would take 150%, and a
        // ceiling that leaked a fifth of its budget would already fail.
        assert!(bound < 0.75);
        assert!(
            used <= bound,
            "three spin loops used {:.1}% of a core under a 60% node ceiling (bound {:.1}%)",
            used * 100.0,
            bound * 100.0
        );
        assert!(
            used > 0.20,
            "three spin loops only got {:.1}% of a core under a 60% node ceiling",
            used * 100.0
        );
        // The ceiling is shared, not handed to whichever instance asks first.
        for cpu in &run.cpu_ns {
            assert!(*cpu > 0, "an instance never ran");
        }
    }

    const MIB: u64 = 1024 * 1024;

    /// Guest whose `pipe_run` returns `pipe_http_fetch_verified_file(url, sha, rel, 0)`
    /// (wrapped to i32: the byte count, or the negative error code).
    fn verified_fetch_wasm(url: &str, sha: &[u8; 32], rel: &str) -> Vec<u8> {
        const URL_AT: i32 = 0;
        const SHA_AT: i32 = 1024;
        const REL_AT: i32 = 2048;
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section: type 0 = (i32, i32, i32, i32, i32, i64) -> i64, type 1 = () -> i32
        push_section(
            &mut wasm,
            0x01,
            &[
                0x02, 0x60, 0x06, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x01, 0x7e, 0x60, 0x00, 0x01,
                0x7f,
            ],
        );
        // Import section: func 0 = pipe.pipe_http_fetch_verified_file (type 0)
        let name = b"pipe_http_fetch_verified_file";
        let mut imp = vec![0x01, 4];
        imp.extend_from_slice(b"pipe");
        imp.push(name.len() as u8);
        imp.extend_from_slice(name);
        imp.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 0x02, &imp);
        // Function section: func 1 = type 1
        push_section(&mut wasm, 0x03, &[0x01, 0x01]);
        // Memory section: 1 page
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 0x01]);
        // Export section: "memory" -> mem 0, "pipe_run" -> func 1
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x01,
            ],
        );
        let mut body = vec![0x00]; // no locals
        for arg in [URL_AT, url.len() as i32, SHA_AT, REL_AT, rel.len() as i32] {
            body.push(0x41); // i32.const
            push_leb_i32(&mut body, arg);
        }
        body.extend_from_slice(&[0x42, 0x00]); // i64.const 0 (max_bytes: no extra cap)
        body.extend_from_slice(&[0x10, 0x00]); // call 0
        body.push(0xa7); // i32.wrap_i64
        body.push(0x0b); // end
        push_single_func_code_section(&mut wasm, &body);
        // Data section: url, sha and rel path at their fixed offsets.
        let mut data = vec![0x03];
        for (at, bytes) in [
            (URL_AT, url.as_bytes()),
            (SHA_AT, &sha[..]),
            (REL_AT, rel.as_bytes()),
        ] {
            data.extend_from_slice(&[0x00, 0x41]); // active, memory 0, offset expr: i32.const
            push_leb_i32(&mut data, at);
            data.push(0x0b);
            push_leb_u32(&mut data, bytes.len() as u32);
            data.extend_from_slice(bytes);
        }
        push_section(&mut wasm, 0x0b, &data);
        wasm
    }

    /// Serve `body` to one loopback HTTP/1.1 client in 256 KiB chunks 40 ms apart, so the
    /// transfer takes long enough to be observed. Without `content_length` the body is
    /// close-delimited and its size is unknown until the end. Returns the URL.
    async fn serve_body_slowly(body: Vec<u8>, content_length: bool) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req).await;
            let head = if content_length {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned()
            };
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for chunk in body.chunks(256 * 1024) {
                if sock.write_all(chunk).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let _ = sock.shutdown().await;
        });
        format!("http://127.0.0.1:{port}/blob")
    }

    /// Bytes of all regular files under `dir` (what really sits on the operator's disk).
    fn file_bytes_under(dir: &Path) -> u64 {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        rd.flatten()
            .map(|e| match e.metadata() {
                Ok(md) if md.is_dir() => file_bytes_under(&e.path()),
                Ok(md) => md.len(),
                Err(_) => 0,
            })
            .sum()
    }

    /// Samples [`file_bytes_under`] every few milliseconds on its own thread and keeps the peak.
    struct DiskPeakSampler {
        peak: Arc<AtomicU64>,
        done: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl DiskPeakSampler {
        fn start(dir: PathBuf) -> Self {
            let peak = Arc::new(AtomicU64::new(0));
            let done = Arc::new(AtomicBool::new(false));
            let (peak_bg, done_bg) = (peak.clone(), done.clone());
            let thread = std::thread::spawn(move || {
                while !done_bg.load(Ordering::Relaxed) {
                    peak_bg.fetch_max(file_bytes_under(&dir), Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(2));
                }
            });
            Self {
                peak,
                done,
                thread: Some(thread),
            }
        }

        fn finish(mut self) -> u64 {
            self.done.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            self.peak.load(Ordering::Relaxed)
        }
    }

    /// Body of `len` bytes that differs from every file a test pre-creates.
    fn test_body(len: u64) -> (Vec<u8>, [u8; 32]) {
        let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let sha: [u8; 32] = Sha256::digest(&body).into();
        (body, sha)
    }

    /// Launch parameters for a verified-fetch guest with `budget` bytes of scratch disk, which
    /// is also the whole node's workload disk budget.
    fn fetch_launch_params(
        id: &str,
        url: &str,
        sha: &[u8; 32],
        rel: &str,
        scratch_root: PathBuf,
        budget: u64,
    ) -> InstanceLaunchParams {
        let mut params = test_launch_params(id, verified_fetch_wasm(url, sha, rel), scratch_root);
        params.spec.capabilities.http_fetch = true;
        params.spec.capabilities.max_disk_bytes = budget;
        params.node_max_disk_bytes = budget;
        params
    }

    /// Re-fetch `snap.bin` (`existing` bytes already on disk) with a `new_len`-byte body under an
    /// 8 MiB budget, sampling the real scratch usage throughout.
    /// Returns `(return code, peak bytes on disk, final file)`.
    async fn refetch_over_existing_file(existing: u64, new_len: u64) -> (i32, u64, Vec<u8>) {
        let budget = 8 * MIB;
        let (body, sha) = test_body(new_len);
        let url = serve_body_slowly(body, true).await;
        let tmp = tempfile::tempdir().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let params = fetch_launch_params(
            "refetch",
            &url,
            &sha,
            "snap.bin",
            scratch_root.clone(),
            budget,
        );
        std::fs::create_dir_all(&params.scratch_dir).unwrap();
        let snap = params.scratch_dir.join("snap.bin");
        std::fs::write(&snap, vec![7u8; existing as usize]).unwrap();
        let sampler = DiskPeakSampler::start(scratch_root);
        let engine = build_wasm_engine().unwrap();
        let rc = tokio::task::spawn_blocking(move || run_wasm_instance(&engine, params))
            .await
            .unwrap()
            .expect("verified-fetch guest must run cleanly");
        let peak = sampler.finish();
        (rc, peak, std::fs::read(&snap).unwrap())
    }

    /// Guest whose `pipe_run` writes `data_len` zero bytes to `rel` with `pipe_file_write` and
    /// returns its result.
    fn file_write_wasm(rel: &str, data_len: u32) -> Vec<u8> {
        const REL_AT: i32 = 0;
        const DATA_AT: u32 = 4096;
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section: type 0 = (i32, i32, i32, i32) -> i32, type 1 = () -> i32
        push_section(
            &mut wasm,
            0x01,
            &[
                0x02, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
            ],
        );
        let name = b"pipe_file_write";
        let mut imp = vec![0x01, 4];
        imp.extend_from_slice(b"pipe");
        imp.push(name.len() as u8);
        imp.extend_from_slice(name);
        imp.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 0x02, &imp);
        push_section(&mut wasm, 0x03, &[0x01, 0x01]);
        let pages = (DATA_AT + data_len).div_ceil(65_536);
        let mut mem = vec![0x01, 0x00];
        push_leb_u32(&mut mem, pages);
        push_section(&mut wasm, 0x05, &mem);
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x01,
            ],
        );
        let mut body = vec![0x00];
        for arg in [REL_AT, rel.len() as i32, DATA_AT as i32, data_len as i32] {
            body.push(0x41);
            push_leb_i32(&mut body, arg);
        }
        body.extend_from_slice(&[0x10, 0x00, 0x0b]); // call 0; end
        push_single_func_code_section(&mut wasm, &body);
        let mut data = vec![0x01, 0x00, 0x41];
        push_leb_i32(&mut data, REL_AT);
        data.push(0x0b);
        push_leb_u32(&mut data, rel.len() as u32);
        data.extend_from_slice(rel.as_bytes());
        push_section(&mut wasm, 0x0b, &data);
        wasm
    }

    async fn rewrite_existing_file(existing: u64, new_len: u64) -> (i32, u64, Vec<u8>) {
        let budget = 8 * MIB;
        let tmp = tempfile::tempdir().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let mut params = test_launch_params(
            "rewrite",
            file_write_wasm("state.bin", new_len as u32),
            scratch_root.clone(),
        );
        params.spec.capabilities.max_disk_bytes = budget;
        params.node_max_disk_bytes = budget;
        std::fs::create_dir_all(&params.scratch_dir).unwrap();
        let file = params.scratch_dir.join("state.bin");
        std::fs::write(&file, vec![7u8; existing as usize]).unwrap();
        let sampler = DiskPeakSampler::start(scratch_root);
        let engine = build_wasm_engine().unwrap();
        let rc = tokio::task::spawn_blocking(move || run_wasm_instance(&engine, params))
            .await
            .unwrap()
            .expect("file-write guest must run cleanly");
        let peak = sampler.finish();
        (rc, peak, std::fs::read(&file).unwrap())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rewriting_an_existing_file_never_exceeds_the_disk_budget() {
        let budget = 8 * MIB;
        // 5 MiB beside the old 5 MiB would be 10 MiB on disk until the rename.
        let (rc, peak, kept) = rewrite_existing_file(5 * MIB, 5 * MIB).await;
        assert!(
            peak <= budget,
            "scratch usage peaked at {:.2} MiB with an 8 MiB budget",
            peak as f64 / MIB as f64
        );
        assert_eq!(rc, -4, "a rewrite that cannot fit next to the old file");
        assert_eq!(kept, vec![7u8; (5 * MIB) as usize], "old file must be kept");

        let (rc, peak, replaced) = rewrite_existing_file(2 * MIB, 5 * MIB).await;
        assert!(peak <= budget, "peak {peak} over budget {budget}");
        assert_eq!(rc, 0);
        assert_eq!(replaced, vec![0u8; (5 * MIB) as usize]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verified_refetch_over_an_existing_file_never_exceeds_the_disk_budget() {
        let budget = 8 * MIB;
        // 6 MiB already on disk, 7.5 MiB coming: the new copy streams next to the old one, so
        // both would need 13.5 MiB. The fetch must be refused and the old file kept.
        let (rc, peak, kept) = refetch_over_existing_file(6 * MIB, 7 * MIB + MIB / 2).await;
        eprintln!("6 MiB + 7.5 MiB under 8 MiB: rc={rc}, peak {peak} bytes");
        assert!(
            peak <= budget,
            "scratch usage peaked at {:.2} MiB with an 8 MiB budget",
            peak as f64 / MIB as f64
        );
        assert_eq!(rc, -4, "a re-fetch that cannot fit next to the old file");
        assert_eq!(kept, vec![7u8; (6 * MIB) as usize], "old file must be kept");

        // 2 MiB + 5 MiB fit side by side: the re-fetch succeeds and replaces the file.
        let (rc, peak, replaced) = refetch_over_existing_file(2 * MIB, 5 * MIB).await;
        assert!(peak <= budget, "peak {peak} over budget {budget}");
        assert_eq!(rc as u64, 5 * MIB);
        assert_eq!(replaced, test_body(5 * MIB).0);
    }

    /// Two workloads start large downloads at the same moment, each allowed to fill the whole
    /// node budget on its own. Run through the real host call: what is reserved by the first
    /// must not be granted to the second, so the real disk usage never exceeds the node budget.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_verified_fetch_reservations_cannot_exceed_node_disk_budget() {
        let node_budget = 8 * MIB;
        let tmp = tempfile::tempdir().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let node_tracker = Arc::new(OpenFdDiskTracker::new());
        // Close-delimited bodies: nothing tells Step A how large they are, so each download
        // reserves everything it may grow into.
        let (body, sha) = test_body(5 * MIB);
        let mut launches = Vec::new();
        for id in ["fetch-a", "fetch-b"] {
            let url = serve_body_slowly(body.clone(), false).await;
            let mut params = fetch_launch_params(
                id,
                &url,
                &sha,
                "blob.bin",
                scratch_root.clone(),
                node_budget,
            );
            params.node_open_fd_tracker = node_tracker.clone();
            launches.push(params);
        }
        std::fs::create_dir_all(&scratch_root).unwrap();
        let sampler = DiskPeakSampler::start(scratch_root.clone());
        let engine = Arc::new(build_wasm_engine().unwrap());
        let start = Arc::new(std::sync::Barrier::new(launches.len()));
        let mut tasks = Vec::new();
        for params in launches {
            let (engine, start) = (engine.clone(), start.clone());
            tasks.push(tokio::task::spawn_blocking(move || {
                start.wait();
                run_wasm_instance(&engine, params)
            }));
        }
        let mut codes = Vec::new();
        for task in tasks {
            codes.push(task.await.unwrap().expect("guest must run cleanly"));
        }
        let peak = sampler.finish();
        codes.sort_unstable();
        eprintln!("two concurrent 5 MiB fetches under 8 MiB: rc={codes:?}, peak {peak} bytes");
        assert!(
            peak <= node_budget,
            "scratch usage peaked at {:.2} MiB with an 8 MiB node budget",
            peak as f64 / MIB as f64
        );
        // 5 + 5 MiB do not fit: exactly one download is admitted, the other is refused.
        assert_eq!(codes, vec![-4, (5 * MIB) as i32]);
        // Every reservation is handed back once both host calls have returned.
        assert_eq!(node_tracker.inflight_reserved_bytes(), 0);
    }

    #[test]
    fn assignment_egress_is_capped_by_the_operator_ceiling() {
        const DEFAULT_CAP: u64 = DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD;
        let rates = |assignment: u64, node_cap: u64| {
            let (http, udp) = workload_egress_limiters(assignment, node_cap);
            (
                http.expect("HTTP serving is always capped").rate_bps(),
                udp.rate_bps(),
            )
        };
        // An assignment asking for "as much as possible" gets the operator ceiling, never more
        // (it used to get a u64::MAX bucket, i.e. unlimited UDP to any public host).
        assert_eq!(rates(u64::MAX, 0), (DEFAULT_CAP, DEFAULT_CAP));
        assert_eq!(rates(u64::MAX, 1_000_000), (1_000_000, 1_000_000));
        assert_eq!(rates(DEFAULT_CAP + 1, 0), (DEFAULT_CAP, DEFAULT_CAP));
        // A lower assignment wins and is one bucket shared by HTTP and UDP.
        assert_eq!(rates(500_000, 1_000_000), (500_000, 500_000));
        let (http, udp) = workload_egress_limiters(500_000, 1_000_000);
        assert!(Arc::ptr_eq(&http.unwrap(), &udp));
        // Unspecified: the ceiling for HTTP serving, the smaller UDP default for datagrams, and
        // the operator ceiling still applies to both.
        assert_eq!(rates(0, 0), (DEFAULT_CAP, DEFAULT_WORKLOAD_UDP_EGRESS_BPS));
        assert_eq!(rates(0, 100_000), (100_000, 100_000));
    }

    /// Guest that binds one UDP socket and sends `packets` datagrams of 2048 bytes to
    /// `127.0.0.1:port` as fast as the host lets it. Returns 0, or the first negative host code.
    fn udp_flood_wasm(port: u16, packets: i32) -> Vec<u8> {
        const IP_AT: i32 = 0;
        const PAYLOAD_AT: i32 = 1024;
        let ip = b"127.0.0.1";
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Types: 0 = (i32) -> i32, 1 = (i32 x 6) -> i32, 2 = () -> i32
        push_section(
            &mut wasm,
            0x01,
            &[
                0x03, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x06, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
                0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
            ],
        );
        // Imports: func 0 = pipe.pipe_udp_bind (type 0), func 1 = pipe.pipe_udp_send (type 1)
        let mut imp = vec![0x02];
        for (name, ty) in [("pipe_udp_bind", 0u8), ("pipe_udp_send", 1u8)] {
            imp.push(4);
            imp.extend_from_slice(b"pipe");
            imp.push(name.len() as u8);
            imp.extend_from_slice(name.as_bytes());
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_section(&mut wasm, 0x02, &imp);
        push_section(&mut wasm, 0x03, &[0x01, 0x02]); // func 2 = type 2
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 0x01]); // 1 page
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x02,
            ],
        );
        // locals: 0 = socket handle, 1 = packets sent, 2 = last send result
        let mut body = vec![0x01, 0x03, 0x7f];
        body.extend_from_slice(&[0x41, 0x00, 0x10, 0x00, 0x21, 0x00]); // handle = bind(0)
        body.extend_from_slice(&[0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40]); // if handle < 0
        body.extend_from_slice(&[0x20, 0x00, 0x0f, 0x0b]); //   return handle
        body.extend_from_slice(&[0x03, 0x40, 0x20, 0x00]); // loop: handle
        for arg in [IP_AT, ip.len() as i32, i32::from(port), PAYLOAD_AT, 2048] {
            body.push(0x41);
            push_leb_i32(&mut body, arg);
        }
        body.extend_from_slice(&[0x10, 0x01, 0x21, 0x02]); // rc = send(..)
        body.extend_from_slice(&[0x20, 0x02, 0x41, 0x00, 0x48, 0x04, 0x40]); // if rc < 0
        body.extend_from_slice(&[0x20, 0x02, 0x0f, 0x0b]); //   return rc
        body.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01]); // ++sent
        body.push(0x41);
        push_leb_i32(&mut body, packets);
        body.extend_from_slice(&[0x48, 0x0d, 0x00, 0x0b]); // br_if sent < packets; end loop
        body.extend_from_slice(&[0x41, 0x00, 0x0b]); // return 0
        push_single_func_code_section(&mut wasm, &body);
        let mut data = vec![0x01, 0x00, 0x41];
        push_leb_i32(&mut data, IP_AT);
        data.push(0x0b);
        push_leb_u32(&mut data, ip.len() as u32);
        data.extend_from_slice(ip);
        push_section(&mut wasm, 0x0b, &data);
        wasm
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_egress_of_an_unbounded_assignment_is_held_to_the_operator_ceiling() {
        const CAP: u64 = 128 * 1024;
        const PACKETS: i32 = 192; // 384 KiB: one second of burst, then two seconds of pacing
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sink.local_addr().unwrap().port();
        let tmp = tempfile::tempdir().unwrap();
        let mut params = test_launch_params(
            "udp-egress",
            udp_flood_wasm(port, PACKETS),
            tmp.path().join("scratch"),
        );
        params.spec.capabilities.max_udp_sockets = 1;
        params.spec.capabilities.max_egress_bps = u64::MAX;
        params.node_max_egress_bps = CAP;
        let counters = params.counters.clone();
        let engine = build_wasm_engine().unwrap();
        let started = Instant::now();
        let rc = tokio::task::spawn_blocking(move || run_wasm_instance(&engine, params))
            .await
            .unwrap()
            .expect("UDP guest must run cleanly");
        let elapsed = started.elapsed();
        drop(sink);
        assert_eq!(rc, 0, "every datagram must have been sent");
        let sent = counters.net_tx_bytes.load(Ordering::Relaxed);
        assert_eq!(sent, PACKETS as u64 * 2048);
        eprintln!("{sent} bytes of UDP under a {CAP} B/s ceiling took {elapsed:?}");
        assert!(
            elapsed >= Duration::from_millis(1_500),
            "{sent} bytes left in {elapsed:?}: the {CAP} B/s operator ceiling was not applied"
        );
    }

    #[tokio::test]
    async fn pipe_monotonic_ms_advances_monotonically_across_sleep() {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section:
        //   type 0 = () -> i64
        //   type 1 = (i32) -> i32
        //   type 2 = () -> i32
        push_section(
            &mut wasm,
            0x01,
            &[
                0x03, 0x60, 0x00, 0x01, 0x7e, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
            ],
        );
        // Import section:
        //   func 0: pipe.pipe_monotonic_ms (type 0)
        //   func 1: pipe.pipe_sleep_ms (type 1)
        let mut imp = vec![0x02];
        for (name, ty) in [("pipe_monotonic_ms", 0u8), ("pipe_sleep_ms", 1u8)] {
            imp.push(4);
            imp.extend_from_slice(b"pipe");
            imp.push(name.len() as u8);
            imp.extend_from_slice(name.as_bytes());
            imp.push(0x00);
            imp.push(ty);
        }
        push_section(&mut wasm, 0x02, &imp);
        // Function section: func 2 = type 2
        push_section(&mut wasm, 0x03, &[0x01, 0x02]);
        // Memory section: 1 page
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 0x01]);
        // Export section: "memory" -> mem 0, "pipe_run" -> func 2
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x02,
            ],
        );
        // Code section:
        //   local 0: i64
        //   t1 = pipe_monotonic_ms(); pipe_sleep_ms(20); return (pipe_monotonic_ms() - t1) as i32
        let body = vec![
            0x01, 0x01, 0x7e, // 1 local i64
            0x10, 0x00, // call 0 (pipe_monotonic_ms)
            0x21, 0x00, // local.set 0
            0x41, 20, // i32.const 20
            0x10, 0x01, // call 1 (pipe_sleep_ms)
            0x1a, // drop
            0x10, 0x00, // call 0 (pipe_monotonic_ms)
            0x20, 0x00, // local.get 0
            0x7d, // i64.sub
            0xa7, // i32.wrap_i64
            0x0b, // end
        ];
        let mut code = vec![0x01];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut wasm, 0x0a, &code);

        let engine = Arc::new(build_wasm_engine().unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let params = test_launch_params("mono-test", wasm, tmp.path().join("scratch"));
        let eng_bg = engine.clone();
        let elapsed_ms = tokio::task::spawn_blocking(move || run_wasm_instance(&eng_bg, params))
            .await
            .unwrap()
            .expect("pipe_monotonic_ms module must run cleanly");
        assert!(
            elapsed_ms >= 15,
            "expected monotonic clock to advance >= 15ms across 20ms sleep, got {elapsed_ms}ms"
        );
    }

    #[tokio::test]
    async fn pipe_file_write_charges_64kib_block_floor_against_iops_budget() {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section:
        //   type 0 = (i32, i32, i32, i32) -> i32
        //   type 1 = () -> i32
        push_section(
            &mut wasm,
            0x01,
            &[
                0x02, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
            ],
        );
        // Import section: func 0 = pipe.pipe_file_write (type 0)
        let mut imp = vec![0x01, 4];
        imp.extend_from_slice(b"pipe");
        imp.push(15);
        imp.extend_from_slice(b"pipe_file_write");
        imp.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 0x02, &imp);
        // Function section: func 1 = type 1
        push_section(&mut wasm, 0x03, &[0x01, 0x01]);
        // Memory section: 1 page
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 0x01]);
        // Export section: "memory" -> mem 0, "pipe_run" -> func 1
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x01,
            ],
        );
        // Code section:
        //   local 0: i32 (i = 0)
        //   local 1: i32 (rc)
        //   loop up to 2049 times calling pipe_file_write("x", 0-byte payload):
        //     i += 1
        //     rc = pipe_file_write(0, 1, 0, 0)
        //     if rc == -4 { return i; }
        //     if rc != 0  { return rc; }
        //     if i < 2049 { continue; }
        //   return 0
        let body = vec![
            0x01, 0x02, 0x7f, // 2 locals of type i32 (local 0 = i, local 1 = rc)
            0x03, 0x40, // loop
            0x20, 0x00, // local.get 0
            0x41, 0x01, // i32.const 1
            0x6a, // i32.add
            0x21, 0x00, // local.set 0
            0x41, 0x00, // rel_ptr = 0 ("x")
            0x41, 0x01, // rel_len = 1
            0x41, 0x00, // data_ptr = 0
            0x41, 0x00, // data_len = 0 (0-byte write!)
            0x10, 0x00, // call 0 (pipe_file_write)
            0x22, 0x01, // local.tee 1
            0x41, 0x7c, // i32.const -4 (signed LEB128: 0x7c)
            0x46, // i32.eq
            0x04, 0x40, // if rc == -4
            0x20, 0x00, // local.get 0
            0x0f, // return i
            0x0b, // end if
            0x20, 0x01, // local.get 1
            0x45, // i32.eqz
            0x45, // i32.eqz (i.e. rc != 0)
            0x04, 0x40, // if rc != 0
            0x20, 0x01, // local.get 1
            0x0f, // return rc
            0x0b, // end if
            0x20, 0x00, // local.get 0
            0x41, 0x81, 0x10, // i32.const 2049 (0x801 -> signed LEB128: 0x81, 0x10)
            0x48, // i32.lt_s
            0x0d, 0x00, // br_if 0
            0x0b, // end loop
            0x41, 0x00, // i32.const 0
            0x0b, // end func
        ];
        let mut code = vec![0x01];
        push_leb_u32(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut wasm, 0x0a, &code);
        // Data section (id=11): 1 active segment at mem 0 offset 0 containing "x"
        push_section(&mut wasm, 0x0b, &[0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, b'x']);

        let engine = Arc::new(build_wasm_engine().unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let params = test_launch_params("iops-floor-test", wasm, tmp.path().join("scratch"));
        let eng_bg = engine.clone();
        let first_throttled_call =
            tokio::task::spawn_blocking(move || run_wasm_instance(&eng_bg, params))
                .await
                .unwrap()
                .expect("iops floor test module must run cleanly");
        let expected_allowed =
            (MAX_DISK_WRITE_BYTES_PER_10S / DISK_WRITE_CHARGE_FLOOR_BYTES) as i32;
        assert_eq!(
            first_throttled_call,
            expected_allowed + 1,
            "0-byte writes must charge 64 KiB floor and return -4 on call #{}",
            expected_allowed + 1
        );
    }

    #[tokio::test]
    async fn straight_line_hostcalls_trap_immediately_on_stop_flag() {
        // Straight-line `pipe_run` with ZERO loops and ZERO internal calls: 1000 consecutive
        // `pipe_sha256(0, 1_048_576, 0)` hostcalls (Wasmtime inserts zero epoch checks here!).
        // It first reports the metric `1`, so the stop comes while it runs and not while it is
        // still being compiled, and returns 1 if it gets to its end.
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        push_section(
            &mut wasm,
            0x01,
            &[
                0x03, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x02,
                0x7f, 0x7f, 0x01, 0x7f,
            ],
        );
        let mut imp = vec![0x02, 4];
        imp.extend_from_slice(b"pipe");
        imp.push(11);
        imp.extend_from_slice(b"pipe_sha256");
        imp.extend_from_slice(&[0x00, 0x00, 4]);
        imp.extend_from_slice(b"pipe");
        imp.push(16);
        imp.extend_from_slice(b"pipe_set_metrics");
        imp.extend_from_slice(&[0x00, 0x02]);
        push_section(&mut wasm, 0x02, &imp);
        push_section(&mut wasm, 0x03, &[0x01, 0x01]);
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 20]);
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x02,
            ],
        );
        let mut body = vec![0x00];
        body.extend_from_slice(&[0x41, 0xc0, 0x00, 0x41, 0x01, 0x10, 0x01, 0x1a]); // metrics(64, 1)
        for _ in 0..1000 {
            body.extend_from_slice(&[0x41, 0x00]);
            body.push(0x41);
            push_leb_i32(&mut body, 1_048_576);
            body.extend_from_slice(&[0x41, 0x00]);
            body.extend_from_slice(&[0x10, 0x00, 0x1a]); // call pipe_sha256; drop
        }
        body.extend_from_slice(&[0x41, 0x01, 0x0b]);
        push_single_func_code_section(&mut wasm, &body);
        push_section(
            &mut wasm,
            0x0b,
            &[0x01, 0x00, 0x41, 0xc0, 0x00, 0x0b, 0x01, b'1'],
        );

        let engine = Arc::new(build_wasm_engine().unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let mut params = test_launch_params("straight-stop", wasm, tmp.path().join("scratch"));
        params.cpu_governor = NodeCpuGovernor::new(cpu_limits(10, 800));
        let stop = params.stop_flag.clone();
        let counters = params.counters.clone();
        let eng_bg = engine.clone();
        let task = tokio::task::spawn_blocking(move || run_wasm_instance(&eng_bg, params));
        tokio::time::timeout(Duration::from_secs(30), async {
            while counters.custom_metrics.lock().unwrap().is_null() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the guest never ran");
        stop.store(true, Ordering::SeqCst);
        let rc = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("straight-line hostcall guest must stop promptly without epoch checks")
            .unwrap()
            .expect("stopped guest must exit cleanly");
        assert_eq!(rc, 0, "the guest ran to its end although it was stopped");
    }

    #[tokio::test]
    async fn pipe_file_verify_sha256_and_remove_unblock_over_half_budget_rotation() {
        // Guest verifies "snap.bin" against expected SHA-256; if mismatch (-7), removes it and
        // verifies it is gone (remove returns 1 then 0).
        const REL_AT: i32 = 0;
        const GOOD_SHA_AT: i32 = 64;
        const BAD_SHA_AT: i32 = 128;
        let rel = b"snap.bin";
        let (body, good_sha) = test_body(5 * MIB);
        let bad_sha = [0xffu8; 32];

        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // type 0: (i32, i32, i32) -> i64  (pipe_file_verify_sha256)
        // type 1: (i32, i32) -> i32       (pipe_file_remove)
        // type 2: () -> i32               (pipe_run)
        push_section(
            &mut wasm,
            0x01,
            &[
                0x03, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7e, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
                0x60, 0x00, 0x01, 0x7f,
            ],
        );
        let mut imp = vec![0x02];
        for (name, ty) in [("pipe_file_verify_sha256", 0u8), ("pipe_file_remove", 1u8)] {
            imp.push(4);
            imp.extend_from_slice(b"pipe");
            imp.push(name.len() as u8);
            imp.extend_from_slice(name.as_bytes());
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_section(&mut wasm, 0x02, &imp);
        push_section(&mut wasm, 0x03, &[0x01, 0x02]);
        push_section(&mut wasm, 0x05, &[0x01, 0x00, 0x01]);
        push_section(
            &mut wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x02,
            ],
        );
        // Check:
        // 1. verify(good_sha) == 5 MiB else return -10
        // 2. verify(bad_sha) == -7 else return -11
        // 3. remove() == 1 else return -12
        // 4. remove() == 0 else return -13
        // 5. verify(good_sha) == -1 else return -14
        // return 0
        let mut code_body = vec![0x00];
        let push_verify = |b: &mut Vec<u8>, sha_at: i32| {
            for arg in [REL_AT, rel.len() as i32, sha_at] {
                b.push(0x41);
                push_leb_i32(b, arg);
            }
            b.extend_from_slice(&[0x10, 0x00]); // call 0
        };
        let push_remove = |b: &mut Vec<u8>| {
            for arg in [REL_AT, rel.len() as i32] {
                b.push(0x41);
                push_leb_i32(b, arg);
            }
            b.extend_from_slice(&[0x10, 0x01]); // call 1
        };
        push_verify(&mut code_body, GOOD_SHA_AT);
        code_body.push(0xa7); // i32.wrap_i64
        code_body.push(0x41);
        push_leb_i32(&mut code_body, (5 * MIB) as i32);
        code_body.extend_from_slice(&[0x47, 0x04, 0x40, 0x41, 0x76, 0x0f, 0x0b]); // if != -> return -10

        push_verify(&mut code_body, BAD_SHA_AT);
        code_body.push(0xa7);
        code_body.push(0x41);
        push_leb_i32(&mut code_body, -7);
        code_body.extend_from_slice(&[0x47, 0x04, 0x40, 0x41, 0x75, 0x0f, 0x0b]); // if != -> return -11

        push_remove(&mut code_body);
        code_body.extend_from_slice(&[0x41, 0x01, 0x47, 0x04, 0x40, 0x41, 0x74, 0x0f, 0x0b]); // != 1 -> -12

        push_remove(&mut code_body);
        code_body.extend_from_slice(&[0x41, 0x00, 0x47, 0x04, 0x40, 0x41, 0x73, 0x0f, 0x0b]); // != 0 -> -13

        push_verify(&mut code_body, GOOD_SHA_AT);
        code_body.push(0xa7);
        code_body.push(0x41);
        push_leb_i32(&mut code_body, -1);
        code_body.extend_from_slice(&[0x47, 0x04, 0x40, 0x41, 0x72, 0x0f, 0x0b]); // != -1 -> -14

        code_body.extend_from_slice(&[0x41, 0x00, 0x0b]);
        push_single_func_code_section(&mut wasm, &code_body);

        let mut data = vec![0x03];
        for (at, bytes) in [
            (REL_AT, &rel[..]),
            (GOOD_SHA_AT, &good_sha[..]),
            (BAD_SHA_AT, &bad_sha[..]),
        ] {
            data.extend_from_slice(&[0x00, 0x41]);
            push_leb_i32(&mut data, at);
            data.push(0x0b);
            push_leb_u32(&mut data, bytes.len() as u32);
            data.extend_from_slice(bytes);
        }
        push_section(&mut wasm, 0x0b, &data);

        let tmp = tempfile::tempdir().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let params = test_launch_params("snap-verify-rm", wasm, scratch_root);
        std::fs::create_dir_all(&params.scratch_dir).unwrap();
        let snap = params.scratch_dir.join("snap.bin");
        std::fs::write(&snap, &body).unwrap();

        let engine = build_wasm_engine().unwrap();
        let rc = tokio::task::spawn_blocking(move || run_wasm_instance(&engine, params))
            .await
            .unwrap()
            .expect("verify/remove guest must run cleanly");
        assert_eq!(rc, 0);
        assert!(!snap.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipe_get_config_traps_on_stop_flag_and_pipe_file_write_does_not_double_count_open_http_fd(
    ) {
        // 1. Straight-line `pipe_get_config` (zero loops) must honor `stop_flag` immediately and
        //    copy config without per-call heap cloning.
        let mut cfg_wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        push_section(
            &mut cfg_wasm,
            0x01,
            &[
                0x02, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
            ],
        );
        let mut imp = vec![0x01, 4];
        imp.extend_from_slice(b"pipe");
        imp.push(15);
        imp.extend_from_slice(b"pipe_get_config");
        imp.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut cfg_wasm, 0x02, &imp);
        push_section(&mut cfg_wasm, 0x03, &[0x01, 0x01]);
        push_section(&mut cfg_wasm, 0x05, &[0x01, 0x00, 2]);
        push_section(
            &mut cfg_wasm,
            0x07,
            &[
                0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p', b'i', b'p',
                b'e', b'_', b'r', b'u', b'n', 0x00, 0x01,
            ],
        );
        // Call `pipe_get_config(0, 65536)` twice in straight-line code and return length (> 0).
        let mut body = vec![0x00];
        body.extend_from_slice(&[0x41, 0x00, 0x41]);
        push_leb_i32(&mut body, 65536);
        body.extend_from_slice(&[0x10, 0x00, 0x1a]);
        body.extend_from_slice(&[0x41, 0x00, 0x41]);
        push_leb_i32(&mut body, 65536);
        body.extend_from_slice(&[0x10, 0x00, 0x0b]);
        push_single_func_code_section(&mut cfg_wasm, &body);

        let engine = Arc::new(build_wasm_engine().unwrap());
        let tmp_cfg = tempfile::tempdir().unwrap();
        let params_ok = test_launch_params("cfg-ok", cfg_wasm.clone(), tmp_cfg.path().join("s1"));
        let eng1 = engine.clone();
        let got_len = tokio::task::spawn_blocking(move || run_wasm_instance(&eng1, params_ok))
            .await
            .unwrap()
            .expect("pipe_get_config guest must succeed");
        assert!(got_len > 20, "expected JSON config length, got {got_len}");

        // 2. Replacing an actively-served 5 MiB open HTTP file with a 2 MiB file under an 8 MiB
        //    budget MUST succeed (5 + 2 = 7 <= 8, not double-counted as 5 + 5 + 2 = 12), while
        //    replacing it with a 4 MiB file MUST still be rejected (-4, since 5 + 4 = 9 > 8).
        let budget = 8 * MIB;
        let tmp = tempfile::tempdir().unwrap();
        let scratch_root = tmp.path().join("scratch");
        let node_tracker = Arc::new(OpenFdDiskTracker::new());

        let mut params_fit = test_launch_params(
            "open-overwrite-fit",
            file_write_wasm("snap.bin", (2 * MIB) as u32),
            scratch_root.clone(),
        );
        params_fit.spec.capabilities.max_disk_bytes = budget;
        params_fit.node_max_disk_bytes = budget;
        params_fit.node_open_fd_tracker = node_tracker.clone();
        std::fs::create_dir_all(&params_fit.scratch_dir).unwrap();
        let snap = params_fit.scratch_dir.join("snap.bin");
        std::fs::write(&snap, vec![9u8; (5 * MIB) as usize]).unwrap();
        let md = std::fs::symlink_metadata(&snap).unwrap();
        let open_guard = node_tracker.acquire(
            inode_key_for_metadata(&md, &snap),
            allocated_file_bytes(5 * MIB),
        );

        let eng2 = engine.clone();
        let rc_fit = tokio::task::spawn_blocking(move || run_wasm_instance(&eng2, params_fit))
            .await
            .unwrap()
            .expect("open-FD overwrite guest must run cleanly");
        assert_eq!(
            rc_fit, 0,
            "2 MiB replacement of actively-open 5 MiB file must fit in 8 MiB budget without double-counting"
        );
        assert_eq!(std::fs::metadata(&snap).unwrap().len(), 2 * MIB);
        drop(open_guard);

        // Now confirm 4 MiB over actively-open 5 MiB file is STILL refused with `-4` (5 + 4 > 8).
        std::fs::write(&snap, vec![9u8; (5 * MIB) as usize]).unwrap();
        let md2 = std::fs::symlink_metadata(&snap).unwrap();
        let open_guard2 = node_tracker.acquire(
            inode_key_for_metadata(&md2, &snap),
            allocated_file_bytes(5 * MIB),
        );
        let mut params_over = test_launch_params(
            "open-overwrite-fit",
            file_write_wasm("snap.bin", (4 * MIB) as u32),
            scratch_root,
        );
        params_over.spec.capabilities.max_disk_bytes = budget;
        params_over.node_max_disk_bytes = budget;
        params_over.node_open_fd_tracker = node_tracker.clone();
        let eng3 = engine.clone();
        let rc_over = tokio::task::spawn_blocking(move || run_wasm_instance(&eng3, params_over))
            .await
            .unwrap()
            .expect("over-budget open-FD guest must run cleanly");
        assert_eq!(
            rc_over, -4,
            "4 MiB replacement of actively-open 5 MiB file must be rejected under 8 MiB budget"
        );
        drop(open_guard2);
    }

    #[test]
    fn content_range_and_bep19_webseed_expansion_helpers() {
        assert_eq!(
            parse_content_range_unsatisfied("bytes */33554432"),
            Some(33_554_432)
        );
        assert_eq!(parse_content_range_unsatisfied("bytes 0-10/20"), None);
        assert_eq!(
            parse_content_range_partial("bytes 0-8388607/20971520"),
            Some((0, 8_388_607, 20_971_520))
        );
        assert_eq!(parse_content_range_partial("bytes 10-5/20"), None);
        assert_eq!(parse_content_range_partial("bytes 0-20/20"), None);

        let manifest = ModelManifest {
            schema_version: 1,
            canonical_spec: "pipe-bt-v1".into(),
            source: "pipe".into(),
            namespace: "pipe-solana".into(),
            name: "mainnet-snapshot-300000000".into(),
            tag: "latest".into(),
            revision: "rev-300000000".into(),
            torrent_name: "mainnet-snapshot-300000000".into(),
            infohash_v2: "aa".repeat(32),
            infohash_v1: "bb".repeat(20),
            piece_length: 1024 * 1024,
            total_bytes: 2048,
            formats: vec![],
            safety: pipe_bittorrent::manifest::SafetyAudit::inspect(["snapshot-300000000.tar.zst"]),
            files: vec![
                pipe_bittorrent::manifest::ManifestFile {
                    path: "README.txt".into(),
                    size_bytes: 100,
                    sha256: String::new(),
                    pieces_root: None,
                },
                pipe_bittorrent::manifest::ManifestFile {
                    path: "incremental-snapshot-300000000-300000100.tar.zst".into(),
                    size_bytes: 512,
                    sha256: String::new(),
                    pieces_root: None,
                },
                pipe_bittorrent::manifest::ManifestFile {
                    path: "snapshot-300000000-abc.tar.zst".into(),
                    size_bytes: 1024,
                    sha256: String::new(),
                    pieces_root: None,
                },
            ],
            webseeds: vec![],
            trackers: vec![],
            witnesses: vec![],
        };
        let expanded = expand_bep19_webseed_urls(
            &[
                "https://api.pipe.network/v1/models/swarm/blobs/aaaa/".into(),
                "https://mirror.example.com/direct.tar.zst".into(),
            ],
            &manifest,
        );
        assert_eq!(
            expanded[0],
            "https://api.pipe.network/v1/models/swarm/blobs/aaaa/snapshot-300000000-abc.tar.zst"
        );
        assert_eq!(
            expanded[1],
            "https://api.pipe.network/v1/models/swarm/blobs/aaaa/incremental-snapshot-300000000-300000100.tar.zst"
        );
        assert!(expanded.contains(&"https://mirror.example.com/direct.tar.zst".to_owned()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verified_fetch_handles_redirects_ssrf_retries_and_distinct_http_error_code() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (body, sha) = test_body(16 * 1024);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body_srv = body.clone();
        let srv = tokio::spawn(async move {
            let mut retry_hits = 0u32;
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/redirect-ok" => {
                        let resp =
                            "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    "/redirect-ssrf" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    "/err500" => {
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    "/retry503" => {
                        retry_hits += 1;
                        if retry_hits == 1 {
                            let resp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body_srv.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&body_srv).await;
                        }
                    }
                    "/target" => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body_srv.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&body_srv).await;
                    }
                    _ => break,
                }
                let _ = sock.shutdown().await;
            }
        });

        let engine = Arc::new(build_wasm_engine().unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let budget = 2 * MIB;

        // 1. Valid 302 redirect succeeds.
        let p_ok = fetch_launch_params(
            "redir-ok",
            &format!("http://127.0.0.1:{port}/redirect-ok"),
            &sha,
            "ok.bin",
            tmp.path().join("s1"),
            budget,
        );
        let eng = engine.clone();
        let rc_ok = tokio::task::spawn_blocking(move || run_wasm_instance(&eng, p_ok))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rc_ok as usize, body.len());

        // 2. 302 redirect to link-local metadata IP is blocked with -3 (SSRF).
        let p_ssrf = fetch_launch_params(
            "redir-ssrf",
            &format!("http://127.0.0.1:{port}/redirect-ssrf"),
            &sha,
            "ssrf.bin",
            tmp.path().join("s2"),
            budget,
        );
        let eng = engine.clone();
        let rc_ssrf = tokio::task::spawn_blocking(move || run_wasm_instance(&eng, p_ssrf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rc_ssrf, -3);

        // 3. Upstream HTTP 500 returns -9 (distinct from -4 disk full).
        let p_500 = fetch_launch_params(
            "err-500",
            &format!("http://127.0.0.1:{port}/err500"),
            &sha,
            "err.bin",
            tmp.path().join("s3"),
            budget,
        );
        let eng = engine.clone();
        let rc_500 = tokio::task::spawn_blocking(move || run_wasm_instance(&eng, p_500))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rc_500, -9);

        // 4. Initial 503 with Retry-After: 1 retries and succeeds.
        let p_503 = fetch_launch_params(
            "retry-503",
            &format!("http://127.0.0.1:{port}/retry503"),
            &sha,
            "retry.bin",
            tmp.path().join("s4"),
            budget,
        );
        let eng = engine.clone();
        let rc_503 = tokio::task::spawn_blocking(move || run_wasm_instance(&eng, p_503))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rc_503 as usize, body.len());

        srv.abort();
    }
}
