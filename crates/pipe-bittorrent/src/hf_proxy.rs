//! Local drop-in `HF_ENDPOINT` HTTP proxy (`pipe bt proxy`) backed by Pipe P2P + BEP-19
//! WebSeed + local verified cache.
//!
//! Point `HF_ENDPOINT=http://127.0.0.1:8081` so `transformers`, `vllm`, `mlx_lm`, and
//! `huggingface_hub` transparently pull SHA-256 verified model weights over Pipe BitTorrent.

use crate::catalog::CatalogClient;
use crate::config::{write_private_file, BtConfig};
use crate::daemon::{resolve_bep44_with_hf_fallback, wait_termination_signal};
use crate::dht::{DhtNode, DEFAULT_DHT_BOOTSTRAP};
use crate::error::{BtError, Result};
use crate::manifest::{
    ManifestFile, ModelManifest, SafetyAudit, CANONICAL_SPEC, DEFAULT_PIPE_TRACKERS,
    MANIFEST_SCHEMA_VERSION,
};
use crate::pack::{parse_torrent, MagnetLink, TorrentMeta};
use crate::storage::{evict_read_fd_cache_prefix, TorrentStorage};
use crate::swarm::{build_synthetic_torrent, Swarm, SwarmConfig, SwarmNode};
use crate::tracker::TrackerEvent;
use percent_encoding::percent_decode_str;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex, Notify, OnceCell, Semaphore};

const MAX_PROXY_CONNS: usize = 64;
const MAX_HTTP_LINE_BYTES: usize = 8192;
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const PROXY_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const PROXY_PULL_TIMEOUT: Duration = Duration::from_secs(3600);
const MAX_CACHED_MANIFESTS: usize = 128;
const MAX_INFLIGHT_FILE_LOCKS: usize = 256;
/// Default bounded LRU cache size for `pipe bt proxy` (50 GiB; `0` = unlimited).
pub const DEFAULT_PROXY_MAX_CACHE_BYTES: u64 = 50 * 1024 * 1024 * 1024;

fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && c != '\r' && c != '\n')
        .take(256)
        .collect()
}

/// Deterministic, collision-free per-file content identifier shared by `HEAD`, `GET`, and
/// `/api/models/.../tree/...` so `huggingface_hub`'s `blobs/<etag>` cache never aliases distinct
/// equal-size files in `--dht` mode (where linear `sha256` is absent and only BEP-52 `pieces_root`
/// is available).
fn file_content_oid(
    commit: &str,
    rel_path: &str,
    size_bytes: u64,
    sha256: &str,
    pieces_root: Option<&str>,
) -> String {
    if sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return sanitize_header_value(sha256);
    }
    if let Some(root) = pieces_root {
        let r = root.trim();
        if r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit()) {
            return format!("bep52-{}", sanitize_header_value(r));
        }
    }
    let mut h = Sha256::new();
    h.update(commit.as_bytes());
    h.update(b"\0");
    h.update(rel_path.as_bytes());
    h.update(b"\0");
    h.update(size_bytes.to_le_bytes());
    hex::encode(h.finalize())
}

#[derive(Clone, Debug)]
pub struct HfProxyOptions {
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub api_url: String,
    pub witness_keys: Vec<String>,
    pub allow_webseed: bool,
    pub allow_insecure_loopback_webseed: bool,
    pub dht_only: bool,
    pub max_upload_bps: u64,
    /// Hard disk cache budget for `cache_dir` (`0` = unlimited, default 50 GiB). When exceeded,
    /// the proxy evicts least-recently-used idle cached archives without disrupting active reads.
    pub max_cache_bytes: u64,
    pub webseed_lease: Option<crate::webseed::WebSeedLease>,
    /// When `true`, `webseed_lease` was explicitly supplied via CLI (`--lease` / `--lease-file`)
    /// rather than loaded from `<data_dir>/lease.json`, so dynamic disk polling is bypassed.
    pub explicit_webseed_lease: bool,
    /// Serve pickle-family weights or bundled code files (which can execute arbitrary code when
    /// loaded). Off by default: such files are rejected with HTTP 403 before any bytes are fetched.
    pub allow_unsafe_formats: bool,
    pub disable_telemetry: bool,
    pub verbose: bool,
}

const MANIFEST_CACHE_TTL: Duration = Duration::from_secs(300);

type CachedManifestEntry = (ModelManifest, Vec<u8>, Arc<TorrentMeta>, std::time::Instant);

struct ProxySwarmEntry {
    swarm: Arc<Swarm>,
    wire_infohash: [u8; 20],
    /// Signals the per-swarm background rediscovery loop immediately when a new shard is requested
    /// on an existing swarm (preventing 1-hour stalls if peers dropped while idle).
    rediscover_notify: Arc<Notify>,
}

/// RAII pin held while downloading or streaming a cached archive so LRU eviction never deletes
/// files currently in flight or open for an HTTP reader.
struct ActiveArchiveGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveArchiveGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

type DhtPacketRx = mpsc::Receiver<(SocketAddr, Vec<u8>)>;

struct ProxyState {
    opts: HfProxyOptions,
    /// Single persistent BitTorrent node reused across all proxy requests (eliminating cold
    /// SwarmNode/tracker/DHT churn per file and allowing cached shards to seed back to peers).
    swarm_node: Arc<SwarmNode>,
    /// Optional lazily-started persistent Mainline DHT node sharing `swarm_node`'s UDP mux.
    /// Synchronously initialized under `StdMutex` before committing to `OnceCell` so cancelling
    /// a client request can never consume `dht_rx` without publishing the started `DhtNode`.
    dht_rx: StdMutex<Option<DhtPacketRx>>,
    dht_node: OnceCell<(Arc<DhtNode>, watch::Receiver<bool>)>,
    /// Coalesced re-bootstrap cooldown when the DHT routing table is empty (e.g. startup offline).
    dht_rebootstrap_at: Mutex<Option<Instant>>,
    /// Set once the configured startup `webseed_lease` is observed expired (401) or exhausted (402).
    configured_lease_invalidated: AtomicBool,
    /// Active persistent swarms keyed by lowercase 64-hex `infohash_v2`.
    active_swarms: Mutex<HashMap<String, Arc<ProxySwarmEntry>>>,
    /// Last-access timestamps (for LRU eviction) keyed by lowercase 64-hex `infohash_v2`.
    last_access: StdMutex<HashMap<String, Instant>>,
    /// Per-archive active reader/downloader refcounts preventing eviction while in use.
    archive_pins: StdMutex<HashMap<String, Arc<AtomicUsize>>>,
    /// Cached manifests keyed by lowercase `org/repo@rev` (with insertion instant for TTL).
    manifests: Mutex<HashMap<String, CachedManifestEntry>>,
    /// Per-model manifest resolution lock to prevent duplicate DHT/API fetches under concurrency
    manifest_inflight: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Brief per-archive init lock so first-time `add_torrent` runs once while shard fetches run in parallel.
    archive_init_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl ProxyState {
    fn pin_archive(&self, infohash_v2: &str) -> ActiveArchiveGuard {
        let now = Instant::now();
        {
            let mut acc = self.last_access.lock().unwrap_or_else(|e| e.into_inner());
            acc.insert(infohash_v2.to_owned(), now);
        }
        let counter = {
            let mut pins = self.archive_pins.lock().unwrap_or_else(|e| e.into_inner());
            let c = pins
                .entry(infohash_v2.to_owned())
                .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
                .clone();
            c.fetch_add(1, Ordering::AcqRel);
            c
        };
        ActiveArchiveGuard { counter }
    }

    fn is_archive_pinned(&self, infohash_v2: &str) -> bool {
        let pins = self.archive_pins.lock().unwrap_or_else(|e| e.into_inner());
        pins.get(infohash_v2)
            .is_some_and(|c| c.load(Ordering::Acquire) > 0)
    }

    async fn archive_init_lock(&self, ih2: &str) -> Arc<Mutex<()>> {
        let mut map = self.archive_init_locks.lock().await;
        if map.len() >= MAX_INFLIGHT_FILE_LOCKS {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        map.entry(ih2.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn resolve_live_webseed_lease(&self) -> Option<crate::webseed::WebSeedLease> {
        if self.opts.explicit_webseed_lease {
            if self.configured_lease_invalidated.load(Ordering::Acquire) {
                return None;
            }
            return self.opts.webseed_lease.clone();
        }
        let data_dir = self.opts.data_dir.clone();
        let api_url = self.opts.api_url.clone();
        let stored_opt = tokio::task::spawn_blocking(move || {
            crate::config::StoredSwarmLease::load(&data_dir)
                .ok()
                .flatten()
        })
        .await
        .ok()
        .flatten();
        let stored = stored_opt?;
        if !stored.is_valid_now() {
            return None;
        }
        if self.configured_lease_invalidated.load(Ordering::Acquire)
            && self
                .opts
                .webseed_lease
                .as_ref()
                .is_some_and(|l| l.token.trim() == stored.lease_token.trim())
        {
            return None;
        }
        let stored_lease = crate::webseed::WebSeedLease::for_api_url(
            &stored.api_url,
            &stored.lease_token,
            &stored.tier,
            stored.max_concurrency as usize,
        )?;
        let target_lease = crate::webseed::WebSeedLease::for_api_url(&api_url, "check", "free", 1)?;
        if stored_lease.origin == target_lease.origin
            && stored_lease.base_path == target_lease.base_path
        {
            Some(stored_lease)
        } else {
            None
        }
    }

    fn ensure_dht_started(&self) -> Option<(Arc<DhtNode>, watch::Receiver<bool>)> {
        if let Some(existing) = self.dht_node.get() {
            return Some(existing.clone());
        }
        let mut rx_guard = self.dht_rx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = self.dht_node.get() {
            return Some(existing.clone());
        }
        let rx = rx_guard.take()?;
        let dht = DhtNode::start(self.swarm_node.udp_mux(), rx);
        let (boot_tx, boot_rx) = watch::channel(false);
        let _ = self.dht_node.set((dht.clone(), boot_rx.clone()));
        drop(rx_guard);
        let dht_bg = dht.clone();
        tokio::spawn(async move {
            let _ = dht_bg.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
            let _ = boot_tx.send(true);
        });
        Some((dht, boot_rx))
    }

    async fn get_or_start_dht(&self) -> Option<Arc<DhtNode>> {
        let (dht, mut boot_rx) = self.ensure_dht_started()?;
        if !*boot_rx.borrow() {
            let _ = boot_rx.changed().await;
        }
        // Recover from transient startup DNS/WAN failure where initial bootstrap left 0 DHT nodes.
        if dht.routing_table_size().await == 0 {
            let mut last = self.dht_rebootstrap_at.lock().await;
            if dht.routing_table_size().await == 0
                && last.is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
            {
                let _ = dht.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
                *last = Some(Instant::now());
            }
        }
        Some(dht)
    }
}

pub struct HfProxyHandle {
    pub local_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
    state: Arc<ProxyState>,
    shutdown_called: bool,
}

impl HfProxyHandle {
    /// Abort the HTTP listener and asynchronously shut down the persistent SwarmNode + DHT.
    pub fn shutdown(mut self) {
        self.shutdown_called = true;
        self.task.abort();
        let state = self.state.clone();
        tokio::spawn(async move {
            if let Some((dht, _)) = state.dht_node.get() {
                dht.shutdown().await;
            }
            state.swarm_node.shutdown().await;
        });
    }

    /// Gracefully stop the proxy and await full SwarmNode + DHT drain.
    pub async fn shutdown_graceful(mut self) {
        self.shutdown_called = true;
        self.task.abort();
        if let Some((dht, _)) = self.state.dht_node.get() {
            dht.shutdown().await;
        }
        self.state.swarm_node.shutdown().await;
    }
}

impl Drop for HfProxyHandle {
    fn drop(&mut self) {
        if self.shutdown_called {
            return;
        }
        self.shutdown_called = true;
        self.task.abort();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let state = self.state.clone();
            rt.spawn(async move {
                if let Some((dht, _)) = state.dht_node.get() {
                    dht.shutdown().await;
                }
                state.swarm_node.shutdown().await;
            });
        }
    }
}

/// Start the local `HF_ENDPOINT` proxy on `opts.bind_addr` and return a handle.
pub async fn start_hf_proxy(opts: HfProxyOptions) -> Result<HfProxyHandle> {
    fs::create_dir_all(&opts.cache_dir)?;
    let listener = TcpListener::bind(opts.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let started = SwarmNode::bind("0.0.0.0:0".parse().unwrap(), opts.max_upload_bps, 0).await?;
    let _ = started.node.enable_lpd();
    let state = Arc::new(ProxyState {
        opts,
        swarm_node: started.node,
        dht_rx: StdMutex::new(Some(started.dht_rx)),
        dht_node: OnceCell::new(),
        dht_rebootstrap_at: Mutex::new(None),
        configured_lease_invalidated: AtomicBool::new(false),
        active_swarms: Mutex::new(HashMap::new()),
        last_access: StdMutex::new(HashMap::new()),
        archive_pins: StdMutex::new(HashMap::new()),
        manifests: Mutex::new(HashMap::new()),
        manifest_inflight: Mutex::new(HashMap::new()),
        archive_init_locks: Mutex::new(HashMap::new()),
    });

    let st = state.clone();
    let conn_sem = Arc::new(Semaphore::new(MAX_PROXY_CONNS));
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let s = st.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_conn(stream, s).await;
            });
        }
    });

    Ok(HfProxyHandle {
        local_addr,
        task,
        state,
        shutdown_called: false,
    })
}

/// Run the local `HF_ENDPOINT` proxy in the foreground until `SIGINT` or `SIGTERM`.
pub async fn run_hf_proxy(opts: HfProxyOptions) -> Result<()> {
    let verbose = opts.verbose;
    let handle = start_hf_proxy(opts).await?;
    if verbose {
        eprintln!(
            "Pipe HF_ENDPOINT proxy listening on http://{}\n  export HF_ENDPOINT=http://{}",
            handle.local_addr, handle.local_addr
        );
    }
    wait_termination_signal().await;
    handle.shutdown_graceful().await;
    Ok(())
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
    deadline: tokio::time::Instant,
) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let n = tokio::time::timeout_at(
        deadline,
        reader.take((max_len + 1) as u64).read_line(&mut line),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP header timeout"))??;
    if n == 0 {
        return Ok(None);
    }
    if n > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP header line exceeds limit",
        ));
    }
    Ok(Some(line))
}

async fn write_all_bounded(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
) -> Result<()> {
    tokio::time::timeout(PROXY_WRITE_TIMEOUT, writer.write_all(data))
        .await
        .map_err(|_| BtError::Other("proxy client write timed out".into()))??;
    Ok(())
}

async fn flush_bounded(writer: &mut tokio::net::tcp::OwnedWriteHalf) -> Result<()> {
    tokio::time::timeout(PROXY_WRITE_TIMEOUT, writer.flush())
        .await
        .map_err(|_| BtError::Other("proxy client flush timed out".into()))??;
    Ok(())
}

/// Completes when the HTTP client resets/aborts its TCP connection (`ECONNRESET`, etc.), allowing
/// long-running manifest resolutions or shard downloads to release `conn_sem` and
/// `ActiveArchiveGuard` promptly.
///
/// NOTE: Clean TCP half-close (`Ok(0)` from `shutdown(SHUT_WR)` after sending the HTTP request) is
/// valid HTTP/1.1 client behavior while awaiting the response and MUST NOT abort the request.
async fn wait_client_disconnect(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) {
    let mut probe = [0u8; 1];
    loop {
        match reader.get_ref().readable().await {
            Ok(()) => match reader.get_ref().try_read(&mut probe) {
                Ok(0) => {
                    // Peer closed its write half (`SHUT_WR` / FIN) while potentially still
                    // reading our response; stop polling `readable()` to avoid busy-spinning.
                    std::future::pending::<()>().await;
                }
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return,
            },
            Err(_) => return,
        }
    }
}

async fn handle_http_conn(stream: TcpStream, state: Arc<ProxyState>) -> Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let header_deadline = tokio::time::Instant::now() + PROXY_HEADER_TIMEOUT;

    let req_line = match read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES, header_deadline).await
    {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            write_http(
                &mut writer,
                "431 Request Header Fields Too Large",
                "text/plain",
                &[],
                b"Header too large",
            )
            .await?;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let head_only = method == "HEAD";
    let target = parts.next().unwrap_or("/");
    let http_version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || !(http_version.eq_ignore_ascii_case("HTTP/1.1")
            || http_version.eq_ignore_ascii_case("HTTP/1.0"))
    {
        write_http(
            &mut writer,
            "400 Bad Request",
            "text/plain",
            &[],
            b"Unsupported HTTP request line",
        )
        .await?;
        return Ok(());
    }
    let path_only = target.split('?').next().unwrap_or("/");

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut host_count: usize = 0;
    let mut headers_terminated = false;
    for _ in 0..64 {
        let line = match read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES, header_deadline).await
        {
            Ok(Some(l)) => l,
            Ok(None) => {
                headers_terminated = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                write_http(
                    &mut writer,
                    "431 Request Header Fields Too Large",
                    "text/plain",
                    &[],
                    b"Header too large",
                )
                .await?;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        if line == "\r\n" || line == "\n" {
            headers_terminated = true;
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            if key_lower == "host" {
                host_count += 1;
            }
            headers.insert(key_lower, v.trim().to_owned());
        }
    }
    if !headers_terminated {
        write_http(
            &mut writer,
            "431 Request Header Fields Too Large",
            "text/plain",
            &[],
            b"Too many HTTP headers",
        )
        .await?;
        return Ok(());
    }

    // SECURITY: Require exactly one valid Host header on both HTTP/1.0 and HTTP/1.1
    // (blocking duplicate-Host desyncs and DNS-rebinding bypasses).
    if host_count != 1 {
        write_http(
            &mut writer,
            "400 Bad Request",
            "text/plain",
            &[],
            b"Missing or duplicate Host header",
        )
        .await?;
        return Ok(());
    }
    let Some(host_hdr) = headers.get("host").map(String::as_str) else {
        write_http(
            &mut writer,
            "400 Bad Request",
            "text/plain",
            &[],
            b"Missing Host header",
        )
        .await?;
        return Ok(());
    };
    let Some(host_only) = parse_strict_http_host(host_hdr) else {
        write_http(
            &mut writer,
            "400 Bad Request",
            "text/plain",
            &[],
            b"Malformed Host header",
        )
        .await?;
        return Ok(());
    };
    let bind_ip_str = state.opts.bind_addr.ip().to_string();
    let host_ok = host_only.eq_ignore_ascii_case("localhost")
        || host_only == "127.0.0.1"
        || host_only == "::1"
        || host_only == bind_ip_str;
    if !host_ok {
        write_http(
            &mut writer,
            "403 Forbidden",
            "text/plain",
            &[],
            b"Forbidden Host header",
        )
        .await?;
        return Ok(());
    }

    if path_only.contains("..") || path_only.contains('\\') || path_only.contains('\0') {
        write_http(
            &mut writer,
            "400 Bad Request",
            "text/plain",
            &[],
            b"Invalid path",
        )
        .await?;
        return Ok(());
    }

    if !matches!(method, "GET" | "HEAD") {
        write_http(
            &mut writer,
            "405 Method Not Allowed",
            "text/plain",
            &[],
            b"Method Not Allowed",
        )
        .await?;
        return Ok(());
    }

    // Health probe
    if path_only == "/health" || path_only == "/" {
        let body = serde_json::to_vec(&json!({"ok": true, "proxy": "pipe-bt-hf-endpoint"}))?;
        write_http_ex(
            &mut writer,
            "200 OK",
            "application/json",
            &[],
            &body,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // 1. Metadata: `/api/models/{org}/{repo}`, `/api/models/{org}/{repo}/revision/{rev}`, or
    //    `/api/models/{org}/{repo}/tree/{rev}[/{subdir...}]`
    if let Some(rest) = path_only.strip_prefix("/api/models/") {
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            let org = segs[0];
            let repo = segs[1];
            let (requested_rev, is_tree, tree_subdir) = if segs.len() >= 4 && segs[2] == "tree" {
                let Ok(rev_dec) = percent_decode_str(segs[3]).decode_utf8() else {
                    write_http_ex(
                        &mut writer,
                        "400 Bad Request",
                        "text/plain",
                        &[],
                        b"Invalid revision encoding",
                        head_only,
                    )
                    .await?;
                    return Ok(());
                };
                let subdir = if segs.len() > 4 {
                    let mut parts = Vec::with_capacity(segs.len() - 4);
                    for s in &segs[4..] {
                        let Ok(dec) = percent_decode_str(s).decode_utf8() else {
                            write_http_ex(
                                &mut writer,
                                "400 Bad Request",
                                "text/plain",
                                &[],
                                b"Invalid path encoding",
                                head_only,
                            )
                            .await?;
                            return Ok(());
                        };
                        parts.push(dec.into_owned());
                    }
                    Some(parts.join("/"))
                } else {
                    None
                };
                (Some(rev_dec.into_owned()), true, subdir)
            } else if segs.len() == 4 && segs[2] == "revision" {
                let Ok(rev_dec) = percent_decode_str(segs[3]).decode_utf8() else {
                    write_http_ex(
                        &mut writer,
                        "400 Bad Request",
                        "text/plain",
                        &[],
                        b"Invalid revision encoding",
                        head_only,
                    )
                    .await?;
                    return Ok(());
                };
                (Some(rev_dec.into_owned()), false, None)
            } else if segs.len() == 2 {
                (None, false, None)
            } else {
                write_http_ex(
                    &mut writer,
                    "404 Not Found",
                    "text/plain",
                    &[],
                    b"Not Found",
                    head_only,
                )
                .await?;
                return Ok(());
            };
            let manifest_res = tokio::select! {
                res = resolve_manifest(&state, org, repo, requested_rev.as_deref()) => res,
                _ = wait_client_disconnect(&mut reader) => return Ok(()),
            };
            match manifest_res {
                Ok((manifest, _, _)) => {
                    if is_tree {
                        let prefix = tree_subdir
                            .as_deref()
                            .map(|s| format!("{}/", s.trim_matches('/')));
                        let tree: Vec<_> = manifest
                            .files
                            .iter()
                            .filter(|f| prefix.as_deref().is_none_or(|p| f.path.starts_with(p)))
                            .map(|f| {
                                let oid = file_content_oid(
                                    &manifest.revision,
                                    &f.path,
                                    f.size_bytes,
                                    &f.sha256,
                                    f.pieces_root.as_deref(),
                                );
                                if f.sha256.len() == 64
                                    && f.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                                {
                                    json!({
                                        "type": "file",
                                        "oid": oid,
                                        "path": f.path,
                                        "size": f.size_bytes,
                                        "lfs": {
                                            "oid": f.sha256,
                                            "size": f.size_bytes,
                                            "pointerSize": 134
                                        }
                                    })
                                } else {
                                    json!({
                                        "type": "file",
                                        "oid": oid,
                                        "path": f.path,
                                        "size": f.size_bytes
                                    })
                                }
                            })
                            .collect();
                        let body = serde_json::to_vec(&tree)?;
                        write_http_ex(
                            &mut writer,
                            "200 OK",
                            "application/json",
                            &[],
                            &body,
                            head_only,
                        )
                        .await?;
                    } else {
                        let siblings: Vec<_> = manifest
                            .files
                            .iter()
                            .map(|f| json!({ "rfilename": f.path }))
                            .collect();
                        let body = serde_json::to_vec(&json!({
                            "id": format!("{org}/{repo}"),
                            "modelId": format!("{org}/{repo}"),
                            "sha": manifest.revision,
                            "siblings": siblings,
                            "pipe_infohash_v2": manifest.infohash_v2,
                            "pipe_safety": manifest.safety,
                        }))?;
                        write_http_ex(
                            &mut writer,
                            "200 OK",
                            "application/json",
                            &[],
                            &body,
                            head_only,
                        )
                        .await?;
                    }
                    return Ok(());
                }
                Err(e) => {
                    if state.opts.verbose {
                        eprintln!("hf_proxy metadata error for {org}/{repo}: {e}");
                    }
                    let (status, msg) = proxy_error_status(&e);
                    let body = serde_json::to_vec(&json!({"error": msg}))?;
                    write_http_ex(
                        &mut writer,
                        status,
                        "application/json",
                        &[],
                        &body,
                        head_only,
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
    }

    // 2. File resolve: `/{org}/{repo}/resolve/{rev}/{*file_path}`
    let trimmed = path_only.trim_start_matches('/');
    let segs: Vec<&str> = trimmed.split('/').collect();
    if segs.len() >= 5 && segs[2] == "resolve" {
        let org = segs[0];
        let repo = segs[1];
        let Ok(rev_dec) = percent_decode_str(segs[3]).decode_utf8() else {
            write_http_ex(
                &mut writer,
                "400 Bad Request",
                "text/plain",
                &[],
                b"Invalid revision encoding",
                head_only,
            )
            .await?;
            return Ok(());
        };
        let requested_rev = rev_dec.into_owned();
        let mut decoded_segs = Vec::with_capacity(segs.len() - 4);
        for seg in &segs[4..] {
            let Ok(dec) = percent_decode_str(seg).decode_utf8() else {
                write_http_ex(
                    &mut writer,
                    "400 Bad Request",
                    "text/plain",
                    &[],
                    b"Invalid path encoding",
                    head_only,
                )
                .await?;
                return Ok(());
            };
            if dec.contains('/') || dec.contains('\\') || dec.contains('\0') {
                write_http_ex(
                    &mut writer,
                    "400 Bad Request",
                    "text/plain",
                    &[],
                    b"Invalid path",
                    head_only,
                )
                .await?;
                return Ok(());
            }
            decoded_segs.push(dec.into_owned());
        }
        let rel_path = decoded_segs.join("/");
        if !crate::pack::valid_relative_path(&rel_path) {
            write_http_ex(
                &mut writer,
                "400 Bad Request",
                "text/plain",
                &[],
                b"Invalid path",
                head_only,
            )
            .await?;
            return Ok(());
        }
        // Answer `HEAD` directly from the witness-verified `ModelManifest` without downloading
        // multi-GB weight shards (prevents `huggingface_hub`'s 10s `etag_timeout` from failing).
        if head_only {
            let head_res = tokio::select! {
                res = resolve_manifest(&state, org, repo, Some(&requested_rev)) => res,
                _ = wait_client_disconnect(&mut reader) => return Ok(()),
            };
            match head_res {
                Ok((manifest, _, _)) => {
                    if let Some(mf) = manifest.files.iter().find(|f| f.path == rel_path) {
                        if !state.opts.allow_unsafe_formats {
                            let file_safety = SafetyAudit::inspect([rel_path.as_str()]);
                            if !file_safety.status.is_safe() {
                                let err = BtError::UnsafeFormat(format!(
                                    "refusing to serve unsafe format file '{rel_path}' ({})",
                                    file_safety.status.as_str()
                                ));
                                let (status, msg) = proxy_error_status(&err);
                                let body = serde_json::to_vec(&json!({"error": msg}))?;
                                write_http_ex(
                                    &mut writer,
                                    status,
                                    "application/json",
                                    &[],
                                    &body,
                                    true,
                                )
                                .await?;
                                return Ok(());
                            }
                        }
                        let safe_commit = sanitize_header_value(&manifest.revision);
                        let oid = file_content_oid(
                            &manifest.revision,
                            &mf.path,
                            mf.size_bytes,
                            &mf.sha256,
                            mf.pieces_root.as_deref(),
                        );
                        let etag = format!("\"{oid}\"");
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nX-Repo-Commit: {safe_commit}\r\nConnection: close\r\n\r\n",
                            mf.size_bytes
                        );
                        write_all_bounded(&mut writer, hdr.as_bytes()).await?;
                        flush_bounded(&mut writer).await?;
                    } else {
                        let body =
                            serde_json::to_vec(&json!({"error": "file not in model manifest"}))?;
                        write_http_ex(
                            &mut writer,
                            "404 Not Found",
                            "application/json",
                            &[],
                            &body,
                            true,
                        )
                        .await?;
                    }
                    return Ok(());
                }
                Err(e) => {
                    if state.opts.verbose {
                        eprintln!("hf_proxy HEAD error for {org}/{repo}/{rel_path}: {e}");
                    }
                    let (status, msg) = proxy_error_status(&e);
                    let body = serde_json::to_vec(&json!({"error": msg}))?;
                    write_http_ex(&mut writer, status, "application/json", &[], &body, true)
                        .await?;
                    return Ok(());
                }
            }
        }
        let file_res = tokio::select! {
            res = ensure_verified_file(&state, org, repo, Some(&requested_rev), &rel_path) => res,
            _ = wait_client_disconnect(&mut reader) => return Ok(()),
        };
        match file_res {
            Ok((local_file, manifest, mf, _archive_guard)) => {
                serve_local_file(
                    &mut writer,
                    false,
                    &local_file,
                    &manifest.revision,
                    &mf,
                    headers.get("range").map(String::as_str),
                )
                .await?;
                return Ok(());
            }
            Err(e) => {
                if state.opts.verbose {
                    eprintln!("hf_proxy GET error for {org}/{repo}/{rel_path}: {e}");
                }
                let (status, msg) = proxy_error_status(&e);
                let body = serde_json::to_vec(&json!({"error": msg}))?;
                write_http_ex(
                    &mut writer,
                    status,
                    "application/json",
                    &[],
                    &body,
                    head_only,
                )
                .await?;
                return Ok(());
            }
        }
    }

    write_http_ex(
        &mut writer,
        "404 Not Found",
        "text/plain",
        &[],
        b"Not Found",
        head_only,
    )
    .await?;
    Ok(())
}

fn proxy_error_status(err: &BtError) -> (&'static str, &'static str) {
    match err {
        BtError::NotFound(_) => ("404 Not Found", "model or file not found"),
        BtError::UnsafeFormat(_) => (
            "403 Forbidden",
            "refusing unsafe model format (pickle/code); restart proxy with --allow-unsafe-formats if you trust this archive",
        ),
        BtError::Integrity(_)
        | BtError::Witness(_)
        | BtError::InvalidTorrent(_)
        | BtError::InvalidPath(_)
        | BtError::Bencode(_) => ("502 Bad Gateway", "upstream integrity verification failed"),
        BtError::Http(e) if e.is_timeout() => ("504 Gateway Timeout", "upstream request timed out"),
        BtError::Other(msg) if msg.contains("timed out") => {
            ("504 Gateway Timeout", "download timed out")
        }
        _ => (
            "503 Service Unavailable",
            "model or file temporarily unavailable",
        ),
    }
}

fn is_immutable_ref_for_manifest(req_rev: Option<&str>, manifest: &ModelManifest) -> bool {
    let Some(r) = req_rev else {
        return false;
    };
    if r.eq_ignore_ascii_case("main") || r.eq_ignore_ascii_case("latest") {
        return false;
    }
    if manifest.infohash_v2.eq_ignore_ascii_case(r) {
        return true;
    }
    !manifest.tag.eq_ignore_ascii_case(r) && manifest.revision.eq_ignore_ascii_case(r)
}

fn insert_manifest_cache_aliases(
    cache: &mut HashMap<String, CachedManifestEntry>,
    org: &str,
    repo: &str,
    key: String,
    val: CachedManifestEntry,
    is_floating: bool,
    pinned_immutable: bool,
) {
    if cache.len() >= MAX_CACHED_MANIFESTS {
        cache.clear();
    }
    let org_l = org.to_ascii_lowercase();
    let repo_l = repo.to_ascii_lowercase();
    let manifest_tag = val.0.tag.trim().to_owned();
    let manifest_rev = val.0.revision.trim().to_owned();
    let manifest_ih2 = val.0.infohash_v2.trim().to_owned();
    cache.insert(key, val.clone());
    // Overwrite mutable tag and floating aliases atomically so `main`/`latest` and tags never
    // split-brain, while refusing to overwrite mutable tags when fetching a historical pinned SHA.
    if !pinned_immutable {
        if is_floating {
            cache.insert(format!("{org_l}/{repo_l}@main"), val.clone());
            cache.insert(format!("{org_l}/{repo_l}@latest"), val.clone());
        }
        if !manifest_tag.is_empty() {
            cache.insert(format!("{org_l}/{repo_l}@{manifest_tag}"), val.clone());
            cache.insert(
                format!("{org_l}/{repo_l}@{}", manifest_tag.to_ascii_lowercase()),
                val.clone(),
            );
        }
    }
    for immutable_rev in [manifest_rev.as_str(), manifest_ih2.as_str()] {
        if !immutable_rev.is_empty() {
            cache.insert(format!("{org_l}/{repo_l}@{immutable_rev}"), val.clone());
            cache.insert(
                format!("{org_l}/{repo_l}@{}", immutable_rev.to_ascii_lowercase()),
                val.clone(),
            );
        }
    }
}

async fn resolve_manifest(
    state: &ProxyState,
    org: &str,
    repo: &str,
    requested_rev: Option<&str>,
) -> Result<(ModelManifest, Vec<u8>, Arc<TorrentMeta>)> {
    let rev_trimmed = requested_rev.map(str::trim).filter(|s| !s.is_empty());
    let is_floating = rev_trimmed
        .is_none_or(|r| r.eq_ignore_ascii_case("main") || r.eq_ignore_ascii_case("latest"));
    let rev_key = if is_floating {
        rev_trimmed.unwrap_or("main").to_ascii_lowercase()
    } else {
        rev_trimmed.unwrap_or("main").to_owned()
    };
    let key = format!(
        "{}/{}@{}",
        org.to_ascii_lowercase(),
        repo.to_ascii_lowercase(),
        rev_key
    );
    if let Some((m, tb, meta, cached_at)) = state.manifests.lock().await.get(&key).cloned() {
        if is_immutable_ref_for_manifest(rev_trimmed, &m)
            || cached_at.elapsed() < MANIFEST_CACHE_TTL
        {
            return Ok((m, tb, meta));
        }
    }
    let resolve_lock = {
        let mut map = state.manifest_inflight.lock().await;
        if map.len() >= MAX_INFLIGHT_FILE_LOCKS {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        map.entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    };
    let _resolve_guard = resolve_lock.lock().await;
    if let Some((m, tb, meta, cached_at)) = state.manifests.lock().await.get(&key).cloned() {
        if is_immutable_ref_for_manifest(rev_trimmed, &m)
            || cached_at.elapsed() < MANIFEST_CACHE_TTL
        {
            return Ok((m, tb, meta));
        }
    }

    if state.opts.dht_only {
        let trusted = crate::manifest::TrustedWitnessKeySet::resolve_explicit_or_cached(
            &state.opts.witness_keys,
            Some(&state.opts.data_dir),
            &state.opts.api_url,
        );
        // Explicit `--dht` mode is operator-requested serverless BEP-44 resolution: allow Ed25519
        // BEP-44 records when only zero-ceremony auto-cached PQ pins are present, while still
        // failing closed under strict/explicit PQ policy (`PIPE_BT_REQUIRE_PQ_WITNESS=1`,
        // `PIPE_BT_PQ_WITNESS_KEYS`, or revoked/exhausted PQ pins).
        let require_pq = trusted.requires_strict_pq();
        // Serverless BEP-44 DHT + BEP-9 metadata resolution reusing the proxy's persistent
        // SwarmNode + DhtNode when `--dht` is set on `pipe bt proxy`.
        let dht = state
            .get_or_start_dht()
            .await
            .ok_or_else(|| BtError::Other("proxy DHT unavailable".into()))?;
        let explicit_tag = if is_floating { None } else { rev_trimmed };
        let resolved = match resolve_bep44_with_hf_fallback(
            &dht,
            org,
            repo,
            explicit_tag,
            &trusted.ed25519_pubkeys,
            require_pq,
            &state.opts.data_dir,
        )
        .await?
        {
            Some(found) => Some(found),
            None if !is_floating => {
                // Client may have requested the pinned infohash_v2 returned in `/api/models/...` `sha`.
                resolve_bep44_with_hf_fallback(
                    &dht,
                    org,
                    repo,
                    None,
                    &trusted.ed25519_pubkeys,
                    require_pq,
                    &state.opts.data_dir,
                )
                .await?
                .filter(|(ptr, _, _)| {
                    rev_trimmed
                        .is_some_and(|r| hex::encode(ptr.infohash_v2).eq_ignore_ascii_case(r))
                })
            }
            None => None,
        };
        let Some((ptr, _, _)) = resolved else {
            return Err(BtError::NotFound(format!(
                "model '{org}/{repo}@{rev_key}' not found via serverless BEP-44 DHT"
            )));
        };
        let trackers: Vec<String> = DEFAULT_PIPE_TRACKERS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let magnet = MagnetLink {
            infohash_v2: Some(ptr.infohash_v2),
            infohash_v1: Some(ptr.infohash_v1),
            display_name: Some(format!("{org}/{repo}")),
            trackers: trackers.clone(),
            webseeds: Vec::new(),
        };
        let mut peers = Vec::new();
        for wh in magnet.all_wire_infohashes() {
            for addr in dht.get_peers(wh).await {
                if !peers.contains(&addr) {
                    peers.push(addr);
                }
            }
        }
        let meta = state
            .swarm_node
            .fetch_magnet_metadata(&magnet, &peers, Duration::from_secs(15))
            .await?;
        if meta.is_private {
            return Err(BtError::Integrity(
                "refusing BEP-27 private torrent in public DHT HF proxy".into(),
            ));
        }
        let torrent_bytes = build_synthetic_torrent(
            &meta.raw_info,
            &trackers,
            &meta.webseeds,
            &meta.piece_layers,
        );
        let files: Vec<ManifestFile> = meta
            .files
            .iter()
            .map(|f| ManifestFile {
                path: f.path.clone(),
                size_bytes: f.length,
                // BEP-52 `pieces_root` is a Merkle root, NOT linear SHA-256(file_bytes);
                // leave `sha256` empty so HF/LFS clients never receive a mismatched `lfs.oid`.
                sha256: String::new(),
                pieces_root: f.pieces_root.map(hex::encode),
            })
            .collect();
        let safety = SafetyAudit::inspect(files.iter().map(|f| f.path.as_str()));
        let manifest = ModelManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            canonical_spec: CANONICAL_SPEC.into(),
            source: "dht".into(),
            namespace: org.to_owned(),
            name: repo.to_owned(),
            tag: explicit_tag.unwrap_or("latest").to_owned(),
            revision: hex::encode(ptr.infohash_v2),
            torrent_name: meta.name.clone(),
            infohash_v2: hex::encode(ptr.infohash_v2),
            infohash_v1: hex::encode(ptr.infohash_v1),
            piece_length: meta.piece_length,
            total_bytes: meta.total_bytes,
            formats: Vec::new(),
            safety,
            files,
            webseeds: Vec::new(),
            trackers,
            witnesses: Vec::new(),
        };
        let parsed_meta = Arc::new(parse_torrent(&torrent_bytes)?);
        let pinned_immutable = is_immutable_ref_for_manifest(rev_trimmed, &manifest);
        {
            let mut cache = state.manifests.lock().await;
            let now = std::time::Instant::now();
            insert_manifest_cache_aliases(
                &mut cache,
                org,
                repo,
                key,
                (
                    manifest.clone(),
                    torrent_bytes.clone(),
                    parsed_meta.clone(),
                    now,
                ),
                is_floating,
                pinned_immutable,
            );
        }
        return Ok((manifest, torrent_bytes, parsed_meta));
    }

    let client = CatalogClient::new(&state.opts.api_url)?;
    let trusted = client
        .resolve_trusted_witness_keys(&state.opts.witness_keys, Some(&state.opts.data_dir))
        .await;
    let entry = if is_floating {
        client.resolve_model(org, repo, None).await?
    } else {
        let req_rev = rev_trimmed.unwrap_or_default();
        client.resolve_model_by_ref(org, repo, req_rev).await?
    }
    .ok_or_else(|| {
        BtError::NotFound(format!(
            "model '{org}/{repo}@{rev_key}' not found in Pipe swarm catalog"
        ))
    })?;

    let manifest = client.fetch_manifest(&entry.manifest_url).await?;
    manifest.verify_witnesses_with_pq(
        &trusted.ed25519_pubkeys,
        &trusted.pq_pubkey_sha256,
        trusted.requires_pq(),
    )?;
    let rev_matches = if is_floating {
        manifest.tag.eq_ignore_ascii_case("latest") || manifest.tag.eq_ignore_ascii_case("main")
    } else {
        let req_rev = rev_trimmed.unwrap_or_default();
        manifest.tag.eq_ignore_ascii_case(req_rev)
            || manifest.revision.eq_ignore_ascii_case(req_rev)
            || manifest.infohash_v2.eq_ignore_ascii_case(req_rev)
    };
    if manifest.infohash_v2 != entry.infohash_v2
        || !manifest.namespace.eq_ignore_ascii_case(org)
        || !manifest.name.eq_ignore_ascii_case(repo)
        || !manifest.tag.eq_ignore_ascii_case(&entry.tag)
        || !rev_matches
        || manifest.total_bytes != entry.total_bytes
    {
        return Err(BtError::Integrity(
            "manifest identity (namespace/name/tag/revision/infohash_v2/total_bytes) does not match requested model"
                .into(),
        ));
    }
    let pinned_immutable = !is_floating && is_immutable_ref_for_manifest(rev_trimmed, &manifest);
    if !pinned_immutable {
        manifest.verify_for_name_resolution_floating(
            &trusted,
            &state.opts.data_dir,
            is_floating,
        )?;
    }
    if manifest.torrent_name.is_empty()
        || manifest.torrent_name.contains('/')
        || manifest.torrent_name.contains('\\')
        || manifest.torrent_name.contains("..")
        || manifest.torrent_name.contains('\0')
    {
        return Err(BtError::InvalidPath(
            "unsafe torrent_name in model manifest".into(),
        ));
    }
    let raw_torrent = client.fetch_torrent(&entry.torrent_url).await?;
    let meta = crate::pack::parse_torrent(&raw_torrent)?;
    if meta.is_private {
        return Err(BtError::Integrity(
            "public catalog torrent cannot be marked BEP-27 private".into(),
        ));
    }
    if meta.infohash_v2_hex().as_deref() != Some(manifest.infohash_v2.as_str())
        || meta.name != manifest.torrent_name
        || meta.total_bytes != manifest.total_bytes
    {
        return Err(BtError::Integrity(
            "downloaded .torrent infohash_v2, name, or total_bytes mismatch against verified manifest"
                .into(),
        ));
    }
    // Always re-wrap verbatim `raw_info` + `piece layers` with witness-signed trackers & WebSeeds.
    let torrent_bytes = build_synthetic_torrent(
        &meta.raw_info,
        &manifest.trackers,
        &manifest.webseeds,
        &meta.piece_layers,
    );
    let parsed_meta = Arc::new(parse_torrent(&torrent_bytes)?);

    {
        let mut cache = state.manifests.lock().await;
        let now = std::time::Instant::now();
        insert_manifest_cache_aliases(
            &mut cache,
            org,
            repo,
            key,
            (
                manifest.clone(),
                torrent_bytes.clone(),
                parsed_meta.clone(),
                now,
            ),
            is_floating,
            pinned_immutable,
        );
    }
    Ok((manifest, torrent_bytes, parsed_meta))
}

/// Compute total regular-file bytes under `dir` (ignoring symlinks).
fn dir_regular_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_file() {
            total = total.saturating_add(md.len());
        } else if md.is_dir() {
            total = total.saturating_add(dir_regular_bytes(&p));
        }
    }
    total
}

fn is_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Check whether the local `pipe bt seed` daemon's managed weights directory under `data_dir`
/// already holds a cryptographically verified copy of `rel_path`, returning it zero-copy without
/// modifying the daemon's weight directory or `.pipe-bt-resume.json`.
async fn find_verified_local_daemon_file(
    data_dir: &Path,
    meta: &TorrentMeta,
    rel_path: &str,
    expected_size: u64,
) -> Option<PathBuf> {
    let ih_key = meta.infohash_v2_hex().or_else(|| meta.infohash_v1_hex())?;
    let mut candidates = vec![BtConfig::archive_weight_dir(data_dir, &ih_key, &meta.name)];
    if let Some(legacy) = BtConfig::legacy_weight_dir(data_dir, &meta.name) {
        if !candidates.contains(&legacy) {
            candidates.push(legacy);
        }
    }
    for dir in candidates {
        let candidate_file = dir.join(rel_path);
        let size_ok = tokio::fs::symlink_metadata(&candidate_file)
            .await
            .is_ok_and(|md| {
                !md.file_type().is_symlink() && md.is_file() && md.len() == expected_size
            });
        if !size_ok {
            continue;
        }
        let dir_bg = dir.clone();
        let meta_bg = meta.clone();
        let rp = rel_path.to_owned();
        let ok = tokio::task::spawn_blocking(move || {
            let Ok(mut st) = TorrentStorage::open_readonly(&dir_bg, meta_bg, &[rp]) else {
                return false;
            };
            st.verify_existing_readonly().is_ok() && st.is_complete()
        })
        .await
        .unwrap_or(false);
        if ok {
            return Some(candidate_file);
        }
    }
    None
}

/// Enforce `state.opts.max_cache_bytes` via LRU eviction across cached `<infohash_v2>` directories
/// in `cache_dir`, never evicting `protected_ih2` or any archive currently pinned by an active
/// download or HTTP stream reader.
async fn enforce_proxy_cache_budget(state: &Arc<ProxyState>, protected_ih2: &str) {
    let limit = state.opts.max_cache_bytes;
    if limit == 0 {
        return;
    }
    let cache_dir = state.opts.cache_dir.clone();
    let last_access_snap: HashMap<String, Instant> = state
        .last_access
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let scanned = tokio::task::spawn_blocking(move || {
        let mut total: u64 = 0;
        let mut entries: Vec<(String, u64, u64)> = Vec::new();
        let Ok(rd) = fs::read_dir(&cache_dir) else {
            return (0u64, entries);
        };
        let now = Instant::now();
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_64_hex(name) {
                continue;
            }
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() || !md.is_dir() {
                continue;
            }
            let mut bytes = dir_regular_bytes(&p);
            let torrent_file = cache_dir.join(format!("{name}.torrent"));
            if let Ok(tmd) = fs::symlink_metadata(&torrent_file) {
                if !tmd.file_type().is_symlink() && tmd.is_file() {
                    bytes = bytes.saturating_add(tmd.len());
                }
            }
            total = total.saturating_add(bytes);
            let ih_low = name.to_ascii_lowercase();
            // Sort score: smaller = older (evicted first). In-memory `last_access` takes priority
            // over on-disk mtime so recently hit archives stay hot even when mtime didn't change.
            let age_ms = if let Some(ts) = last_access_snap.get(&ih_low) {
                u64::MAX.saturating_sub(now.saturating_duration_since(*ts).as_millis() as u64)
            } else {
                md.modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0)
            };
            entries.push((ih_low, bytes, age_ms));
        }
        entries.sort_by_key(|(_, _, score)| *score);
        (total, entries)
    })
    .await
    .unwrap_or_default();

    let (mut total_bytes, candidates) = scanned;
    if total_bytes <= limit {
        return;
    }
    let protected_low = protected_ih2.to_ascii_lowercase();
    for (ih, bytes, _) in candidates {
        if total_bytes <= limit {
            break;
        }
        if ih == protected_low || state.is_archive_pinned(&ih) {
            continue;
        }
        // Execute per-archive eviction inside an uncancellable task so client request cancellation
        // (`tokio::select!`) can never abort halfway between `active_swarms.remove`,
        // `shutdown_and_drain`, and `fs::remove_dir_all`.
        let state_evict = Arc::clone(state);
        let ih_evict = ih.clone();
        let evicted = tokio::spawn(async move {
            let init_lock = state_evict.archive_init_lock(&ih_evict).await;
            let _init_guard = init_lock.lock().await;
            let removed_entry = {
                let mut swarms = state_evict.active_swarms.lock().await;
                let pinned_now = {
                    let mut pins = state_evict
                        .archive_pins
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if pins
                        .get(&ih_evict)
                        .is_some_and(|c| c.load(Ordering::Acquire) > 0)
                    {
                        true
                    } else {
                        pins.remove(&ih_evict);
                        false
                    }
                };
                if pinned_now {
                    return false;
                }
                swarms.remove(&ih_evict)
            };
            if let Some(entry) = removed_entry {
                state_evict
                    .swarm_node
                    .remove_torrent(&entry.wire_infohash)
                    .await;
                // Revoke storage and drain in-flight blocking read/write jobs before deleting files
                // so evicted directories cannot be recreated or leaked (especially on Windows).
                entry.swarm.shutdown_and_drain(Duration::from_secs(5)).await;
            }
            let ih_dir = state_evict.opts.cache_dir.join(&ih_evict);
            let torrent_file = state_evict
                .opts
                .cache_dir
                .join(format!("{ih_evict}.torrent"));
            evict_read_fd_cache_prefix(&ih_dir);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_dir_all(&ih_dir);
                let _ = fs::remove_file(&torrent_file);
            })
            .await;
            state_evict
                .last_access
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&ih_evict);
            true
        })
        .await
        .unwrap_or(false);
        if evicted {
            total_bytes = total_bytes.saturating_sub(bytes);
        }
    }
}

async fn ensure_verified_file(
    state: &Arc<ProxyState>,
    org: &str,
    repo: &str,
    requested_rev: Option<&str>,
    rel_path: &str,
) -> Result<(
    PathBuf,
    ModelManifest,
    ManifestFile,
    Option<ActiveArchiveGuard>,
)> {
    let (manifest, torrent_bytes, meta) = resolve_manifest(state, org, repo, requested_rev).await?;
    let mf = manifest
        .files
        .iter()
        .find(|f| f.path == rel_path)
        .ok_or_else(|| BtError::NotFound(format!("file '{rel_path}' not in model manifest")))?
        .clone();

    if !state.opts.allow_unsafe_formats {
        let file_safety = SafetyAudit::inspect([rel_path]);
        if !file_safety.status.is_safe() {
            return Err(BtError::UnsafeFormat(format!(
                "refusing to serve unsafe format file '{rel_path}' ({}); restart `pipe bt proxy --allow-unsafe-formats` if you trust this archive",
                file_safety.status.as_str()
            )));
        }
    }

    // 1. Zero-copy local `pipe bt seed` daemon reuse: if the local seeder daemon already holds a
    //    verified copy of this exact file under `data_dir`, serve it directly without network I/O
    //    or duplicating multi-GB weights into `cache_dir`.
    if let Some(daemon_file) =
        find_verified_local_daemon_file(&state.opts.data_dir, &meta, rel_path, mf.size_bytes).await
    {
        return Ok((daemon_file, manifest, mf, None));
    }

    let ih2 = manifest.infohash_v2.to_ascii_lowercase();
    let active_guard = state.pin_archive(&ih2);

    let model_dir = state.opts.cache_dir.join(&ih2).join(&manifest.torrent_name);
    let local_file = model_dir.join(rel_path);

    // 2. Fast-path check against an already-active persistent swarm or verified on-disk cache.
    if let Some(entry) = state.active_swarms.lock().await.get(&ih2).cloned() {
        if entry.swarm.file_pieces_complete(rel_path).await {
            return Ok((local_file, manifest, mf, Some(active_guard)));
        }
    }

    // 3. Enforce bounded LRU disk cache budget before initiating/expanding a swarm download.
    enforce_proxy_cache_budget(state, &ih2).await;

    // 4. Initialize the shared persistent `Swarm` once per `infohash_v2` inside an uncancellable
    //    task (holding the brief per-model init lock) so client disconnect cannot orphan a
    //    half-registered swarm inside `swarm_node`, then release the lock so parallel
    //    `huggingface_hub` shard requests hydrate concurrently inside the SAME swarm session!
    let existing_swarm = state.active_swarms.lock().await.get(&ih2).cloned();
    let (entry, created_new) = if let Some(existing) = existing_swarm {
        existing
            .swarm
            .update_webseed_lease(state.resolve_live_webseed_lease().await)
            .await;
        (existing, false)
    } else {
        let state_init = Arc::clone(state);
        let ih2_init = ih2.clone();
        let meta_init = Arc::clone(&meta);
        let torrent_bytes_init = torrent_bytes.clone();
        let model_dir_init = model_dir.clone();
        let rel_path_init = rel_path.to_owned();
        tokio::spawn(async move {
            let init_lock = state_init.archive_init_lock(&ih2_init).await;
            let _init_guard = init_lock.lock().await;
            let existing_after_lock = state_init
                .active_swarms
                .lock()
                .await
                .get(&ih2_init)
                .cloned();
            if let Some(existing) = existing_after_lock {
                existing
                    .swarm
                    .update_webseed_lease(state_init.resolve_live_webseed_lease().await)
                    .await;
                return Ok::<(Arc<ProxySwarmEntry>, bool), BtError>((existing, false));
            }
            let torrent_path = state_init
                .opts
                .cache_dir
                .join(format!("{ih2_init}.torrent"));
            write_private_file(&torrent_path, &torrent_bytes_init)?;
            let live_lease = state_init.resolve_live_webseed_lease().await;
            let mut cfg = SwarmConfig {
                allow_webseed: state_init.opts.allow_webseed,
                allow_insecure_loopback_webseed: state_init.opts.allow_insecure_loopback_webseed,
                webseed_lease: live_lease,
                peer_encryption: crate::peer_tls::PeerEncryptionMode::Prefer,
                ..SwarmConfig::default()
            };
            if state_init.opts.allow_webseed && !meta_init.webseeds.is_empty() {
                cfg.webseed_grace = Duration::ZERO;
            }
            let wire_infohash = meta_init.wire_infohash();
            let swarm = state_init
                .swarm_node
                .add_torrent((*meta_init).clone(), &model_dir_init, &[rel_path_init], cfg)
                .await?;
            let rediscover_notify = Arc::new(Notify::new());
            let created = Arc::new(ProxySwarmEntry {
                swarm: swarm.clone(),
                wire_infohash,
                rediscover_notify: rediscover_notify.clone(),
            });
            // Register into `active_swarms` immediately after `add_torrent` succeeds so the swarm
            // can never be orphaned before background discovery tasks start.
            state_init
                .active_swarms
                .lock()
                .await
                .insert(ih2_init, created.clone());
            // Periodic + on-demand tracker/DHT peer rediscovery for the lifetime of this swarm so
            // long-lived `pipe bt proxy` sessions recover cleanly when idle peers disconnect,
            // initial discovery returns 0 peers, or WebSeed hits 429/exhaustion and needs DHT
            // peer fallback.
            let has_trackers = !meta_init.trackers.is_empty();
            let is_private = meta_init.is_private;
            let base_use_dht = !is_private
                && (state_init.opts.dht_only
                    || !state_init.opts.allow_webseed
                    || meta_init.webseeds.is_empty());
            if has_trackers || !is_private {
                let state_disc = Arc::clone(&state_init);
                let sw = swarm.clone();
                let dht_hashes = meta_init.all_wire_infohashes();
                let mut shutdown_rx = swarm.subscribe_shutdown();
                tokio::spawn(async move {
                    const REDISCOVERY_COOLDOWN: Duration = Duration::from_secs(15);
                    let mut first = true;
                    let mut last_discovery_at: Option<std::time::Instant> = None;
                    let mut tick = tokio::time::interval_at(
                        tokio::time::Instant::now() + Duration::from_secs(30),
                        Duration::from_secs(30),
                    );
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        let cooled_down =
                            last_discovery_at.is_none_or(|t| t.elapsed() >= REDISCOVERY_COOLDOWN);
                        if cooled_down && (first || sw.has_uncompleted_wanted().await) {
                            let ev = if first {
                                TrackerEvent::Started
                            } else {
                                TrackerEvent::None
                            };
                            let use_dht_now = !is_private
                                && (base_use_dht
                                    || sw.is_webseed_rate_limited()
                                    || (!first && sw.stats().await.connected_peers == 0));
                            if has_trackers || use_dht_now {
                                last_discovery_at = Some(std::time::Instant::now());
                            }
                            if has_trackers {
                                tokio::select! {
                                    _ = sw.announce_trackers(ev) => {}
                                    changed = shutdown_rx.changed() => {
                                        if changed.is_err() || *shutdown_rx.borrow() {
                                            return;
                                        }
                                    }
                                }
                            }
                            if *shutdown_rx.borrow() {
                                return;
                            }
                            if use_dht_now {
                                let dht_opt = tokio::select! {
                                    d = state_disc.get_or_start_dht() => d,
                                    changed = shutdown_rx.changed() => {
                                        if changed.is_err() || *shutdown_rx.borrow() {
                                            return;
                                        }
                                        None
                                    }
                                };
                                if let Some(dht) = dht_opt {
                                    let dht_lists = tokio::select! {
                                        lists = futures_util::future::join_all(
                                            dht_hashes.iter().copied().map(|wh| dht.get_peers(wh)),
                                        ) => Some(lists),
                                        changed = shutdown_rx.changed() => {
                                            if changed.is_err() || *shutdown_rx.borrow() {
                                                return;
                                            }
                                            None
                                        }
                                    };
                                    if *shutdown_rx.borrow() {
                                        return;
                                    }
                                    if let Some(dht_lists) = dht_lists {
                                        let mut peers = Vec::new();
                                        for list in dht_lists {
                                            for addr in list {
                                                if !peers.contains(&addr) {
                                                    peers.push(addr);
                                                }
                                            }
                                        }
                                        if !peers.is_empty() {
                                            sw.add_peers(peers).await;
                                        }
                                    }
                                }
                            }
                            first = false;
                        }
                        tokio::select! {
                            _ = tick.tick() => {}
                            _ = rediscover_notify.notified() => {}
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
            Ok((created, true))
        })
        .await
        .map_err(|e| BtError::Other(format!("proxy swarm init task failed: {e}")))??
    };

    // Dynamically expand wanted pieces for this shard; for an already-initialized swarm with no
    // connected peers (e.g. peers dropped while idle between shards), nudge rediscovery (subject
    // to its internal 15s cooldown) and await ONLY this shard!
    let before_stats = entry.swarm.stats().await;
    let fetch_started = std::time::Instant::now();
    let needs_more = entry.swarm.want_file(rel_path).await?;
    if !created_new
        && (needs_more || !entry.swarm.file_pieces_complete(rel_path).await)
        && before_stats.connected_peers == 0
    {
        entry.rediscover_notify.notify_one();
    }
    let wait_res =
        tokio::time::timeout(PROXY_PULL_TIMEOUT, entry.swarm.wait_file_complete(rel_path))
            .await
            .map_err(|_| BtError::Other("proxy download timed out".into()));
    let after_stats = entry.swarm.stats().await;
    let duration_ms = fetch_started
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    let p2p_delta = after_stats
        .bytes_from_p2p
        .saturating_sub(before_stats.bytes_from_p2p);
    let ws_delta = after_stats
        .bytes_from_webseed
        .saturating_sub(before_stats.bytes_from_webseed);
    let transferred = p2p_delta.saturating_add(ws_delta);
    let outcome_str = if matches!(&wait_res, Ok(Ok(()))) {
        "completed"
    } else {
        "failed"
    };
    if !state.opts.disable_telemetry
        && !state.opts.dht_only
        && !crate::catalog::pull_telemetry_disabled_by_env()
        && (transferred > 0 || outcome_str == "failed")
    {
        let sustained_bps = if duration_ms > 0 && transferred > 0 {
            ((u128::from(transferred) * 1000) / u128::from(duration_ms)).min(u128::from(u64::MAX))
                as u64
        } else {
            0
        };
        let payload = crate::catalog::PullTelemetryReport {
            infohash_v2: ih2.clone(),
            client_kind: "hf_proxy".into(),
            outcome: outcome_str.into(),
            ttfb_ms: after_stats.ttfb_ms,
            duration_ms,
            bytes_total: transferred,
            bytes_from_p2p: p2p_delta,
            bytes_from_webseed: ws_delta,
            bytes_from_pipe_edge: 0,
            sustained_bps,
            peers_connected_max: after_stats.peers_connected_max.min(u32::MAX as usize) as u32,
        };
        let api_url = state.opts.api_url.clone();
        tokio::spawn(async move {
            if let Ok(client) = CatalogClient::new(&api_url) {
                client.send_pull_telemetry(&payload).await;
            }
        });
    }
    if let Some(outcome) = entry.swarm.webseed_lease_outcome() {
        if (outcome.expired || outcome.exhausted)
            && state
                .opts
                .webseed_lease
                .as_ref()
                .is_some_and(|l| l.token.trim() == outcome.token.trim())
        {
            state
                .configured_lease_invalidated
                .store(true, Ordering::Release);
        }
        let data_dir = state.opts.data_dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = crate::config::StoredSwarmLease::sync_observed_outcome(&data_dir, &outcome);
        })
        .await;
    }
    wait_res??;

    // Re-check bounded LRU cache after hydrating this shard (protects `ih2` and any pinned reads).
    enforce_proxy_cache_budget(state, &ih2).await;

    Ok((local_file, manifest, mf, Some(active_guard)))
}

/// Strict RFC 9110 single-range parser supporting `bytes=start-end`, `bytes=start-`, and
/// suffix ranges `bytes=-suffix_len`. Rejects multi-range or non-numeric headers cleanly.
fn parse_single_http_range(rh: &str, total: u64) -> std::result::Result<Option<(u64, u64)>, ()> {
    let trimmed = rh.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Err(());
    }
    let Some((s_raw, e_raw)) = spec.split_once('-') else {
        return Err(());
    };
    let s = s_raw.trim();
    let e = e_raw.trim();
    if total == 0 {
        return Err(());
    }
    if s.is_empty() {
        // Suffix byte range: `bytes=-N` -> last N bytes
        if e.is_empty() {
            return Err(());
        }
        let suffix_len: u64 = e.parse().map_err(|_| ())?;
        if suffix_len == 0 {
            return Err(());
        }
        let start = total.saturating_sub(suffix_len);
        return Ok(Some((start, total - 1)));
    }
    let start: u64 = s.parse().map_err(|_| ())?;
    if start >= total {
        return Err(());
    }
    let end = if e.is_empty() {
        total - 1
    } else {
        let parsed_end: u64 = e.parse().map_err(|_| ())?;
        if parsed_end < start {
            return Err(());
        }
        parsed_end.min(total - 1)
    };
    Ok(Some((start, end)))
}

/// Strictly parse an HTTP `Host` header value as `host[:u16_port]` or `[ipv6][:u16_port]`,
/// rejecting authority smuggling (`@`, whitespace, trailing garbage after `]`, or invalid ports).
fn parse_strict_http_host(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'@' | b'/' | b'\\')
        })
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(ip_str);
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return None;
    }
    if let Some((host, port_str)) = trimmed.split_once(':') {
        if host.is_empty() || port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return None;
        }
        Some(host)
    } else {
        Some(trimmed)
    }
}

async fn serve_local_file(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    head_only: bool,
    path: &Path,
    commit_sha: &str,
    mf: &ManifestFile,
    range_hdr: Option<&str>,
) -> Result<()> {
    // Open with O_NOFOLLOW + fstat on the opened handle to prevent post-verification symlink TOCTOU.
    let path_owned = path.to_path_buf();
    let (std_file, total) = tokio::task::spawn_blocking(move || -> Result<(std::fs::File, u64)> {
        let link_md = std::fs::symlink_metadata(&path_owned)?;
        if link_md.file_type().is_symlink() || !link_md.is_file() {
            return Err(BtError::InvalidPath(
                "refusing symlinked or non-regular cached weight file".into(),
            ));
        }
        let f = crate::storage::open_read_nofollow(&path_owned)?;
        let md = f.metadata()?;
        if !md.is_file() {
            return Err(BtError::InvalidPath(
                "refusing non-regular cached weight file".into(),
            ));
        }
        Ok((f, md.len()))
    })
    .await
    .map_err(|e| BtError::Other(format!("proxy file open task failed: {e}")))??;
    let safe_commit = sanitize_header_value(commit_sha);
    let oid = file_content_oid(
        commit_sha,
        &mf.path,
        total,
        &mf.sha256,
        mf.pieces_root.as_deref(),
    );
    let etag = format!("\"{oid}\"");
    let extra_common = [
        ("Accept-Ranges", "bytes".to_owned()),
        ("ETag", etag),
        ("X-Repo-Commit", safe_commit),
    ];

    if head_only {
        let mut hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\n"
        );
        for (k, v) in &extra_common {
            hdr.push_str(&format!("{k}: {v}\r\n"));
        }
        hdr.push_str("Connection: close\r\n\r\n");
        write_all_bounded(writer, hdr.as_bytes()).await?;
        flush_bounded(writer).await?;
        return Ok(());
    }

    let (start, end, partial) = match range_hdr {
        Some(rh) => match parse_single_http_range(rh, total) {
            Ok(Some((s, e))) => (s, e, true),
            Ok(None) => (0, total.saturating_sub(1), false),
            Err(()) => {
                write_http(
                    writer,
                    "416 Range Not Satisfiable",
                    "text/plain",
                    &[("Content-Range", format!("bytes */{total}"))],
                    b"Invalid Range",
                )
                .await?;
                return Ok(());
            }
        },
        None => (0, total.saturating_sub(1), false),
    };

    let length = if total == 0 { 0 } else { end - start + 1 };
    let status = if partial {
        "206 Partial Content"
    } else {
        "200 OK"
    };
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n"
    );
    for (k, v) in &extra_common {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    if partial {
        hdr.push_str(&format!("Content-Range: bytes {start}-{end}/{total}\r\n"));
    }
    hdr.push_str("Connection: close\r\n\r\n");
    write_all_bounded(writer, hdr.as_bytes()).await?;

    if length > 0 {
        let mut f = tokio::fs::File::from_std(std_file);
        f.seek(SeekFrom::Start(start)).await?;
        let mut remaining = length;
        let mut buf = vec![0u8; 256 * 1024];
        let transfer_started = std::time::Instant::now();
        let mut bytes_sent: u64 = 0;
        const MIN_PROXY_THROUGHPUT_BPS: u64 = 64 * 1024;
        const MAX_PROXY_TRANSFER_SECS: u64 = 1800;
        while remaining > 0 {
            let elapsed_secs = transfer_started.elapsed().as_secs();
            if elapsed_secs >= MAX_PROXY_TRANSFER_SECS
                || (elapsed_secs >= 30 && bytes_sent / elapsed_secs < MIN_PROXY_THROUGHPUT_BPS)
            {
                return Err(BtError::Other(
                    "proxy client transfer too slow or exceeded max duration".into(),
                ));
            }
            let to_read = usize::try_from(remaining)
                .unwrap_or(buf.len())
                .min(buf.len());
            let n = f.read(&mut buf[..to_read]).await?;
            if n == 0 {
                break;
            }
            tokio::time::timeout(Duration::from_secs(30), writer.write_all(&buf[..n]))
                .await
                .map_err(|_| BtError::Other("proxy client write timed out".into()))??;
            remaining -= n as u64;
            bytes_sent = bytes_sent.saturating_add(n as u64);
        }
    }
    tokio::time::timeout(Duration::from_secs(15), writer.flush())
        .await
        .map_err(|_| BtError::Other("proxy client flush timed out".into()))??;
    Ok(())
}

async fn write_http(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    status: &str,
    content_type: &str,
    extra: &[(&str, String)],
    body: &[u8],
) -> Result<()> {
    write_http_ex(writer, status, content_type, extra, body, false).await
}

async fn write_http_ex(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    status: &str,
    content_type: &str,
    extra: &[(&str, String)],
    body: &[u8],
    head_only: bool,
) -> Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("Connection: close\r\n\r\n");
    write_all_bounded(writer, hdr.as_bytes()).await?;
    if !head_only {
        write_all_bounded(writer, body).await?;
    }
    flush_bounded(writer).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::SwarmCatalogEntry;
    use crate::pack::{pack_path, ArchiveSource, PackOptions};
    use ed25519_dalek::SigningKey;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    #[tokio::test]
    async fn hf_endpoint_proxy_serves_metadata_and_verified_range_weights() {
        let api = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..40_000).map(|i| (i % 193) as u8).collect();
        fs::write(src.path().join("config.json"), b"{\"arch\":\"qwen\"}").unwrap();
        fs::write(src.path().join("model.gguf"), &weights).unwrap();

        let mut packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "proxy-demo".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", api.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[12u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        packed.manifest.sign_witness("w1", &key).unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();

        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "proxy-demo".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed.manifest.revision.clone(),
            torrent_name: packed.manifest.torrent_name.clone(),
            infohash_v2: ih2.clone(),
            infohash_v1: packed.manifest.infohash_v1.clone(),
            total_bytes: packed.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["gguf".into()],
            safety: packed.manifest.safety.clone(),
            torrent_url: format!("/v1/models/swarm/{ih2}.torrent"),
            manifest_url: format!("/v1/models/swarm/{ih2}.manifest.json"),
            magnet_uri: packed.magnet_uri.clone(),
            webseeds: packed.manifest.webseeds.clone(),
            bep44_record: None,
            witnesses: packed.manifest.witnesses.clone(),
        };
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [entry]})))
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed.manifest))
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed.torrent_bytes.clone()))
            .mount(&api)
            .await;
        let served = weights.clone();
        Mock::given(method("GET"))
            .and(path("/blobs/model.gguf"))
            .and(header_exists("range"))
            .respond_with(move |req: &Request| {
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206).set_body_bytes(served[start..=end].to_vec())
            })
            .mount(&api)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let proxy = start_hf_proxy(HfProxyOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: cache.path().to_path_buf(),
            cache_dir: cache.path().to_path_buf(),
            api_url: api.uri(),
            witness_keys: vec![pk_hex],
            allow_webseed: true,
            allow_insecure_loopback_webseed: true,
            dht_only: false,
            max_upload_bps: 0,
            max_cache_bytes: DEFAULT_PROXY_MAX_CACHE_BYTES,
            webseed_lease: None,
            explicit_webseed_lease: false,
            allow_unsafe_formats: false,
            disable_telemetry: true,
            verbose: false,
        })
        .await
        .unwrap();

        let http = reqwest::Client::new();
        let meta: serde_json::Value = http
            .get(format!(
                "http://{}/api/models/acme/proxy-demo",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(meta["pipe_infohash_v2"], ih2);

        let resp = http
            .get(format!(
                "http://{}/acme/proxy-demo/resolve/main/model.gguf",
                proxy.local_addr
            ))
            .header("Range", "bytes=100-199")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 206);
        let slice = resp.bytes().await.unwrap();
        assert_eq!(slice.as_ref(), &weights[100..=199]);

        proxy.shutdown();
    }

    #[tokio::test]
    async fn hf_proxy_rejects_swapped_torrent_behind_signed_manifest() {
        let api = MockServer::start().await;
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        fs::write(dir_a.path().join("model.gguf"), vec![0x11u8; 32_768]).unwrap();
        fs::write(dir_b.path().join("model.gguf"), vec![0x22u8; 32_768]).unwrap();

        let mut packed_a = pack_path(
            dir_a.path(),
            &PackOptions {
                namespace: "acme".into(),
                name: "legit".into(),
                trackers: vec![],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let packed_b = pack_path(
            dir_b.path(),
            &PackOptions {
                namespace: "acme".into(),
                name: "evil".into(),
                trackers: vec![],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[19u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        packed_a.manifest.sign_witness("w1", &key).unwrap();
        let ih2_a = packed_a.manifest.infohash_v2.clone();

        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "legit".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed_a.manifest.revision.clone(),
            torrent_name: packed_a.manifest.torrent_name.clone(),
            infohash_v2: ih2_a.clone(),
            infohash_v1: packed_a.manifest.infohash_v1.clone(),
            total_bytes: packed_a.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["gguf".into()],
            safety: packed_a.manifest.safety.clone(),
            torrent_url: format!("/v1/models/swarm/{ih2_a}.torrent"),
            manifest_url: format!("/v1/models/swarm/{ih2_a}.manifest.json"),
            magnet_uri: packed_a.magnet_uri.clone(),
            webseeds: vec![],
            bep44_record: None,
            witnesses: packed_a.manifest.witnesses.clone(),
        };
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [entry]})))
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2_a}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed_a.manifest))
            .mount(&api)
            .await;
        // Serve SWAPPED `.torrent` bytes for model B under model A's URL!
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2_a}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed_b.torrent_bytes))
            .mount(&api)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let proxy = start_hf_proxy(HfProxyOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: cache.path().to_path_buf(),
            cache_dir: cache.path().to_path_buf(),
            api_url: api.uri(),
            witness_keys: vec![pk_hex],
            allow_webseed: false,
            allow_insecure_loopback_webseed: true,
            dht_only: false,
            max_upload_bps: 0,
            max_cache_bytes: DEFAULT_PROXY_MAX_CACHE_BYTES,
            webseed_lease: None,
            explicit_webseed_lease: false,
            allow_unsafe_formats: false,
            disable_telemetry: true,
            verbose: false,
        })
        .await
        .unwrap();

        let resp = reqwest::Client::new()
            .get(format!("http://{}/api/models/acme/legit", proxy.local_addr))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_GATEWAY,
            "swapped .torrent behind signed manifest must be rejected with 502 Bad Gateway"
        );
        proxy.shutdown();
    }

    #[tokio::test]
    async fn hf_proxy_rejects_cross_model_swap_and_repairs_corrupt_sparse_cache() {
        let api = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..40_000).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        fs::write(src.path().join("model.gguf"), &weights).unwrap();

        let mut packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "real-model".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", api.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[29u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        packed.manifest.sign_witness("w1", &key).unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();

        let real_entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "real-model".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed.manifest.revision.clone(),
            torrent_name: packed.manifest.torrent_name.clone(),
            infohash_v2: ih2.clone(),
            infohash_v1: packed.manifest.infohash_v1.clone(),
            total_bytes: packed.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["gguf".into()],
            safety: packed.manifest.safety.clone(),
            torrent_url: format!("/v1/models/swarm/{ih2}.torrent"),
            manifest_url: format!("/v1/models/swarm/{ih2}.manifest.json"),
            magnet_uri: packed.magnet_uri.clone(),
            webseeds: packed.manifest.webseeds.clone(),
            bep44_record: None,
            witnesses: packed.manifest.witnesses.clone(),
        };
        // Also spoof a catalog entry claiming to be `acme/other-model` pointing to `real-model`.
        let mut spoofed_entry = real_entry.clone();
        spoofed_entry.name = "other-model".into();

        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items": [real_entry, spoofed_entry]})),
            )
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed.manifest))
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed.torrent_bytes.clone()))
            .mount(&api)
            .await;
        let served = weights.clone();
        Mock::given(method("GET"))
            .and(path("/blobs/model.gguf"))
            .and(header_exists("range"))
            .respond_with(move |req: &Request| {
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206).set_body_bytes(served[start..=end].to_vec())
            })
            .mount(&api)
            .await;

        let cache = tempfile::tempdir().unwrap();
        // Pre-plant a corrupt zero-filled file with the EXACT expected file size (simulating a
        // crashed partial sparse download where only the last piece landed).
        let model_dir = cache
            .path()
            .join(&packed.manifest.infohash_v2)
            .join(&packed.manifest.torrent_name);
        fs::create_dir_all(&model_dir).unwrap();
        fs::write(model_dir.join("model.gguf"), vec![0u8; weights.len()]).unwrap();

        let proxy = start_hf_proxy(HfProxyOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: cache.path().to_path_buf(),
            cache_dir: cache.path().to_path_buf(),
            api_url: api.uri(),
            witness_keys: vec![pk_hex],
            allow_webseed: true,
            allow_insecure_loopback_webseed: true,
            dht_only: false,
            max_upload_bps: 0,
            max_cache_bytes: DEFAULT_PROXY_MAX_CACHE_BYTES,
            webseed_lease: None,
            explicit_webseed_lease: false,
            allow_unsafe_formats: false,
            disable_telemetry: true,
            verbose: false,
        })
        .await
        .unwrap();

        let http = reqwest::Client::new();
        // 1. Cross-model swap for `acme/other-model` MUST be rejected with 502 Bad Gateway.
        let swap_resp = http
            .get(format!(
                "http://{}/api/models/acme/other-model",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(swap_resp.status(), reqwest::StatusCode::BAD_GATEWAY);

        // 2. Requesting `acme/real-model` MUST detect the corrupt sparse file, re-fetch verified
        // pieces from WebSeed, and return the exact authentic bytes (never zeroes).
        let resp = http
            .get(format!(
                "http://{}/acme/real-model/resolve/main/model.gguf",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.bytes().await.unwrap();
        assert_eq!(body.as_ref(), weights.as_slice());

        // 3. CRLF sanitization strips control characters.
        assert_eq!(
            sanitize_header_value("abc123\r\nX-Injected: evil"),
            "abc123X-Injected: evil"
        );

        // 4. HEAD request returns Content-Length & ETag with empty body
        let head_resp = http
            .head(format!(
                "http://{}/acme/real-model/resolve/main/model.gguf",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(head_resp.status(), 200);
        assert_eq!(
            head_resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(weights.len().to_string().as_str())
        );
        assert!(head_resp.bytes().await.unwrap().is_empty());

        // 5. Suffix HTTP Range (`bytes=-16`) returns the exact last 16 bytes with 206 Partial Content
        let range_resp = http
            .get(format!(
                "http://{}/acme/real-model/resolve/main/model.gguf",
                proxy.local_addr
            ))
            .header("Range", "bytes=-16")
            .send()
            .await
            .unwrap();
        assert_eq!(range_resp.status(), 206);
        assert_eq!(
            range_resp.bytes().await.unwrap().as_ref(),
            &weights[weights.len() - 16..]
        );

        // 6. Unsatisfiable range returns 416 with Content-Range: bytes */{total}
        let oob_resp = http
            .get(format!(
                "http://{}/acme/real-model/resolve/main/model.gguf",
                proxy.local_addr
            ))
            .header("Range", "bytes=9999999-")
            .send()
            .await
            .unwrap();
        assert_eq!(oob_resp.status(), 416);
        assert_eq!(
            oob_resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok()),
            Some(format!("bytes */{}", weights.len()).as_str())
        );

        proxy.shutdown();
    }

    #[tokio::test]
    async fn hf_proxy_parallel_shards_local_daemon_reuse_and_lru_eviction() {
        let api = MockServer::start().await;
        let key = SigningKey::from_bytes(&[31u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());

        // Model A: two 40 KiB shards fetched concurrently on one persistent swarm
        let src_a = tempfile::tempdir().unwrap();
        let shard1: Vec<u8> = (0..40_000).map(|i| ((i * 5 + 1) % 251) as u8).collect();
        let shard2: Vec<u8> = (0..40_000).map(|i| ((i * 11 + 7) % 251) as u8).collect();
        fs::write(src_a.path().join("shard-1.safetensors"), &shard1).unwrap();
        fs::write(src_a.path().join("shard-2.safetensors"), &shard2).unwrap();
        let mut packed_a = pack_path(
            src_a.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "multi-shard".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs-a/", api.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        packed_a.manifest.sign_witness("w1", &key).unwrap();
        let ih_a = packed_a.manifest.infohash_v2.clone();

        // Model B: 80 KiB single file (forces LRU eviction of Model A when max_cache_bytes = 100 KiB)
        let src_b = tempfile::tempdir().unwrap();
        let weights_b: Vec<u8> = (0..80_000).map(|i| ((i * 13 + 9) % 251) as u8).collect();
        fs::write(src_b.path().join("model.gguf"), &weights_b).unwrap();
        let mut packed_b = pack_path(
            src_b.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "model-b".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs-b/", api.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        packed_b.manifest.sign_witness("w1", &key).unwrap();
        let ih_b = packed_b.manifest.infohash_v2.clone();

        // Model C: pre-seeded inside local daemon `data_dir` (NO WebSeed mock mounted!)
        let src_c = tempfile::tempdir().unwrap();
        let weights_c: Vec<u8> = (0..48_000).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        fs::write(src_c.path().join("local.gguf"), &weights_c).unwrap();
        let mut packed_c = pack_path(
            src_c.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "daemon-seeded".into(),
                trackers: vec![],
                webseeds: vec![],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        packed_c.manifest.sign_witness("w1", &key).unwrap();
        let ih_c = packed_c.manifest.infohash_v2.clone();

        let make_entry = |p: &crate::pack::PackedArchive| SwarmCatalogEntry {
            namespace: p.manifest.namespace.clone(),
            name: p.manifest.name.clone(),
            tag: "latest".into(),
            tags: vec![],
            revision: p.manifest.revision.clone(),
            torrent_name: p.manifest.torrent_name.clone(),
            infohash_v2: p.manifest.infohash_v2.clone(),
            infohash_v1: p.manifest.infohash_v1.clone(),
            total_bytes: p.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["gguf".into()],
            safety: p.manifest.safety.clone(),
            torrent_url: format!("/v1/models/swarm/{}.torrent", p.manifest.infohash_v2),
            manifest_url: format!("/v1/models/swarm/{}.manifest.json", p.manifest.infohash_v2),
            magnet_uri: p.magnet_uri.clone(),
            webseeds: p.manifest.webseeds.clone(),
            bep44_record: None,
            witnesses: p.manifest.witnesses.clone(),
        };

        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [make_entry(&packed_a), make_entry(&packed_b), make_entry(&packed_c)]
            })))
            .mount(&api)
            .await;

        for p in [&packed_a, &packed_b, &packed_c] {
            let ih = &p.manifest.infohash_v2;
            Mock::given(method("GET"))
                .and(path(format!("/v1/models/swarm/{ih}.manifest.json")))
                .respond_with(ResponseTemplate::new(200).set_body_json(&p.manifest))
                .mount(&api)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v1/models/swarm/{ih}.torrent")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(p.torrent_bytes.clone()))
                .mount(&api)
                .await;
        }

        let mount_range = |route: String, data: Vec<u8>| {
            Mock::given(method("GET"))
                .and(path(route))
                .and(header_exists("range"))
                .respond_with(move |req: &Request| {
                    let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                    let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                    let start: usize = s.parse().unwrap();
                    let end: usize = e.parse().unwrap();
                    ResponseTemplate::new(206).set_body_bytes(data[start..=end].to_vec())
                })
        };
        mount_range("/blobs-a/shard-1.safetensors".into(), shard1.clone())
            .mount(&api)
            .await;
        mount_range("/blobs-a/shard-2.safetensors".into(), shard2.clone())
            .mount(&api)
            .await;
        mount_range("/blobs-b/model.gguf".into(), weights_b.clone())
            .mount(&api)
            .await;

        let data_dir = tempfile::tempdir().unwrap();
        let cache_dir = tempfile::tempdir().unwrap();

        // Pre-populate Model C inside the local seeder daemon's managed weight dir.
        let daemon_c_dir =
            BtConfig::archive_weight_dir(data_dir.path(), &ih_c, &packed_c.manifest.torrent_name);
        fs::create_dir_all(&daemon_c_dir).unwrap();
        fs::write(daemon_c_dir.join("local.gguf"), &weights_c).unwrap();

        let proxy = start_hf_proxy(HfProxyOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: data_dir.path().to_path_buf(),
            cache_dir: cache_dir.path().to_path_buf(),
            api_url: api.uri(),
            witness_keys: vec![pk_hex],
            allow_webseed: true,
            allow_insecure_loopback_webseed: true,
            dht_only: false,
            max_upload_bps: 0,
            max_cache_bytes: 100 * 1024, // fits ~1 model; downloading Model B must evict Model A
            webseed_lease: None,
            explicit_webseed_lease: false,
            allow_unsafe_formats: false,
            disable_telemetry: true,
            verbose: false,
        })
        .await
        .unwrap();

        let http = reqwest::Client::new();

        // 1. Parallel multi-shard fetch of Model A on one persistent Swarm
        let tree_a: Vec<serde_json::Value> = http
            .get(format!(
                "http://{}/api/models/acme/multi-shard/tree/main",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tree_a.len(), 2);
        for item in &tree_a {
            assert!(
                item["oid"].as_str().is_some_and(|s| !s.is_empty()),
                "tree entry must expose oid for huggingface_hub list_repo_tree"
            );
            assert_eq!(
                item["lfs"]["pointerSize"].as_u64(),
                Some(134),
                "tree lfs entry must expose pointerSize for huggingface_hub BlobLfsInfo"
            );
        }
        let (r1, r2) = tokio::join!(
            http.get(format!(
                "http://{}/acme/multi-shard/resolve/main/shard-1.safetensors",
                proxy.local_addr
            ))
            .send(),
            http.get(format!(
                "http://{}/acme/multi-shard/resolve/main/shard-2.safetensors",
                proxy.local_addr
            ))
            .send()
        );
        let b1 = r1.unwrap().bytes().await.unwrap();
        let b2 = r2.unwrap().bytes().await.unwrap();
        assert_eq!(b1.as_ref(), shard1.as_slice());
        assert_eq!(b2.as_ref(), shard2.as_slice());
        assert!(cache_dir.path().join(&ih_a).exists());

        // 2. Local daemon zero-copy hit for Model C (no WebSeed, no copy into cache_dir)
        let rc = http
            .get(format!(
                "http://{}/acme/daemon-seeded/resolve/main/local.gguf",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(rc.status(), 200);
        assert_eq!(rc.bytes().await.unwrap().as_ref(), weights_c.as_slice());
        assert!(
            !cache_dir.path().join(&ih_c).exists(),
            "local daemon hit must serve zero-copy without duplicating into proxy cache_dir"
        );

        // 3. Downloading Model B (80 KiB) exceeds 100 KiB cache cap and MUST LRU-evict Model A!
        let rb = http
            .get(format!(
                "http://{}/acme/model-b/resolve/main/model.gguf",
                proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(rb.status(), 200);
        assert_eq!(rb.bytes().await.unwrap().as_ref(), weights_b.as_slice());
        assert!(cache_dir.path().join(&ih_b).exists());
        assert!(
            !cache_dir.path().join(&ih_a).exists(),
            "LRU cache eviction must reclaim Model A once Model B pushes cache past max_cache_bytes"
        );

        proxy.shutdown_graceful().await;
    }

    #[test]
    fn file_content_oid_avoids_equal_size_dht_etag_collisions() {
        let commit = "aa".repeat(32);
        let root_a = "11".repeat(32);
        let root_b = "22".repeat(32);
        // Distinct equal-size shards in `--dht` mode (empty linear sha256) with BEP-52 roots
        let oid_a = file_content_oid(&commit, "shard-1.safetensors", 4096, "", Some(&root_a));
        let oid_b = file_content_oid(&commit, "shard-2.safetensors", 4096, "", Some(&root_b));
        assert_ne!(oid_a, oid_b);
        assert!(oid_a.starts_with("bep52-"));

        // Distinct equal-size files without linear sha256 OR pieces_root (e.g. 0-byte / v1)
        let fb_a = file_content_oid(&commit, "a.json", 0, "", None);
        let fb_b = file_content_oid(&commit, "b.json", 0, "", None);
        assert_ne!(fb_a, fb_b);
        assert_eq!(fb_a.len(), 64);
    }

    #[tokio::test]
    async fn hf_proxy_blocks_unsafe_pickle_files_by_default_and_allows_opt_in() {
        let api = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        let pickle_bytes: Vec<u8> = (0..16_384).map(|i| ((i * 3 + 5) % 251) as u8).collect();
        let config_bytes = br#"{"arch":"demo"}"#.to_vec();
        fs::write(src.path().join("pytorch_model.bin"), &pickle_bytes).unwrap();
        fs::write(src.path().join("config.json"), &config_bytes).unwrap();

        let mut packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "pickle-model".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", api.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[77u8; 32]);
        let pk_hex = hex::encode(key.verifying_key().to_bytes());
        packed.manifest.sign_witness("w1", &key).unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();

        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "pickle-model".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed.manifest.revision.clone(),
            torrent_name: packed.manifest.torrent_name.clone(),
            infohash_v2: ih2.clone(),
            infohash_v1: packed.manifest.infohash_v1.clone(),
            total_bytes: packed.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["bin".into()],
            safety: packed.manifest.safety.clone(),
            torrent_url: format!("/v1/models/swarm/{ih2}.torrent"),
            manifest_url: format!("/v1/models/swarm/{ih2}.manifest.json"),
            magnet_uri: packed.magnet_uri.clone(),
            webseeds: packed.manifest.webseeds.clone(),
            bep44_record: None,
            witnesses: packed.manifest.witnesses.clone(),
        };
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [entry]})))
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed.manifest))
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed.torrent_bytes.clone()))
            .mount(&api)
            .await;
        let mount_range = |route: String, data: Vec<u8>| {
            Mock::given(method("GET"))
                .and(path(route))
                .and(header_exists("range"))
                .respond_with(move |req: &Request| {
                    let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                    let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                    let start: usize = s.parse().unwrap();
                    let end: usize = e.parse().unwrap();
                    ResponseTemplate::new(206).set_body_bytes(data[start..=end].to_vec())
                })
        };
        mount_range("/blobs/pytorch_model.bin".into(), pickle_bytes.clone())
            .mount(&api)
            .await;
        mount_range("/blobs/config.json".into(), config_bytes.clone())
            .mount(&api)
            .await;

        let http = reqwest::Client::new();

        // 1. Default (`allow_unsafe_formats: false`): unsafe `.bin` is refused with 403 on HEAD & GET,
        //    while safe `config.json` in the same repo is still served.
        let cache_safe = tempfile::tempdir().unwrap();
        let safe_proxy = start_hf_proxy(HfProxyOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: cache_safe.path().to_path_buf(),
            cache_dir: cache_safe.path().to_path_buf(),
            api_url: api.uri(),
            witness_keys: vec![pk_hex.clone()],
            allow_webseed: true,
            allow_insecure_loopback_webseed: true,
            dht_only: false,
            max_upload_bps: 0,
            max_cache_bytes: DEFAULT_PROXY_MAX_CACHE_BYTES,
            webseed_lease: None,
            explicit_webseed_lease: false,
            allow_unsafe_formats: false,
            disable_telemetry: true,
            verbose: false,
        })
        .await
        .unwrap();

        let head_unsafe = http
            .head(format!(
                "http://{}/acme/pickle-model/resolve/main/pytorch_model.bin",
                safe_proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(head_unsafe.status(), reqwest::StatusCode::FORBIDDEN);

        let get_unsafe = http
            .get(format!(
                "http://{}/acme/pickle-model/resolve/main/pytorch_model.bin",
                safe_proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(get_unsafe.status(), reqwest::StatusCode::FORBIDDEN);

        let get_safe = http
            .get(format!(
                "http://{}/acme/pickle-model/resolve/main/config.json",
                safe_proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(get_safe.status(), reqwest::StatusCode::OK);
        assert_eq!(
            get_safe.bytes().await.unwrap().as_ref(),
            config_bytes.as_slice()
        );
        safe_proxy.shutdown_graceful().await;

        // 2. Explicit opt-in (`allow_unsafe_formats: true`): `.bin` is served normally.
        let cache_opt = tempfile::tempdir().unwrap();
        let opt_proxy = start_hf_proxy(HfProxyOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: cache_opt.path().to_path_buf(),
            cache_dir: cache_opt.path().to_path_buf(),
            api_url: api.uri(),
            witness_keys: vec![pk_hex],
            allow_webseed: true,
            allow_insecure_loopback_webseed: true,
            dht_only: false,
            max_upload_bps: 0,
            max_cache_bytes: DEFAULT_PROXY_MAX_CACHE_BYTES,
            webseed_lease: None,
            explicit_webseed_lease: false,
            allow_unsafe_formats: true,
            disable_telemetry: true,
            verbose: false,
        })
        .await
        .unwrap();

        let get_allowed = http
            .get(format!(
                "http://{}/acme/pickle-model/resolve/main/pytorch_model.bin",
                opt_proxy.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(get_allowed.status(), reqwest::StatusCode::OK);
        assert_eq!(
            get_allowed.bytes().await.unwrap().as_ref(),
            pickle_bytes.as_slice()
        );
        opt_proxy.shutdown_graceful().await;
    }
}
