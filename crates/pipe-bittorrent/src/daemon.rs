//! Foreground contributor seeder daemon (`pipe bt seed`) and high-level public model
//! puller (`pipe bt pull` / `pipe models pull`).

use crate::budget::{
    measure_disk_headroom, plan_reconciliation_with_signed_headroom, rebalance_hold_secs,
    select_deterministic_slice, LocalSwarmEvidence, ManagedArchive, UploadLedger,
};
use crate::catalog::{
    effective_catalog_mirrors, CatalogClient, HeartbeatSwarmReport, SeederChallengeStatus,
    SwarmCatalogEntry, MAX_HEARTBEAT_REPORTS,
};
use crate::config::{
    acquire_data_dir_lock, create_private_dir_all, load_or_create_node_key, write_private_file,
    BtConfig, DEFAULT_PULL_SEED_UPLOAD_BPS,
};
use crate::dht::{DhtNode, DEFAULT_DHT_BOOTSTRAP};
use crate::error::{BtError, Result};
use crate::manifest::{ModelManifest, SafetyAudit, TrustedWitnessKeySet};
use crate::nat::{map_ports, renew_mapping, unmap_ports, NatMappingResult, NatProtocol};
use crate::pack::{parse_torrent, MagnetLink, TorrentMeta};
use crate::swarm::{build_synthetic_torrent, Swarm, SwarmConfig, SwarmNode, SwarmStats};
use crate::telemetry::{NodeTelemetry, RuntimeTelemetryInput, TelemetryCollector};
use crate::tracker::TrackerEvent;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Wait for either `SIGINT` (`Ctrl+C`) or Unix `SIGTERM` (systemd / launchd / Docker stop).
pub(crate) async fn wait_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedDaemonState {
    pub schema_version: u32,
    pub archives: HashMap<String, ManagedArchive>,
    /// Upload volume this node served per archive over the last hours: the local evidence that
    /// keeps an archive in use from being evicted for rebalancing. Kept across restarts.
    #[serde(default)]
    pub upload_ledger: UploadLedger,
    /// When this node evicted an archive for rebalancing (rebalancing hysteresis: it is not
    /// adopted again for a while).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub rebalance_evicted_at: HashMap<String, chrono::DateTime<Utc>>,
}

/// Most entries kept in [`PersistedDaemonState::rebalance_evicted_at`].
const MAX_REBALANCE_EVICTION_RECORDS: usize = 4096;
/// A gap between two upload samples longer than this (and than three poll intervals) means the
/// daemon was not watching: the upload evidence window starts over.
const UPLOAD_SAMPLE_MAX_GAP_SECS: i64 = 30 * 60;

impl PersistedDaemonState {
    /// The node's own evidence for the rebalancing planner at `now`.
    fn local_swarm_evidence(&self, now: chrono::DateTime<Utc>) -> LocalSwarmEvidence {
        LocalSwarmEvidence {
            last_upload_at: self.upload_ledger.recent_uploads(&self.archives, now),
            upload_window_incomplete: !self.upload_ledger.covers_window(now),
            rebalance_evicted_at: self.rebalance_evicted_at.clone(),
        }
    }

    /// Remember a rebalancing eviction; forget records the hysteresis no longer needs.
    fn note_rebalance_eviction(&mut self, ih: &str, now: chrono::DateTime<Utc>, hold_secs: i64) {
        self.rebalance_evicted_at
            .retain(|_, at| now.signed_duration_since(*at).num_seconds() < hold_secs);
        while self.rebalance_evicted_at.len() >= MAX_REBALANCE_EVICTION_RECORDS {
            let Some(oldest) = self
                .rebalance_evicted_at
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.rebalance_evicted_at.remove(&oldest);
        }
        self.rebalance_evicted_at.insert(ih.to_owned(), now);
    }
}

impl PersistedDaemonState {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = BtConfig::state_path(data_dir);
        if !path.exists() {
            return Ok(Self {
                schema_version: 1,
                ..Self::default()
            });
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        create_private_dir_all(data_dir)?;
        let path = BtConfig::state_path(data_dir);
        write_private_file(&path, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

/// Runtime options for launching the foreground seeder daemon.
#[derive(Clone, Debug)]
pub struct SeederRunOptions {
    pub config: BtConfig,
    /// Optional local directory of `.torrent` files to auto-pin in standalone/hybrid mode.
    pub torrent_dir: Option<PathBuf>,
    /// Override DHT bootstrap nodes (empty => use `DEFAULT_DHT_BOOTSTRAP`, `Some(vec![])` => skip).
    pub dht_bootstrap_override: Option<Vec<SocketAddr>>,
    /// Allow loopback HTTP WebSeeds (for local tests / dev).
    pub allow_insecure_loopback_webseed: bool,
    pub verbose: bool,
}

/// Live foreground seeder daemon instance.
pub struct SeederDaemon {
    cfg: BtConfig,
    _data_dir_lock: fs::File,
    node_key: SigningKey,
    upload_limiter: Arc<crate::rate_limit::RateLimiter>,
    node: Option<Arc<SwarmNode>>,
    dht: Option<Arc<DhtNode>>,
    catalog: Option<CatalogClient>,
    state: PersistedDaemonState,
    active_swarms: HashMap<String, Arc<Swarm>>,
    /// Upload counter of each swarm (keyed by monotonic `Swarm::instance_id()` so recreated swarms
    /// starting at 0 never collide with freed heap addresses or mask initial upload deltas).
    last_uploaded_by_ih: HashMap<String, (u64, u64)>,
    /// Upload counter of each swarm (identified by monotonic `Swarm::instance_id()`) at the last
    /// evidence sample; see [`Self::sample_upload_evidence`].
    upload_sampled_by_ih: HashMap<String, (u64, u64)>,
    /// Largest `slice_cap` at which `select_deterministic_slice` found no fitting file for an
    /// oversized archive; retrying automatically whenever available slice space exceeds this cap.
    unsliceable_ihs: HashMap<String, u64>,
    /// Archives whose swarm restart failed transiently and should be retried on subsequent
    /// reconcile ticks instead of remaining permanently orphaned.
    pending_restart_ihs: HashMap<String, (bool, std::time::Instant)>,
    /// Archives whose deletion (`prune`, delisted-evict, or ghost cleanup) failed transiently and
    /// should be retried on subsequent reconcile ticks so they never stay stopped & orphaned.
    pending_delete_ihs: HashSet<String>,
    /// Optional DHT bootstrap override retained so `refresh_swarms_and_bep44` can recover an
    /// empty routing table after boot-time offline starts or WAN outages.
    dht_bootstrap_override: Option<Vec<SocketAddr>>,
    /// Exponential backoff state for empty-routing-table DHT re-bootstrap attempts so offline or
    /// firewalled nodes do not stall every reconcile tick querying public DNS/DHT routers.
    last_dht_rebootstrap_at: Option<std::time::Instant>,
    dht_rebootstrap_backoff: Duration,
    /// Round-robin offset into sorted active swarms so periodic DHT/tracker refreshes stay bounded
    /// per reconcile tick and never starve heartbeats or IPC commands.
    refresh_cursor: usize,
    /// Last time `state.json` was persisted (for periodic `upload_ledger` checkpointing without
    /// rewriting `state.json` on every idle poll tick).
    last_state_saved_at: std::time::Instant,
    nat_mapping: Arc<tokio::sync::Mutex<Option<NatMappingResult>>>,
    nat_task: Option<tokio::task::JoinHandle<()>>,
    webrtc_shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    webrtc_task: Option<tokio::task::JoinHandle<()>>,
    pos_challenge_task: Option<tokio::task::JoinHandle<()>>,
    webrtc_rebalance_pulls: HashMap<String, tokio::task::JoinHandle<()>>,
    edge_port: u16,
    edge_status_fn: Option<Arc<dyn Fn() -> Value + Send + Sync>>,
    edge_nat_mapping: Arc<tokio::sync::Mutex<Option<NatMappingResult>>>,
    edge_nat_task: Option<tokio::task::JoinHandle<()>>,
    workloads_status_fn: Option<Arc<dyn Fn() -> Value + Send + Sync>>,
    workloads_reports_fn: Option<Arc<dyn Fn() -> Vec<Value> + Send + Sync>>,
    workloads_etag_fn: Option<Arc<dyn Fn(String) + Send + Sync>>,
    telemetry: Arc<std::sync::Mutex<TelemetryCollector>>,
    allow_insecure_loopback_webseed: bool,
    verbose: bool,
    /// When the last heartbeat was sent, and the least time between two: none until the control
    /// plane refuses one with `Retry-After` (its cooldown is 30 s), then what it asked for, so
    /// a short poll interval or extra reconciles (a pin, an IPC request) do not keep tripping it.
    last_heartbeat_sent: Option<std::time::Instant>,
    heartbeat_spacing: Duration,
    /// Where the next heartbeat's turn starts when the node serves more archives than one
    /// heartbeat can report (see `heartbeat_report_turn`), and whether the operator was told.
    heartbeat_report_offset: usize,
    told_heartbeat_report_turns: bool,
    /// Last heartbeat failure shown to the operator; shown again only when it changes.
    last_heartbeat_error: Option<String>,
    heartbeat_failures_in_row: u32,
    /// The control plane's last word on this node's storage challenges, to report changes once.
    last_seeder_challenge: SeederChallengeStatus,
    /// When each archive was last re-checked on disk because a challenge found bad data.
    rechecked_at_by_ih: HashMap<String, std::time::Instant>,
    /// The archive being hashed again on disk (the periodic scrub), one at a time.
    scrub: Option<RunningScrub>,
    /// Archives an operator asked to scrub now (`pipe bt scrub`), in request order.
    scrub_queue: VecDeque<String>,
    /// Woken when a scrub finishes, so the daemon loop acts on it at once.
    scrub_done: Arc<tokio::sync::Notify>,
    /// Local IPC requests while [`Self::run_forever`] runs. Reconciliation keeps answering
    /// `status` (and taking `scrub` and `stop`) while it waits on the control plane; requests
    /// that change state wait in `deferred_ipc` until it is done.
    ipc_rx: Option<mpsc::Receiver<crate::ipc::IncomingIpcCommand>>,
    term_rx: Option<tokio::sync::watch::Receiver<bool>>,
    deferred_ipc: VecDeque<crate::ipc::IncomingIpcCommand>,
    stop_requested: bool,
}

/// A full re-hash of one archive's files, running on a blocking thread while its swarm keeps
/// serving. See [`crate::storage::ScrubJob`].
struct RunningScrub {
    ih: String,
    swarm_instance_id: u64,
    total_pieces: usize,
    started_at: chrono::DateTime<Utc>,
    cancel: Arc<AtomicBool>,
    progress: Arc<AtomicU64>,
    /// Filled by the scrub thread before it signals `scrub_done`. The thread's handle only
    /// reports finished once the closure has returned, a moment after that signal, so the main
    /// loop reads this rather than the handle: otherwise it can wake to a scrub that still looks
    /// unfinished, use up the signal, and leave the result until the next poll.
    outcome: Arc<std::sync::Mutex<Option<crate::storage::ScrubOutcome>>>,
    task: tokio::task::JoinHandle<()>,
}

/// Whether the node serves (seeds and announces) a persisted archive: not once the Pipe catalog
/// has delisted it, unless the operator pinned it.
fn serves_archive(arch: &ManagedArchive) -> bool {
    arch.pinned || !arch.delisted_remote
}

/// The archives one heartbeat reports: all of them, or past `cap`, the next `cap` in infohash
/// order from `*offset`, wrapping around, with `*offset` moved on for the next heartbeat. A
/// control plane counts a seeder for 15 minutes after a report and heartbeats come every poll
/// interval (5 minutes by default), so up to three turns keep every archive counted; past that
/// each is counted part of the time. (Adoption stops at `cap`; only archives an operator pins
/// or seeds by hand go past it.)
fn heartbeat_report_turn<'a>(
    archives: impl Iterator<Item = &'a String>,
    cap: usize,
    offset: &mut usize,
) -> HashSet<&'a String> {
    let mut archives: Vec<&'a String> = archives.collect();
    if archives.len() <= cap {
        return archives.into_iter().collect();
    }
    archives.sort_unstable();
    let start = *offset % archives.len();
    archives.rotate_left(start);
    archives.truncate(cap);
    *offset = start + cap;
    archives.into_iter().collect()
}

/// Longest heartbeat spacing a control plane's `Retry-After` can impose.
const MAX_HEARTBEAT_SPACING: Duration = Duration::from_secs(600);

/// An archive is re-checked on disk at most this often, however many challenges fail meanwhile:
/// hashing a large model is expensive, and the repair it starts takes a while to show.
const DATA_MISMATCH_RECHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

impl SeederDaemon {
    pub async fn start(opts: SeederRunOptions) -> Result<Self> {
        let data_dir_lock = acquire_data_dir_lock(&opts.config.data_dir)?;
        fs::create_dir_all(BtConfig::torrents_dir(&opts.config.data_dir))?;
        fs::create_dir_all(BtConfig::weights_dir(&opts.config.data_dir))?;

        let node_key = load_or_create_node_key(&opts.config.data_dir)?;
        let bind_ip = opts.config.effective_bind_ip()?;
        let (node, dht) = if opts.config.enable_p2p {
            let bind_addr = SocketAddr::new(bind_ip, opts.config.listen_port);
            let started = SwarmNode::bind(
                bind_addr,
                opts.config.max_upload_bps,
                opts.config.max_download_bps,
            )
            .await?;
            let node = started.node;
            node.set_identity_key(Arc::new(node_key.clone()));
            if opts.config.enable_lpd {
                let _ = node.enable_lpd();
            }
            let dht = DhtNode::start(node.udp_mux(), started.dht_rx);

            // Bootstrap DHT asynchronously so startup never blocks when offline
            let dht_boot = dht.clone();
            let override_boot = opts.dht_bootstrap_override.clone();
            tokio::spawn(async move {
                match override_boot {
                    Some(addrs) if !addrs.is_empty() => {
                        let _ = dht_boot.bootstrap(&addrs).await;
                    }
                    Some(_) => {}
                    None => {
                        let _ = dht_boot.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
                    }
                }
            });
            (Some(node), Some(dht))
        } else {
            (None, None)
        };
        let dht_bootstrap_override = opts.dht_bootstrap_override.clone();

        let nat_mapping = Arc::new(tokio::sync::Mutex::new(None));
        let nat_task = match (
            &node,
            opts.config.enable_upnp
                && opts.config.enable_p2p
                && (bind_ip.is_ipv4() || bind_ip.is_unspecified()),
        ) {
            (Some(n), true) if n.tcp_addr().port() != 0 => {
                let port = n.tcp_addr().port();
                let nat_slot = nat_mapping.clone();
                let node_for_nat = n.clone();
                // Only apply an IPv4 NAT-PMP remapped external port when bound to IPv4 so
                // dual-stack `[::]` IPv6 heartbeats never advertise an IPv4 NAT-PMP port on an
                // IPv6 address.
                let apply_remapped = bind_ip.is_ipv4();
                Some(tokio::spawn(async move {
                    let mut current = map_ports(port, Duration::from_secs(3)).await;
                    if apply_remapped {
                        node_for_nat.set_advertised_port(
                            current.as_ref().map(|m| m.external_tcp_port).unwrap_or(0),
                        );
                    }
                    *nat_slot.lock().await = current.clone();
                    loop {
                        let renew_secs = current
                            .as_ref()
                            .map(|m| (m.lease_secs / 2).max(60))
                            .unwrap_or(1800);
                        tokio::time::sleep(Duration::from_secs(u64::from(renew_secs))).await;
                        current = match current.as_ref() {
                            Some(prev) => renew_mapping(prev, port, Duration::from_secs(3)).await,
                            None => map_ports(port, Duration::from_secs(3)).await,
                        };
                        if apply_remapped {
                            node_for_nat.set_advertised_port(
                                current.as_ref().map(|m| m.external_tcp_port).unwrap_or(0),
                            );
                        }
                        *nat_slot.lock().await = current.clone();
                    }
                }))
            }
            _ => None,
        };

        // Helper ensuring any error after `SwarmNode`/`DhtNode`/`nat_task` startup cleanly tears
        // down sockets and background tasks instead of leaking them.
        let init_after_bind =
            |node: Option<Arc<SwarmNode>>,
             dht: Option<Arc<DhtNode>>,
             nat_task: Option<tokio::task::JoinHandle<()>>| async move {
                let catalog = if opts.config.standalone {
                    None
                } else {
                    Some(CatalogClient::new(&opts.config.api_url)?)
                };
                let state = PersistedDaemonState::load(&opts.config.data_dir)?;
                let upload_limiter =
                    node.as_ref()
                        .map(|n| n.upload_limiter())
                        .unwrap_or_else(|| {
                            Arc::new(crate::rate_limit::RateLimiter::new(
                                opts.config.max_upload_bps,
                            ))
                        });
                let mut daemon = Self {
                    cfg: opts.config,
                    _data_dir_lock: data_dir_lock,
                    node_key,
                    upload_limiter,
                    node,
                    dht,
                    catalog,
                    state,
                    active_swarms: HashMap::new(),
                    last_uploaded_by_ih: HashMap::new(),
                    upload_sampled_by_ih: HashMap::new(),
                    unsliceable_ihs: HashMap::new(),
                    pending_restart_ihs: HashMap::new(),
                    pending_delete_ihs: HashSet::new(),
                    dht_bootstrap_override,
                    last_dht_rebootstrap_at: None,
                    dht_rebootstrap_backoff: Duration::from_secs(60),
                    refresh_cursor: 0,
                    last_state_saved_at: std::time::Instant::now(),
                    nat_mapping,
                    nat_task,
                    webrtc_shutdown_tx: None,
                    webrtc_task: None,
                    pos_challenge_task: None,
                    webrtc_rebalance_pulls: HashMap::new(),
                    edge_port: 0,
                    edge_status_fn: None,
                    edge_nat_mapping: Arc::new(tokio::sync::Mutex::new(None)),
                    edge_nat_task: None,
                    workloads_status_fn: None,
                    workloads_reports_fn: None,
                    workloads_etag_fn: None,
                    telemetry: Arc::new(std::sync::Mutex::new(TelemetryCollector::new())),
                    allow_insecure_loopback_webseed: opts.allow_insecure_loopback_webseed,
                    verbose: opts.verbose,
                    last_heartbeat_sent: None,
                    heartbeat_spacing: Duration::ZERO,
                    heartbeat_report_offset: 0,
                    told_heartbeat_report_turns: false,
                    last_heartbeat_error: None,
                    heartbeat_failures_in_row: 0,
                    last_seeder_challenge: SeederChallengeStatus::default(),
                    rechecked_at_by_ih: HashMap::new(),
                    scrub: None,
                    scrub_queue: VecDeque::new(),
                    scrub_done: Arc::new(tokio::sync::Notify::new()),
                    ipc_rx: None,
                    term_rx: None,
                    deferred_ipc: VecDeque::new(),
                    stop_requested: false,
                };

                let stage_data_dir = daemon.cfg.data_dir.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    sweep_stale_cross_seed_staging(&stage_data_dir);
                })
                .await;

                // Restore all persisted torrents immediately (survives API outage!)
                if let Err(err) = daemon.restore_persisted_archives().await {
                    daemon.shutdown().await;
                    return Err(err);
                }

                // Start browser-to-node WebRTC DataChannel signaling worker & outbound NAT
                // Proof-of-Storage challenge worker when connected to Lattice.
                if !daemon.cfg.standalone {
                    if let Some(n) = daemon.node.clone() {
                        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
                        let api_url = daemon.cfg.api_url.clone();
                        let node_key = Arc::new(daemon.node_key.clone());
                        let allow_loopback = daemon.allow_insecure_loopback_webseed;
                        daemon.webrtc_shutdown_tx = Some(shut_tx);
                        if daemon.cfg.enable_webrtc {
                            daemon.webrtc_task =
                                Some(tokio::spawn(crate::webrtc::run_webrtc_signaling_worker(
                                    api_url.clone(),
                                    n.clone(),
                                    node_key.clone(),
                                    allow_loopback,
                                    shut_rx.clone(),
                                )));
                        }
                        daemon.pos_challenge_task = Some(tokio::spawn(
                            crate::webrtc::run_pos_challenge_worker(api_url, n, node_key, shut_rx),
                        ));
                    }
                }

                // Adopt any regular, bounded `.torrent` files present in `--torrent-dir` (reject symlinks
                // and oversized files > 2 MiB to prevent local file disclosure or OOM).
                if let Some(tdir) = opts.torrent_dir {
                    if fs::symlink_metadata(&tdir).is_ok_and(|md| md.file_type().is_dir()) {
                        let entries = match fs::read_dir(&tdir) {
                            Ok(rd) => rd,
                            Err(err) => {
                                daemon.shutdown().await;
                                return Err(err.into());
                            }
                        };
                        for entry in entries {
                            let entry = match entry {
                                Ok(e) => e,
                                Err(err) => {
                                    daemon.shutdown().await;
                                    return Err(err.into());
                                }
                            };
                            let p = entry.path();
                            if p.extension().and_then(|e| e.to_str()) == Some("torrent") {
                                let ok_regular = fs::symlink_metadata(&p).is_ok_and(|md| {
                                    md.file_type().is_file() && md.len() <= 2 * 1024 * 1024
                                });
                                if ok_regular {
                                    let _ = daemon.pin_target(&p.display().to_string()).await;
                                }
                            }
                        }
                    }
                }

                Ok(daemon)
            };

        let node_cleanup = node.clone();
        let dht_cleanup = dht.clone();
        let nat_abort = nat_task.as_ref().map(|h| h.abort_handle());
        match init_after_bind(node, dht, nat_task).await {
            Ok(daemon) => Ok(daemon),
            Err(err) => {
                if let Some(h) = nat_abort {
                    h.abort();
                }
                if let Some(d) = dht_cleanup {
                    d.shutdown().await;
                }
                if let Some(n) = node_cleanup {
                    n.shutdown().await;
                }
                Err(err)
            }
        }
    }

    pub fn node(&self) -> Option<&Arc<SwarmNode>> {
        self.node.as_ref()
    }

    pub fn dht(&self) -> Option<&Arc<DhtNode>> {
        self.dht.as_ref()
    }

    pub fn config(&self) -> &BtConfig {
        &self.cfg
    }

    pub fn node_key(&self) -> SigningKey {
        self.node_key.clone()
    }

    /// Return the node's single shared upload bandwidth limiter across P2P seeding, Edge CDN,
    /// and WASM workloads (including under `--no-p2p`).
    pub fn upload_limiter(&self) -> Arc<crate::rate_limit::RateLimiter> {
        self.upload_limiter.clone()
    }

    /// Attach a running companion Pipe Edge CDN server so its `edge_port` is automatically mapped
    /// via UPnP/NAT-PMP, synchronized with `/_pipe/edge/health` probe signing, reported in signed
    /// heartbeats, and surfaced in `pipe bt status`.
    pub fn attach_edge(
        &mut self,
        edge_port: u16,
        status_fn: Arc<dyn Fn() -> Value + Send + Sync>,
        on_external_port: Option<Arc<dyn Fn(u16) + Send + Sync>>,
    ) {
        self.edge_port = edge_port;
        self.edge_status_fn = Some(status_fn);
        let effective_bind_ip = self.cfg.effective_bind_ip().ok();
        let bind_allows_upnp = effective_bind_ip
            .map(|ip| ip.is_ipv4() || ip.is_unspecified())
            .unwrap_or(true);
        let apply_remapped = effective_bind_ip.is_none_or(|ip| ip.is_ipv4());
        if self.cfg.enable_upnp && bind_allows_upnp && edge_port != 0 {
            let nat_slot = self.edge_nat_mapping.clone();
            self.edge_nat_task = Some(tokio::spawn(async move {
                let mut current = map_ports(edge_port, Duration::from_secs(3)).await;
                if apply_remapped {
                    if let Some(ref cb) = on_external_port {
                        cb(current.as_ref().map(|m| m.external_tcp_port).unwrap_or(0));
                    }
                }
                *nat_slot.lock().await = current.clone();
                loop {
                    let renew_secs = current
                        .as_ref()
                        .map(|m| (m.lease_secs / 2).max(60))
                        .unwrap_or(1800);
                    tokio::time::sleep(Duration::from_secs(u64::from(renew_secs))).await;
                    current = match current.as_ref() {
                        Some(prev) => renew_mapping(prev, edge_port, Duration::from_secs(3)).await,
                        None => map_ports(edge_port, Duration::from_secs(3)).await,
                    };
                    if apply_remapped {
                        if let Some(ref cb) = on_external_port {
                            cb(current.as_ref().map(|m| m.external_tcp_port).unwrap_or(0));
                        }
                    }
                    *nat_slot.lock().await = current.clone();
                }
            }));
        }
    }

    /// Attach a running WASM workload supervisor so live workload status/metrics are included
    /// in signed heartbeats, surfaced in `pipe bt status`, and reconciled on `workloads_etag` changes.
    pub fn attach_workloads(
        &mut self,
        status_fn: Arc<dyn Fn() -> Value + Send + Sync>,
        reports_fn: Arc<dyn Fn() -> Vec<Value> + Send + Sync>,
        on_etag_fn: Arc<dyn Fn(String) + Send + Sync>,
    ) {
        self.workloads_status_fn = Some(status_fn);
        self.workloads_reports_fn = Some(reports_fn);
        self.workloads_etag_fn = Some(on_etag_fn);
    }

    async fn collect_telemetry(
        &self,
        bt_active_swarms: u32,
        bt_complete_swarms: u32,
        bt_connected_peers: u32,
        edge_status: Option<Value>,
        advance_window: bool,
    ) -> NodeTelemetry {
        let bt_dht_nodes = match &self.dht {
            Some(d) => d.routing_table_size().await.min(u32::MAX as usize) as u32,
            None => 0,
        };
        let nat_opt = self.nat_mapping.lock().await.clone();
        let edge_nat_opt = self.edge_nat_mapping.lock().await.clone();
        let active_nat = nat_opt.or(edge_nat_opt);
        let nat_mapped = active_nat.is_some();
        let nat_protocol = active_nat.map(|m| match m.protocol {
            NatProtocol::UpnpIgd => "upnp".to_owned(),
            NatProtocol::NatPmp => "nat_pmp".to_owned(),
        });
        let ipv6_capable = self
            .node
            .as_ref()
            .map(|n| n.tcp_addr().is_ipv6())
            .unwrap_or_else(|| self.cfg.effective_bind_ip().is_ok_and(|ip| ip.is_ipv6()));
        let runtime = RuntimeTelemetryInput {
            ipv6_capable,
            nat_mapped,
            nat_protocol,
            bt_active_swarms,
            bt_complete_swarms,
            bt_connected_peers,
            bt_dht_nodes,
            bt_total_uploaded_bytes: self
                .node
                .as_ref()
                .map(|n| n.upload_bytes_total())
                .unwrap_or(0),
            bt_total_downloaded_bytes: self
                .node
                .as_ref()
                .map(|n| n.download_bytes_total())
                .unwrap_or(0),
            edge_status,
        };
        let telemetry = Arc::clone(&self.telemetry);
        let data_dir = self.cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut collector = telemetry.lock().unwrap_or_else(|e| e.into_inner());
            collector.collect(&data_dir, &runtime, advance_window)
        })
        .await
        .unwrap_or_default()
    }

    async fn pending_download_bytes(&self) -> u64 {
        let mut pending = 0u64;
        for (ih, arch) in &self.state.archives {
            if let Some(sw) = self.active_swarms.get(ih) {
                let st = sw.stats().await;
                pending =
                    pending.saturating_add(arch.total_bytes.saturating_sub(st.bytes_verified));
            }
        }
        pending
    }

    /// Add what each swarm uploaded since the previous sample to the persisted upload ledger.
    /// Runs before planning, so even the first reconcile after a restart plans with the
    /// evidence gathered before it (and with an incomplete window, nothing is evicted).
    async fn sample_upload_evidence(&mut self, now: chrono::DateTime<Utc>) {
        let max_gap = i64::try_from(self.cfg.poll_interval_secs.max(5))
            .unwrap_or(i64::MAX / 3)
            .saturating_mul(3)
            .max(UPLOAD_SAMPLE_MAX_GAP_SECS);
        self.state.upload_ledger.begin_sample(now, max_gap);
        let mut sampled = HashMap::with_capacity(self.active_swarms.len());
        for (ih, swarm) in &self.active_swarms {
            let id = swarm.instance_id();
            let total = swarm.stats().await.bytes_uploaded;
            let prev = match self.upload_sampled_by_ih.get(ih) {
                Some(&(prev_id, prev)) if prev_id == id && prev <= total => prev,
                _ => 0,
            };
            self.state.upload_ledger.record(ih, total - prev, now);
            sampled.insert(ih.clone(), (id, total));
        }
        self.upload_sampled_by_ih = sampled;
        let archives = &self.state.archives;
        self.state
            .upload_ledger
            .prune(now, |ih| archives.contains_key(ih));
    }

    /// Run one full catalog reconciliation + DHT refresh + heartbeat cycle.
    pub async fn reconcile_once(&mut self) -> Result<Value> {
        let mut adopted = Vec::new();
        let mut evicted = Vec::new();
        let mut marked_delisted = Vec::new();
        let mut state_dirty = false;
        self.sample_upload_evidence(Utc::now()).await;

        // Retry any archives whose prior explicit deletion (`prune` / delisted-evict / ghost
        // cleanup) failed transiently so they never remain stopped & consuming budget forever.
        let pending_deletes: Vec<String> = self.pending_delete_ihs.iter().cloned().collect();
        for ih in pending_deletes {
            if self.stop_requested {
                return Ok(json!({"stopping": true}));
            }
            let skip_delete = match self.state.archives.get(&ih) {
                None => true,
                Some(arch) => {
                    self.active_swarms.contains_key(&ih)
                        || (arch.pinned
                            && BtConfig::torrents_dir(&self.cfg.data_dir)
                                .join(format!("{ih}.torrent"))
                                .exists())
                }
            };
            if skip_delete {
                self.pending_delete_ihs.remove(&ih);
                continue;
            }
            if self.remove_archive_files(&ih).await.is_ok() {
                self.pending_delete_ihs.remove(&ih);
                state_dirty = true;
            }
        }

        // Retry any archives whose prior `restart_swarm` failed transiently so they never stay
        // permanently orphaned on disk.
        let due_restarts: Vec<(String, bool)> = {
            let now_inst = std::time::Instant::now();
            self.pending_restart_ihs
                .iter()
                .filter(|(_, (_, next_at))| *next_at <= now_inst)
                .map(|(ih, (rehash, _))| (ih.clone(), *rehash))
                .collect()
        };
        for (ih, rehash_all) in due_restarts {
            if self.stop_requested {
                return Ok(json!({"stopping": true}));
            }
            if !self.state.archives.get(&ih).is_some_and(serves_archive) {
                self.pending_restart_ihs.remove(&ih);
                continue;
            }
            if self.active_swarms.contains_key(&ih) {
                self.pending_restart_ihs.remove(&ih);
                continue;
            }
            match self.start_archive_swarm_with_rehash(&ih, rehash_all).await {
                Ok(true) => {
                    self.pending_restart_ihs.remove(&ih);
                    if rehash_all {
                        if let Some(arch) = self.state.archives.get_mut(&ih) {
                            arch.scrubbed_at = Some(Utc::now());
                            state_dirty = true;
                        }
                    }
                }
                Ok(false) => {
                    return Ok(json!({"stopping": true}));
                }
                Err(err) => {
                    self.pending_restart_ihs.insert(
                        ih.clone(),
                        (
                            rehash_all,
                            std::time::Instant::now() + Duration::from_secs(60),
                        ),
                    );
                    if self.verbose {
                        eprintln!(
                            "pipe bt seed: retrying swarm startup for {} failed: {err}",
                            self.archive_display_name(&ih)
                        );
                    }
                }
            }
        }

        if let Some(catalog_client) = self.catalog.clone() {
            let mirrors = effective_catalog_mirrors(
                &self.cfg.api_url,
                &self.cfg.catalog_mirrors,
                self.cfg.disable_default_mirrors,
            );
            let Some(listed) = self
                .serving_ipc(catalog_client.list_all_swarm_with_mirrors(None, &mirrors))
                .await
            else {
                return Ok(json!({"stopping": true}));
            };
            if self.stop_requested {
                return Ok(json!({"stopping": true}));
            }
            if let Ok((items, complete_catalog)) = listed {
                let headroom_opt = match measure_disk_headroom(&self.cfg.data_dir, &self.cfg) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        if self.verbose {
                            eprintln!(
                                "pipe bt seed: disk headroom check failed ({err}); skipping catalog adoption this tick"
                            );
                        }
                        None
                    }
                };
                if let Some(headroom) = headroom_opt {
                    let pending = self.pending_download_bytes().await;
                    let net_headroom =
                        i128::from(headroom.headroom_above_floor_bytes) - i128::from(pending);
                    // Reserve the automatic LRU edge cache + WASM workload quota inside the
                    // operator's single storage budget so BitTorrent + Edge + Workloads never exceed
                    // `storage_budget_bytes` even before workloads activate.
                    let mut bulk_cfg = self.cfg.clone();
                    bulk_cfg.storage_budget_bytes = self.effective_bulk_budget_bytes();
                    let now = Utc::now();
                    let plan = plan_reconciliation_with_signed_headroom(
                        &bulk_cfg,
                        &self.state.archives,
                        &items,
                        net_headroom,
                        now,
                        complete_catalog,
                        &self.unsliceable_ihs,
                        &self.state.local_swarm_evidence(now),
                    );

                    for ih in &plan.clear_delisted {
                        self.pending_delete_ihs.remove(ih);
                        if let Some(arch) = self.state.archives.get_mut(ih) {
                            if arch.delisted_remote {
                                arch.delisted_remote = false;
                                state_dirty = true;
                            }
                        }
                    }

                    for ih in plan.mark_delisted {
                        if let Some(arch) = self.state.archives.get_mut(&ih) {
                            if !arch.delisted_remote {
                                arch.delisted_remote = true;
                                state_dirty = true;
                            }
                            marked_delisted.push(ih);
                        }
                    }
                    // A delisted archive (a takedown, or a model made private) stops being served at
                    // once; its files stay until the operator prunes them, and serving resumes if it
                    // is listed again. `--sync-delistings` deletes the files instead (planned above).
                    for ih in &marked_delisted {
                        if self.active_swarms.contains_key(ih) {
                            self.stop_swarm(ih).await;
                            eprintln!(
                                "pipe bt seed: {} was removed from the Pipe catalog, so this node \
                                 stopped serving it; its files stay on disk until \
                                 `pipe bt prune --delisted`",
                                self.archive_display_name(ih)
                            );
                        }
                    }
                    for ih in &plan.clear_delisted {
                        if !self.active_swarms.contains_key(ih)
                            && self.state.archives.get(ih).is_some_and(serves_archive)
                        {
                            match self.start_archive_swarm(ih).await {
                                Ok(()) => eprintln!(
                                    "pipe bt seed: {} is listed in the Pipe catalog again; serving it",
                                    self.archive_display_name(ih)
                                ),
                                Err(err) => {
                                    self.pending_restart_ihs.insert(
                                        ih.clone(),
                                        (
                                            false,
                                            std::time::Instant::now() + Duration::from_secs(30),
                                        ),
                                    );
                                    eprintln!(
                                        "pipe bt seed: could not resume serving {}: {err}",
                                        self.archive_display_name(ih)
                                    );
                                }
                            }
                        }
                    }

                    // Execute delisting-sync evictions immediately; hold each rebalancing victim set
                    // strictly paired to its specific replacement so a forged/failing replacement
                    // can NEVER trigger eviction of unrelated healthy models.
                    let delisted_set: HashSet<String> =
                        plan.delisted_evict.iter().cloned().collect();
                    let mut rebalance_victims_by_replacement: HashMap<String, Vec<String>> =
                        plan.rebalance_replacements.into_iter().collect();
                    for ih in plan.evict {
                        if delisted_set.contains(&ih) {
                            if self.remove_archive_files(&ih).await.is_ok() {
                                self.pending_delete_ihs.remove(&ih);
                                evicted.push(ih);
                                state_dirty = true;
                            } else {
                                self.pending_delete_ihs.insert(ih);
                            }
                        }
                    }
                    if state_dirty {
                        if let Err(err) = self.state.save(&self.cfg.data_dir) {
                            if self.verbose {
                                eprintln!("pipe bt seed: warning: saving state failed: {err}");
                            }
                        } else {
                            self.last_state_saved_at = std::time::Instant::now();
                            state_dirty = false;
                        }
                    }

                    let by_ih: HashMap<String, SwarmCatalogEntry> = items
                        .into_iter()
                        .map(|e| (e.infohash_v2.clone(), e))
                        .collect();
                    let witness_keys = self.cfg.witness_keys.clone();
                    let data_dir_for_fetch = self.cfg.data_dir.clone();
                    let allow_unsafe_for_fetch = self.cfg.allow_unsafe_formats;
                    let Some(trusted) =
                        self.serving_ipc(catalog_client.resolve_trusted_witness_keys(
                            &witness_keys,
                            Some(&data_dir_for_fetch),
                        ))
                        .await
                    else {
                        if state_dirty {
                            let _ = self.state.save(&self.cfg.data_dir);
                        }
                        return Ok(json!({"stopping": true}));
                    };

                    // Cap adoptions per reconcile tick so slow mirrors cannot starve daemon IPC,
                    // signals, or heartbeats across dozens of sequential fetches.
                    const MAX_ADOPTIONS_PER_TICK: usize = 8;
                    let mut verified_adoptions = Vec::new();
                    for ih in plan.adopt.into_iter().take(MAX_ADOPTIONS_PER_TICK) {
                        if self.stop_requested {
                            break;
                        }
                        if let Some(entry) = by_ih.get(&ih) {
                            let fetch_fut = fetch_and_verify_catalog_entry_static(
                                &catalog_client,
                                entry,
                                false,
                                false,
                                &trusted,
                                &data_dir_for_fetch,
                                allow_unsafe_for_fetch,
                            );
                            let Some(fetch_res) = self.serving_ipc(fetch_fut).await else {
                                break;
                            };
                            match fetch_res {
                                Ok(verified) => verified_adoptions.push((ih, verified, None)),
                                Err(err) if self.verbose => {
                                    eprintln!("skipping adoption of {}: {err}", entry.torrent_name);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    if self.stop_requested {
                        if state_dirty {
                            let _ = self.state.save(&self.cfg.data_dir);
                        }
                        return Ok(json!({"stopping": true}));
                    }

                    let mut evicted_rebalance_set: HashSet<String> = HashSet::new();
                    for (ih, verified, slice_cap) in verified_adoptions {
                        let paired_victims: Vec<String> = rebalance_victims_by_replacement
                            .remove(&ih)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|v| !evicted_rebalance_set.contains(v))
                            .collect();
                        // When rebalancing, pre-check that the verified replacement fits with the
                        // victim credit and evict victims FIRST so real disk space is freed before
                        // allocating the new archive (preventing 2x peak disk usage / ENOSPC).
                        if !paired_victims.is_empty() && !self.state.archives.contains_key(&ih) {
                            let rebalance_credit: u64 = paired_victims
                                .iter()
                                .filter_map(|v| self.state.archives.get(v))
                                .map(|a| a.total_bytes)
                                .sum();
                            let current_committed: u64 =
                                self.state.archives.values().map(|a| a.total_bytes).sum();
                            let budget_rem = self
                                .effective_bulk_budget_bytes()
                                .saturating_sub(current_committed.saturating_sub(rebalance_credit));
                            let fits_disk = measure_disk_headroom(&self.cfg.data_dir, &self.cfg)
                                .ok()
                                .map(|hr| {
                                    (hr.headroom_above_floor_bytes, verified.meta.total_bytes)
                                });
                            let pending_now = self.pending_download_bytes().await;
                            let can_fit = verified.meta.total_bytes <= budget_rem
                                && fits_disk.is_some_and(|(hr_free, need)| {
                                    i128::from(need)
                                        <= i128::from(hr_free) + i128::from(rebalance_credit)
                                            - i128::from(pending_now)
                                });
                            if !can_fit {
                                if self.verbose {
                                    eprintln!(
                                        "skipping rebalance install of {ih}: verified size ({} B) exceeds budget/headroom even after eviction",
                                        verified.meta.total_bytes
                                    );
                                }
                                continue;
                            }
                            let mut removed_any_victim = false;
                            let mut all_victims_removed = true;
                            for victim in paired_victims {
                                if !evicted_rebalance_set.contains(&victim) {
                                    match self.remove_archive_files(&victim).await {
                                        Ok(()) => {
                                            evicted_rebalance_set.insert(victim.clone());
                                            self.state.note_rebalance_eviction(
                                                &victim,
                                                Utc::now(),
                                                rebalance_hold_secs(&self.cfg),
                                            );
                                            evicted.push(victim);
                                            removed_any_victim = true;
                                            state_dirty = true;
                                        }
                                        Err(err) => {
                                            // `remove_archive_files` already stopped `victim`'s
                                            // swarm before attempting disk deletion; since we are
                                            // aborting this rebalance swap, queue a full rehash
                                            // restart so the victim does not stay permanently dead.
                                            self.pending_restart_ihs.insert(
                                                victim.clone(),
                                                (
                                                    true,
                                                    std::time::Instant::now()
                                                        + Duration::from_secs(30),
                                                ),
                                            );
                                            if self.verbose {
                                                eprintln!(
                                                    "pipe bt seed: aborting rebalance for {ih}; could not remove victim {victim}: {err}"
                                                );
                                            }
                                            all_victims_removed = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            if removed_any_victim {
                                if let Err(err) = self.state.save(&self.cfg.data_dir) {
                                    if self.verbose {
                                        eprintln!(
                                            "pipe bt seed: warning: saving state after rebalance eviction failed: {err}"
                                        );
                                    }
                                } else {
                                    self.last_state_saved_at = std::time::Instant::now();
                                    state_dirty = false;
                                }
                            }
                            if !all_victims_removed {
                                continue;
                            }
                        }
                        match self
                            .install_verified_catalog_entry(verified, false, slice_cap, 0)
                            .await
                        {
                            Ok(()) => {
                                self.unsliceable_ihs.remove(&ih);
                                adopted.push(ih);
                                state_dirty = true;
                            }
                            Err(err) if self.verbose => {
                                eprintln!("skipping install of {ih}: {err}");
                            }
                            Err(_) => {}
                        }
                    }

                    for (ih, slice_cap) in
                        plan.adopt_slices.into_iter().take(MAX_ADOPTIONS_PER_TICK)
                    {
                        if self.stop_requested {
                            break;
                        }
                        if let Some(entry) = by_ih.get(&ih) {
                            let fetch_fut = fetch_and_verify_catalog_entry_static(
                                &catalog_client,
                                entry,
                                false,
                                false,
                                &trusted,
                                &data_dir_for_fetch,
                                allow_unsafe_for_fetch,
                            );
                            let Some(fetch_res) = self.serving_ipc(fetch_fut).await else {
                                break;
                            };
                            let res = match fetch_res {
                                Ok(verified) => {
                                    self.install_verified_catalog_entry(
                                        verified,
                                        false,
                                        Some(slice_cap),
                                        0,
                                    )
                                    .await
                                }
                                Err(e) => Err(e),
                            };
                            match res {
                                Ok(()) => {
                                    self.unsliceable_ihs.remove(&ih);
                                    adopted.push(ih);
                                    state_dirty = true;
                                }
                                Err(BtError::Budget(msg)) => {
                                    // Only record the failed `slice_cap` when no file in the
                                    // archive fit `slice_cap` (NOT on transient disk-headroom
                                    // races) so growing budget or freeing disk retries cleanly.
                                    if msg.starts_with("no file slice of ")
                                        && (self.unsliceable_ihs.contains_key(&ih)
                                            || self.unsliceable_ihs.len() < 1024)
                                    {
                                        let slot = self.unsliceable_ihs.entry(ih).or_insert(0);
                                        *slot = (*slot).max(slice_cap);
                                    }
                                    if self.verbose {
                                        eprintln!(
                                            "skipping un-sliceable {}: {msg}",
                                            entry.torrent_name
                                        );
                                    }
                                }
                                Err(err) if self.verbose => {
                                    eprintln!(
                                        "skipping slice adoption of {}: {err}",
                                        entry.torrent_name
                                    );
                                }
                                Err(_) => {}
                            }
                        }
                    }

                    if self.stop_requested {
                        if state_dirty {
                            let _ = self.state.save(&self.cfg.data_dir);
                        }
                        return Ok(json!({"stopping": true}));
                    }
                }
            }
        }

        // Persist state.json only when mutated OR every 5 minutes to checkpoint `upload_ledger`
        // without hammering SSDs or aborting heartbeats/DHT/scrubs on disk-full errors.
        if state_dirty || self.last_state_saved_at.elapsed() >= Duration::from_secs(300) {
            match self.state.save(&self.cfg.data_dir) {
                Ok(()) => {
                    self.last_state_saved_at = std::time::Instant::now();
                }
                Err(err) if self.verbose => {
                    eprintln!("pipe bt seed: warning: could not persist state.json: {err}");
                }
                Err(_) => {}
            }
        }

        if self.stop_requested {
            return Ok(json!({"stopping": true}));
        }
        let stage_dir_sweep = self.cfg.data_dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
            sweep_stale_cross_seed_staging(&stage_dir_sweep);
        })
        .await;

        // Send signed heartbeat BEFORE periodic DHT/tracker refreshes so slow/firewalled DHT
        // lookups can never stall heartbeats past Lattice's 15-minute active TTL.
        let heartbeat_due = self
            .last_heartbeat_sent
            .is_none_or(|at| at.elapsed() >= self.heartbeat_spacing);
        if let (Some(catalog_client), true) = (self.catalog.clone(), heartbeat_due) {
            self.last_heartbeat_sent = Some(std::time::Instant::now());
            let mut reports = Vec::new();
            let mut used_bytes = 0u64;
            let mut complete_swarms = 0u32;
            let mut connected_peers = 0u32;
            // Uploads are reported as the change since the last heartbeat the control plane
            // ACCEPTED: the new totals become the baseline only once this one is accepted, so a
            // refused or failed heartbeat carries its uploads into the next one instead of
            // losing them. (The control plane bounds a report by the time since the previous
            // accepted heartbeat.)
            // BEP-27: never report private torrent infohashes, verified bytes, or peer counts
            // to the public Lattice control plane.
            let public_ihs: Vec<&String> = self
                .active_swarms
                .iter()
                .filter(|(_, sw)| !sw.meta().is_private)
                .map(|(ih, _)| ih)
                .collect();
            let mut uploaded_now: Vec<(String, u64, u64)> = Vec::with_capacity(public_ihs.len());
            // An archive left out of this turn keeps its upload baseline, so its uploads go
            // into the heartbeat that next reports it.
            let this_turn = heartbeat_report_turn(
                public_ihs.iter().copied(),
                MAX_HEARTBEAT_REPORTS,
                &mut self.heartbeat_report_offset,
            );
            if this_turn.len() < public_ihs.len() && !self.told_heartbeat_report_turns {
                self.told_heartbeat_report_turns = true;
                eprintln!(
                    "pipe bt seed: this node serves {} archives, more than the {} one heartbeat \
                     can report, so its heartbeats report them in turns",
                    public_ihs.len(),
                    MAX_HEARTBEAT_REPORTS
                );
            }
            for (ih, swarm) in &self.active_swarms {
                if swarm.meta().is_private {
                    continue;
                }
                let st = swarm.stats().await;
                used_bytes = used_bytes.saturating_add(st.bytes_verified);
                connected_peers = connected_peers
                    .saturating_add(st.connected_peers.min(u32::MAX as usize) as u32);
                // Only report `complete: true` when ALL pieces of the full archive are verified
                // (prevents partial/slice seeders from misreporting full-seeder status).
                let full_complete = st.complete && st.have_pieces == st.total_pieces;
                if full_complete {
                    complete_swarms = complete_swarms.saturating_add(1);
                }
                if !this_turn.contains(ih) {
                    continue;
                }
                let swarm_id = swarm.instance_id();
                let prev = self
                    .last_uploaded_by_ih
                    .get(ih)
                    .and_then(|&(prev_id, total)| (prev_id == swarm_id).then_some(total))
                    .unwrap_or(0);
                let delta = st.bytes_uploaded.saturating_sub(prev);
                uploaded_now.push((ih.clone(), swarm_id, st.bytes_uploaded));
                reports.push(HeartbeatSwarmReport {
                    infohash_v2: ih.clone(),
                    complete: full_complete,
                    bytes_verified: st.bytes_verified,
                    bytes_uploaded_delta: delta,
                });
            }
            let effective_bind_ip = self.cfg.effective_bind_ip().ok();
            let prefer_ipv4 = self
                .node
                .as_ref()
                .map(|n| n.tcp_addr().is_ipv4())
                .unwrap_or_else(|| effective_bind_ip.is_none_or(|ip| ip.is_ipv4()));
            let apply_remapped_edge =
                effective_bind_ip.is_none_or(|ip| ip.is_ipv4()) && prefer_ipv4;
            let listen_port = self.node.as_ref().map(|n| n.advertised_port()).unwrap_or(0);
            let advertised_edge_port = if self.edge_port != 0 && apply_remapped_edge {
                self.edge_nat_mapping
                    .lock()
                    .await
                    .as_ref()
                    .map(|m| m.external_tcp_port)
                    .filter(|&p| p != 0)
                    .unwrap_or(self.edge_port)
            } else {
                self.edge_port
            };
            let edge_snap = self.edge_status_fn.as_ref().map(|f| f());
            let telemetry_snap = self
                .collect_telemetry(
                    public_ihs.len().min(u32::MAX as usize) as u32,
                    complete_swarms,
                    connected_peers,
                    edge_snap,
                    true,
                )
                .await;
            let workload_reports = self
                .workloads_reports_fn
                .as_ref()
                .map(|f| f())
                .unwrap_or_default();
            if self.stop_requested {
                return Ok(json!({"stopping": true}));
            }
            let node_key = self.node_key.clone();
            let region = self.cfg.region.clone();
            let Some(reply) = self
                .serving_ipc(catalog_client.send_heartbeat_with_telemetry_and_workloads(
                    &node_key,
                    &region,
                    self.cfg.storage_budget_bytes,
                    used_bytes,
                    self.cfg.max_upload_bps,
                    listen_port,
                    advertised_edge_port,
                    self.cfg.linked_account.clone(),
                    reports,
                    Some(telemetry_snap),
                    workload_reports,
                    prefer_ipv4,
                ))
                .await
            else {
                return Ok(json!({"stopping": true}));
            };
            if self.stop_requested {
                return Ok(json!({"stopping": true}));
            }
            match reply {
                Ok(reply) => {
                    self.heartbeat_failures_in_row = 0;
                    // A `Retry-After` paces the next attempt, not every one after it.
                    self.heartbeat_spacing = Duration::ZERO;
                    for (ih, swarm_id, total) in uploaded_now {
                        // Only archives still served by this exact swarm instance retain the baseline.
                        if self
                            .active_swarms
                            .get(&ih)
                            .is_some_and(|s| s.instance_id() == swarm_id)
                        {
                            self.last_uploaded_by_ih.insert(ih, (swarm_id, total));
                        }
                    }
                    if self.last_heartbeat_error.take().is_some() {
                        eprintln!("pipe bt seed: heartbeats are accepted again");
                    }
                    if let (Some(etag), Some(on_etag)) =
                        (reply.workloads_etag, self.workloads_etag_fn.as_ref())
                    {
                        on_etag(etag);
                    }
                    self.note_seeder_challenge(reply.seeder_challenge).await;
                }
                Err(err) => {
                    if let BtError::HeartbeatRejected {
                        retry_after_secs: Some(secs),
                        ..
                    } = &err
                    {
                        self.heartbeat_spacing = self
                            .heartbeat_spacing
                            .max(Duration::from_secs(*secs).min(MAX_HEARTBEAT_SPACING));
                    }
                    // One failure is usually a blip (a restart inside the server's cooldown, a
                    // busy shared IP): tell the operator once it repeats, and again whenever the
                    // reason changes.
                    self.heartbeat_failures_in_row =
                        self.heartbeat_failures_in_row.saturating_add(1);
                    let msg = err.to_string();
                    if self.heartbeat_failures_in_row >= 2
                        && self.last_heartbeat_error.as_deref() != Some(msg.as_str())
                    {
                        eprintln!(
                            "pipe bt seed: heartbeat failed: {msg} (the node keeps seeding; \
                             it is not listed or verified until heartbeats are accepted)"
                        );
                        self.last_heartbeat_error = Some(msg);
                    }
                }
            }
        }

        if self.stop_requested {
            return Ok(json!({"stopping": true}));
        }
        // Bounded round-robin BEP-5 DHT + tracker + keyless BEP-44 refresh runs AFTER the
        // heartbeat so slow/firewalled DHT lookups never delay heartbeats past Lattice's 15m TTL.
        self.refresh_swarms_and_bep44().await;
        if self.stop_requested {
            return Ok(json!({"stopping": true}));
        }
        // NAT-to-NAT WebRTC rebalance fallback: for up to 2 incomplete public swarms with zero
        // direct BitTorrent peers, pull verified pieces via `pipe-bt-v1` WebRTC hole-punching.
        self.webrtc_rebalance_pulls
            .retain(|ih, handle| !handle.is_finished() && self.active_swarms.contains_key(ih));
        if self.cfg.enable_webrtc && !self.cfg.standalone && self.webrtc_rebalance_pulls.len() < 2 {
            if let Some(shut_tx) = self.webrtc_shutdown_tx.as_ref() {
                let mut candidates: Vec<(String, Arc<Swarm>)> = self
                    .active_swarms
                    .iter()
                    .filter(|(ih, sw)| {
                        !sw.meta().is_private
                            && sw.meta().infohash_v2.is_some()
                            && !self.webrtc_rebalance_pulls.contains_key(*ih)
                    })
                    .map(|(ih, sw)| (ih.clone(), sw.clone()))
                    .collect();
                candidates.sort_by(|a, b| a.0.cmp(&b.0));
                for (ih, sw) in candidates {
                    if self.webrtc_rebalance_pulls.len() >= 2 {
                        break;
                    }
                    let st = sw.stats().await;
                    if !st.complete && st.connected_peers == 0 {
                        let api_url = self.cfg.api_url.clone();
                        let allow_loopback = self.allow_insecure_loopback_webseed;
                        let shut_rx = shut_tx.subscribe();
                        let handle = tokio::spawn(async move {
                            // Give direct BitTorrent TCP/uTP/LPD peers a brief head start first.
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                                _ = async {
                                    let mut rx = shut_rx.clone();
                                    let _ = rx.changed().await;
                                } => return,
                            }
                            let st_after = sw.stats().await;
                            if !st_after.complete && st_after.connected_peers == 0 {
                                let _ = crate::webrtc::pull_swarm_via_webrtc(
                                    &api_url,
                                    sw,
                                    allow_loopback,
                                    shut_rx,
                                )
                                .await;
                            }
                        });
                        self.webrtc_rebalance_pulls.insert(ih, handle);
                    }
                }
            }
        }
        self.finish_scrub().await;
        self.start_due_scrub().await;

        Ok(json!({
            "adopted": adopted,
            "evicted": evicted,
            "marked_delisted": marked_delisted,
            "active_swarms": self.active_swarms.len(),
        }))
    }

    /// Run the foreground daemon loop with local IPC (`Unix socket` / `Windows named pipe`)
    /// until `SIGINT`, `SIGTERM`, or `pipe bt stop`.
    pub async fn run_forever(mut self) -> Result<()> {
        let (ipc_tx, ipc_rx) = mpsc::channel(64);
        self.ipc_rx = Some(ipc_rx);
        let (term_tx, mut term_rx_main) = tokio::sync::watch::channel(false);
        self.term_rx = Some(term_rx_main.clone());
        let term_task = tokio::spawn(async move {
            wait_termination_signal().await;
            let _ = term_tx.send(true);
        });
        let ipc_server = match crate::ipc::IpcServer::bind(&self.cfg.data_dir, ipc_tx).await {
            Ok(srv) => srv,
            Err(e) => {
                term_task.abort();
                self.shutdown().await;
                return Err(e);
            }
        };

        if self.verbose {
            let tcp_disp = self
                .node
                .as_ref()
                .map(|n| n.tcp_addr().to_string())
                .unwrap_or_else(|| "disabled".into());
            let udp_disp = self
                .node
                .as_ref()
                .map(|n| n.udp_addr().to_string())
                .unwrap_or_else(|| "disabled".into());
            eprintln!(
                "pipe bt seed listening tcp={tcp_disp} udp={udp_disp} ipc={} budget={} standalone={}",
                crate::ipc::ipc_endpoint_display(&self.cfg.data_dir),
                crate::config::format_bytes(self.cfg.storage_budget_bytes),
                self.cfg.standalone
            );
        }

        if let Err(err) = self.reconcile_once().await {
            if self.verbose {
                eprintln!("pipe bt seed: initial reconcile failed: {err}");
            }
        }
        if self.stop_requested || *term_rx_main.borrow() {
            term_task.abort();
            self.ipc_rx = None;
            ipc_server.shutdown_after_replies().await;
            self.shutdown().await;
            return Ok(());
        }
        let poll_dur = Duration::from_secs(self.cfg.poll_interval_secs.max(5));
        let mut poll_tick =
            tokio::time::interval_at(tokio::time::Instant::now() + poll_dur, poll_dur);
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let scrub_done = Arc::clone(&self.scrub_done);

        'serve: loop {
            if self.stop_requested || *term_rx_main.borrow() {
                break;
            }
            // Requests that arrived while a reconciliation waited on the network.
            while let Some(cmd) = self.deferred_ipc.pop_front() {
                if cmd.respond.is_closed() {
                    // Client already timed out or disconnected; never silently execute stale
                    // mutating commands (Pin/Unpin/Prune) after reporting timeout to the CLI.
                    continue;
                }
                if self.stop_requested || *term_rx_main.borrow() {
                    let _ = cmd.respond.send(crate::ipc::IpcResponse::Err {
                        message: "daemon is shutting down".into(),
                    });
                    break 'serve;
                }
                let should_stop = matches!(cmd.request, crate::ipc::IpcRequest::Stop);
                let resp = self.handle_ipc_request(cmd.request).await;
                let _ = cmd.respond.send(resp);
                if should_stop || self.stop_requested || *term_rx_main.borrow() {
                    break 'serve;
                }
            }
            let Some(ipc_rx) = self.ipc_rx.as_mut() else {
                break;
            };
            tokio::select! {
                _ = wait_term_watch(&mut term_rx_main) => {
                    if self.verbose {
                        eprintln!("pipe bt seed shutting down (signal)");
                    }
                    break;
                }
                _ = poll_tick.tick() => {
                    if let Err(err) = self.reconcile_once().await {
                        if self.verbose {
                            eprintln!("pipe bt seed: reconcile tick failed: {err}");
                        }
                    }
                }
                _ = scrub_done.notified() => {
                    self.finish_scrub().await;
                    self.start_due_scrub().await;
                }
                maybe_cmd = ipc_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    if cmd.respond.is_closed() {
                        continue;
                    }
                    let should_stop = matches!(cmd.request, crate::ipc::IpcRequest::Stop);
                    let resp = self.handle_ipc_request(cmd.request).await;
                    let _ = cmd.respond.send(resp);
                    if should_stop {
                        break;
                    }
                }
            }
        }

        while let Some(cmd) = self.deferred_ipc.pop_front() {
            let _ = cmd.respond.send(crate::ipc::IpcResponse::Err {
                message: "daemon is shutting down".into(),
            });
        }
        term_task.abort();
        // Commands still queued get "daemon closed before replying" instead of silence.
        self.ipc_rx = None;
        ipc_server.shutdown_after_replies().await;
        self.shutdown().await;
        Ok(())
    }

    /// Await `fut`, network I/O inside a reconciliation, while still answering `status` and
    /// taking `scrub` and `stop`, so a slow or unreachable control plane (each request may take
    /// its whole timeout) does not make the node look hung. Returns `None` immediately (cancelling
    /// `fut`) when `stop` or a termination signal arrives.
    async fn serving_ipc<F: std::future::Future>(&mut self, fut: F) -> Option<F::Output> {
        if self.stop_requested {
            return None;
        }
        tokio::pin!(fut);
        loop {
            if self.stop_requested {
                return None;
            }
            let mut term_opt = self.term_rx.clone();
            if term_opt.as_ref().is_some_and(|rx| *rx.borrow()) {
                self.stop_requested = true;
                return None;
            }
            let Some(rx) = self.ipc_rx.as_mut() else {
                return Some(fut.await);
            };
            tokio::select! {
                out = &mut fut => return Some(out),
                _ = async {
                    match term_opt.as_mut() {
                        Some(trx) => wait_term_watch(trx).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    self.stop_requested = true;
                    return None;
                }
                maybe_cmd = rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        self.ipc_rx = None;
                        continue;
                    };
                    if cmd.respond.is_closed() {
                        continue;
                    }
                    match cmd.request {
                        crate::ipc::IpcRequest::Status => {
                            let resp = match self.status_json().await {
                                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                                Err(e) => crate::ipc::IpcResponse::Err {
                                    message: e.to_string(),
                                },
                            };
                            let _ = cmd.respond.send(resp);
                        }
                        crate::ipc::IpcRequest::Scrub { id } => {
                            let resp = match self.request_scrub(id.as_deref()).await {
                                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                                Err(e) => crate::ipc::IpcResponse::Err {
                                    message: e.to_string(),
                                },
                            };
                            let _ = cmd.respond.send(resp);
                        }
                        crate::ipc::IpcRequest::Stop => {
                            self.stop_requested = true;
                            let _ = cmd.respond.send(crate::ipc::IpcResponse::Ok {
                                data: json!({"stopping": true}),
                            });
                            return None;
                        }
                        _ => self.deferred_ipc.push_back(cmd),
                    }
                }
            }
        }
    }

    pub async fn handle_ipc_request(
        &mut self,
        req: crate::ipc::IpcRequest,
    ) -> crate::ipc::IpcResponse {
        match req {
            crate::ipc::IpcRequest::Status => match self.status_json().await {
                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                Err(e) => crate::ipc::IpcResponse::Err {
                    message: e.to_string(),
                },
            },
            crate::ipc::IpcRequest::Pin { target } => match self.pin_target(&target).await {
                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                Err(e) => crate::ipc::IpcResponse::Err {
                    message: e.to_string(),
                },
            },
            crate::ipc::IpcRequest::ImportCrossSeed {
                infohash_v2,
                staging_dir,
                torrent_path,
                namespace,
                name,
                tag,
            } => match self
                .import_cross_seed(
                    &infohash_v2,
                    &staging_dir,
                    &torrent_path,
                    namespace.as_deref(),
                    name.as_deref(),
                    tag.as_deref(),
                )
                .await
            {
                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                Err(e) => crate::ipc::IpcResponse::Err {
                    message: e.to_string(),
                },
            },
            crate::ipc::IpcRequest::Scrub { id } => match self.request_scrub(id.as_deref()).await {
                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                Err(e) => crate::ipc::IpcResponse::Err {
                    message: e.to_string(),
                },
            },
            crate::ipc::IpcRequest::Unpin { id } => match self.unpin(&id).await {
                Ok(data) => crate::ipc::IpcResponse::Ok { data },
                Err(e) => crate::ipc::IpcResponse::Err {
                    message: e.to_string(),
                },
            },
            crate::ipc::IpcRequest::Prune { delisted_only } => {
                match self.prune(delisted_only).await {
                    Ok(data) => crate::ipc::IpcResponse::Ok { data },
                    Err(e) => crate::ipc::IpcResponse::Err {
                        message: e.to_string(),
                    },
                }
            }
            crate::ipc::IpcRequest::Stop => crate::ipc::IpcResponse::Ok {
                data: json!({"stopping": true}),
            },
        }
    }

    pub async fn status_json(&self) -> Result<Value> {
        let headroom = measure_disk_headroom(&self.cfg.data_dir, &self.cfg)?;
        let mut swarms_json = Vec::new();
        let mut used_bytes = 0u64;
        let mut public_active_swarms = 0u32;
        let mut complete_swarms = 0u32;
        let mut connected_peers = 0u32;
        for (ih, arch) in &self.state.archives {
            used_bytes = used_bytes.saturating_add(arch.total_bytes);
            let is_private = arch.is_private
                || self
                    .active_swarms
                    .get(ih)
                    .is_some_and(|sw| sw.meta().is_private);
            let live = match self.active_swarms.get(ih) {
                Some(sw) => {
                    let st = sw.stats().await;
                    if !is_private {
                        public_active_swarms = public_active_swarms.saturating_add(1);
                        if st.complete && st.have_pieces == st.total_pieces {
                            complete_swarms = complete_swarms.saturating_add(1);
                        }
                        connected_peers = connected_peers
                            .saturating_add(st.connected_peers.min(u32::MAX as usize) as u32);
                    }
                    json!({
                        "complete": st.complete,
                        "have_pieces": st.have_pieces,
                        "total_pieces": st.total_pieces,
                        "bytes_verified": st.bytes_verified,
                        "connected_peers": st.connected_peers,
                        "bytes_uploaded": st.bytes_uploaded,
                        "bytes_downloaded": st.bytes_downloaded,
                    })
                }
                None => json!({"active": false}),
            };
            swarms_json.push(json!({
                "infohash_v2": ih,
                "torrent_name": arch.torrent_name,
                "model": format!("{}/{}@{}", arch.namespace, arch.name, arch.tag),
                "total_bytes": arch.total_bytes,
                "pinned": arch.pinned,
                "private": is_private,
                "delisted_remote": arch.delisted_remote,
                "full": arch.slice_files.is_empty(),
                "slice_files": arch.slice_files,
                "scrubbed_at": arch.scrubbed_at,
                "live": live,
            }));
        }
        let nat_info = self.nat_mapping.lock().await.as_ref().map(|m| {
            json!({
                "protocol": format!("{:?}", m.protocol),
                "external_ip": m.external_ip.map(|ip| ip.to_string()),
                "external_tcp_port": m.external_tcp_port,
                "external_udp_port": m.external_udp_port,
            })
        });
        let node_pq_pubkey_sha256 =
            pipe_pq::mldsa::mldsa65_pubkey_sha256(&pipe_pq::mldsa::derive_mldsa_seed(
                pipe_pq::mldsa::PIPE_NODE_MLDSA_DOMAIN,
                &self.node_key.to_bytes(),
            ))
            .ok();
        let edge_snap = self.edge_status_fn.as_ref().map(|f| f());
        let telemetry_snap = self
            .collect_telemetry(
                public_active_swarms,
                complete_swarms,
                connected_peers,
                edge_snap.clone(),
                false,
            )
            .await;
        Ok(json!({
            "running": true,
            "node_pubkey": hex::encode(self.node_key.verifying_key().to_bytes()),
            "node_pq_pubkey_sha256": node_pq_pubkey_sha256,
            "linked_account": self.cfg.linked_account,
            "standalone": self.cfg.standalone,
            "enable_p2p": self.cfg.enable_p2p,
            "watch_dir": self.cfg.watch_dir,
            "nat_mapping": nat_info,
            "tcp_addr": self.node.as_ref().map(|n| n.tcp_addr().to_string()).unwrap_or_else(|| "disabled".into()),
            "udp_addr": self.node.as_ref().map(|n| n.udp_addr().to_string()).unwrap_or_else(|| "disabled".into()),
            "dht_routing_nodes": telemetry_snap.bt_dht_nodes,
            "storage_budget_bytes": self.cfg.storage_budget_bytes,
            "committed_bytes": used_bytes,
            "disk_available_bytes": headroom.volume_available_bytes,
            "disk_free_floor_bytes": headroom.required_free_floor_bytes,
            "max_upload_bps": self.cfg.max_upload_bps,
            "max_download_bps": self.cfg.max_download_bps,
            "total_uploaded_bytes": self.node.as_ref().map(|n| n.upload_bytes_total()).unwrap_or(0),
            "total_downloaded_bytes": self.node.as_ref().map(|n| n.download_bytes_total()).unwrap_or(0),
            "edge": edge_snap,
            "workloads": self.workloads_status_fn.as_ref().map(|f| f()),
            "telemetry": telemetry_snap,
            "scrub": self.scrub_status_json(),
            "swarms": swarms_json,
        }))
    }

    /// Discover peers for a magnet or serverless BEP-44 pointer across BOTH BEP-52 hybrid wire
    /// infohashes (`infohash_v1` and truncated `infohash_v2[..20]`) on Mainline DHT and trackers,
    /// bootstrapping from configured DHT nodes if the routing table is cold.
    async fn discover_peers_for_pin_magnet_static(
        magnet: MagnetLink,
        node: Arc<SwarmNode>,
        dht: Arc<DhtNode>,
        dht_bootstrap_override: Option<Vec<SocketAddr>>,
        allow_private: bool,
    ) -> Vec<SocketAddr> {
        let fut = async move {
            let hashes = magnet.all_wire_infohashes();
            if dht.routing_table_size().await == 0 {
                match &dht_bootstrap_override {
                    Some(addrs) if !addrs.is_empty() => {
                        let _ = dht.bootstrap(addrs).await;
                    }
                    Some(_) => {}
                    None => {
                        let _ = dht.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
                    }
                }
            }
            let dht_fut = futures_util::future::join_all(hashes.iter().copied().map(|wh| {
                let d = dht.clone();
                async move { d.get_peers(wh).await }
            }));
            let tracker_fut = async {
                let mut tracker_peers = Vec::new();
                if !magnet.trackers.is_empty() {
                    pipe_pq::tls::install_default();
                    let mut http_builder = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .no_proxy()
                        .connect_timeout(Duration::from_secs(4))
                        .timeout(Duration::from_secs(4));
                    http_builder = if allow_private {
                        http_builder
                            .dns_resolver(Arc::new(crate::webseed::LoopbackOrPublicDnsResolver))
                    } else {
                        http_builder.dns_resolver(Arc::new(crate::webseed::PublicDnsResolver))
                    };
                    if let Ok(http) = http_builder.build() {
                        let udp_mux = node.udp_mux();
                        let advertised_port = node.advertised_port();
                        let mut futs = Vec::new();
                        for &wh in &hashes {
                            let req = crate::tracker::AnnounceRequest {
                                info_hash: wh,
                                peer_id: node.peer_id(),
                                port: advertised_port,
                                uploaded: 0,
                                downloaded: 0,
                                left: 1,
                                event: TrackerEvent::Started,
                            };
                            for tr in &magnet.trackers {
                                let req_c = req.clone();
                                let http_c = http.clone();
                                let mux_c = udp_mux.clone();
                                let tr_s = tr.clone();
                                futs.push(async move {
                                    crate::tracker::announce_with_options(
                                        &tr_s,
                                        &req_c,
                                        Some(&mux_c),
                                        &http_c,
                                        Duration::from_secs(4),
                                        allow_private,
                                    )
                                    .await
                                });
                            }
                        }
                        for resp in futures_util::future::join_all(futs)
                            .await
                            .into_iter()
                            .flatten()
                        {
                            for addr in resp.peers {
                                if !tracker_peers.contains(&addr) {
                                    tracker_peers.push(addr);
                                }
                            }
                        }
                    }
                }
                tracker_peers
            };
            let (dht_lists, tracker_peers) = tokio::join!(dht_fut, tracker_fut);
            let mut peers = Vec::new();
            for list in dht_lists {
                for addr in list {
                    if !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
            }
            for addr in tracker_peers {
                if !peers.contains(&addr) {
                    peers.push(addr);
                }
            }
            if peers.is_empty() {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let retry_lists =
                    futures_util::future::join_all(hashes.iter().copied().map(|wh| {
                        let d = dht.clone();
                        async move { d.get_peers(wh).await }
                    }))
                    .await;
                for list in retry_lists {
                    for addr in list {
                        if !peers.contains(&addr) {
                            peers.push(addr);
                        }
                    }
                }
            }
            peers
        };
        tokio::time::timeout(Duration::from_secs(15), fut)
            .await
            .unwrap_or_default()
    }

    /// Pin a local `.torrent`, `magnet:`, `infohash_v2`, or `namespace/name[@tag]` model.
    pub async fn pin_target(&mut self, target: &str) -> Result<Value> {
        // 1. Existing managed archive by infohash or `namespace/name`
        if let Some(existing_key) = self.find_managed_key(target) {
            let existing_arch = self.state.archives.get(&existing_key).cloned();
            if !self.cfg.standalone
                && (existing_arch.as_ref().is_some_and(|a| a.is_private)
                    || self
                        .active_swarms
                        .get(&existing_key)
                        .is_some_and(|s| s.meta().is_private))
            {
                return Err(BtError::Other(
                    "refusing to pin BEP-27 private torrent in a public seeder daemon (use --standalone)".into(),
                ));
            }
            if existing_arch
                .as_ref()
                .is_some_and(|a| a.slice_files.is_empty())
            {
                if !self.cfg.standalone && !self.active_swarms.contains_key(&existing_key) {
                    let tpath = BtConfig::torrents_dir(&self.cfg.data_dir)
                        .join(format!("{existing_key}.torrent"));
                    let is_priv = tokio::task::spawn_blocking(move || -> bool {
                        crate::storage::read_regular_file_bounded_nofollow(
                            &tpath,
                            crate::catalog::MAX_TORRENT_BODY_BYTES,
                            "persisted torrent",
                        )
                        .ok()
                        .and_then(|bytes| parse_torrent(&bytes).ok())
                        .is_some_and(|m| m.is_private)
                    })
                    .await
                    .unwrap_or(false);
                    if is_priv {
                        if let Some(arch) = self.state.archives.get_mut(&existing_key) {
                            arch.is_private = true;
                        }
                        let _ = self.state.save(&self.cfg.data_dir);
                        return Err(BtError::Other(
                            "refusing to pin BEP-27 private torrent in a public seeder daemon (use --standalone)".into(),
                        ));
                    }
                }
                self.pending_delete_ihs.remove(&existing_key);
                if let Some(arch) = self.state.archives.get_mut(&existing_key) {
                    arch.pinned = true;
                }
                self.state.save(&self.cfg.data_dir)?;
                if !self.active_swarms.contains_key(&existing_key)
                    && self
                        .state
                        .archives
                        .get(&existing_key)
                        .is_some_and(serves_archive)
                    && self.start_archive_swarm(&existing_key).await.is_err()
                {
                    self.pending_restart_ihs.insert(
                        existing_key.clone(),
                        (false, std::time::Instant::now() + Duration::from_secs(30)),
                    );
                }
                return Ok(json!({"pinned": true, "infohash_v2": existing_key}));
            }
            if let Some(arch) = existing_arch {
                // Upgrade partial-slice managed archive to full seeding by reloading its
                // persisted `<ih>.torrent` with `slice_files = Vec::new()` and `pinned = true`.
                let tpath = BtConfig::torrents_dir(&self.cfg.data_dir)
                    .join(format!("{existing_key}.torrent"));
                let reload_res = tokio::task::spawn_blocking(move || -> Result<_> {
                    let bytes = crate::storage::read_regular_file_bounded_nofollow(
                        &tpath,
                        crate::catalog::MAX_TORRENT_BODY_BYTES,
                        "persisted torrent",
                    )?;
                    let meta = parse_torrent(&bytes)?;
                    Ok((bytes, meta))
                })
                .await
                .map_err(|e| BtError::Other(format!("torrent reload task failed: {e}")))?;
                match reload_res {
                    Ok((torrent_bytes, meta)) => {
                        self.install_and_start_torrent(
                            &existing_key,
                            &torrent_bytes,
                            meta,
                            &arch.namespace,
                            &arch.name,
                            &arch.tag,
                            true,
                            arch.bep44_record,
                            Vec::new(),
                            0,
                        )
                        .await?;
                        return Ok(json!({
                            "pinned": true,
                            "upgraded_from_slice": true,
                            "infohash_v2": existing_key,
                        }));
                    }
                    Err(e) if parse_model_ref(target).is_none() => return Err(e),
                    Err(_) => {}
                }
            }
        }

        // 2. Local `.torrent` file path (reject symlinks, non-regular files, and >16 MiB inputs)
        let path = Path::new(target);
        if let Ok(md) = tokio::fs::symlink_metadata(path).await {
            if md.file_type().is_symlink() || !md.is_file() {
                return Err(BtError::InvalidPath(format!(
                    "refusing symlinked or non-regular local torrent path '{}'",
                    path.display()
                )));
            }
            let path_buf = path.to_path_buf();
            let (torrent_bytes, meta) = tokio::task::spawn_blocking(move || -> Result<_> {
                let bytes = crate::storage::read_regular_file_bounded_nofollow(
                    &path_buf,
                    crate::catalog::MAX_TORRENT_BODY_BYTES,
                    "torrent",
                )?;
                let meta = parse_torrent(&bytes)?;
                Ok((bytes, meta))
            })
            .await
            .map_err(|e| BtError::Other(format!("torrent parse task failed: {e}")))??;
            if meta.is_private && !self.cfg.standalone {
                return Err(BtError::Other(
                    "refusing to pin BEP-27 private torrent in a public seeder daemon (use --standalone)".into(),
                ));
            }
            let ih = meta
                .infohash_v2_hex()
                .or_else(|| meta.infohash_v1_hex())
                .ok_or_else(|| BtError::InvalidTorrent("torrent has no infohash".into()))?;
            let existing = self.state.archives.get(&ih).cloned();
            if existing.as_ref().is_some_and(|a| a.slice_files.is_empty())
                && self.active_swarms.contains_key(&ih)
            {
                self.pending_delete_ihs.remove(&ih);
                if let Some(arch) = self.state.archives.get_mut(&ih) {
                    arch.pinned = true;
                }
                self.state.save(&self.cfg.data_dir)?;
                return Ok(json!({"pinned": true, "infohash_v2": ih}));
            }
            let (ns, nm, tg, bep44) = match existing {
                Some(arch) => (arch.namespace, arch.name, arch.tag, arch.bep44_record),
                None => (
                    "local".to_owned(),
                    meta.name.clone(),
                    "pinned".to_owned(),
                    None,
                ),
            };
            self.install_and_start_torrent(
                &ih,
                &torrent_bytes,
                meta,
                &ns,
                &nm,
                &tg,
                true,
                bep44,
                Vec::new(),
                0,
            )
            .await?;
            return Ok(json!({"pinned": true, "infohash_v2": ih}));
        }

        // 3. Magnet URI (standalone / zero API)
        if target.starts_with("magnet:?") {
            let (node, dht) = match (self.node.clone(), self.dht.clone()) {
                (Some(n), Some(d)) => (n, d),
                _ => {
                    return Err(BtError::Other(
                        "cannot pin magnet URI when P2P engine is disabled (--no-p2p)".into(),
                    ))
                }
            };
            let magnet = MagnetLink::parse(target)?;
            let boot_override = self.dht_bootstrap_override.clone();
            let allow_private = self.allow_insecure_loopback_webseed;
            let Some(peers) = self
                .serving_ipc(Self::discover_peers_for_pin_magnet_static(
                    magnet.clone(),
                    node.clone(),
                    dht.clone(),
                    boot_override,
                    allow_private,
                ))
                .await
            else {
                return Err(BtError::Other("daemon stopping".into()));
            };
            let peer_encryption = self.cfg.peer_encryption;
            let magnet_for_meta = magnet.clone();
            let peers_for_meta = peers.clone();
            let node_for_meta = node.clone();
            let Some(meta_res) = self
                .serving_ipc(async move {
                    node_for_meta
                        .fetch_magnet_metadata_with_policy(
                            &magnet_for_meta,
                            &peers_for_meta,
                            Duration::from_secs(10),
                            peer_encryption,
                            &std::collections::HashSet::new(),
                        )
                        .await
                })
                .await
            else {
                return Err(BtError::Other("daemon stopping".into()));
            };
            let meta = meta_res?;
            if meta.is_private && !self.cfg.standalone {
                return Err(BtError::Other(
                    "refusing to pin BEP-27 private torrent in a public seeder daemon (use --standalone)".into(),
                ));
            }
            let ih = meta
                .infohash_v2_hex()
                .or_else(|| meta.infohash_v1_hex())
                .ok_or_else(|| BtError::InvalidTorrent("magnet metadata has no infohash".into()))?;
            let existing = self.state.archives.get(&ih).cloned();
            if existing.as_ref().is_some_and(|a| a.slice_files.is_empty())
                && self.active_swarms.contains_key(&ih)
            {
                self.pending_delete_ihs.remove(&ih);
                if let Some(arch) = self.state.archives.get_mut(&ih) {
                    arch.pinned = true;
                }
                self.state.save(&self.cfg.data_dir)?;
                if let Some(sw) = self.active_swarms.get(&ih) {
                    sw.add_peers(peers).await;
                }
                return Ok(json!({"pinned": true, "infohash_v2": ih}));
            }
            // Persist verbatim `raw_info` + piece layers + trackers + webseeds so restart resumes offline
            let synthetic = build_synthetic_torrent(
                &meta.raw_info,
                &meta.trackers,
                &meta.webseeds,
                &meta.piece_layers,
            );
            let (ns, nm, tg, bep44) = match existing {
                Some(arch) => (arch.namespace, arch.name, arch.tag, arch.bep44_record),
                None => (
                    "magnet".to_owned(),
                    meta.name.clone(),
                    "pinned".to_owned(),
                    None,
                ),
            };
            self.install_and_start_torrent(
                &ih,
                &synthetic,
                meta,
                &ns,
                &nm,
                &tg,
                true,
                bep44,
                Vec::new(),
                0,
            )
            .await?;
            if let Some(sw) = self.active_swarms.get(&ih) {
                sw.add_peers(peers).await;
            }
            return Ok(json!({"pinned": true, "infohash_v2": ih}));
        }

        // 4. Pipe API catalog resolution (`namespace/name[@tag]`) + BEP-44 DHT fallback
        if let Some((ns, name, tag)) = parse_model_ref(target) {
            let trusted = if let Some(catalog) = self.catalog.clone() {
                let witness_keys = self.cfg.witness_keys.clone();
                let data_dir = self.cfg.data_dir.clone();
                let Some(t) = self
                    .serving_ipc(async move {
                        catalog
                            .resolve_trusted_witness_keys(&witness_keys, Some(&data_dir))
                            .await
                    })
                    .await
                else {
                    return Err(BtError::Other("daemon stopping".into()));
                };
                t
            } else {
                TrustedWitnessKeySet::resolve_explicit_or_cached(
                    &self.cfg.witness_keys,
                    Some(&self.cfg.data_dir),
                    &self.cfg.api_url,
                )
            };
            if let Some(catalog) = self.catalog.clone() {
                let mirrors = effective_catalog_mirrors(
                    &self.cfg.api_url,
                    &self.cfg.catalog_mirrors,
                    self.cfg.disable_default_mirrors,
                );
                let catalog_res = catalog.clone();
                let ns_c = ns.clone();
                let name_c = name.clone();
                let tag_c = tag.clone();
                let Some(resolve_out) = self
                    .serving_ipc(async move {
                        catalog_res
                            .resolve_model_with_mirrors(&ns_c, &name_c, tag_c.as_deref(), &mirrors)
                            .await
                    })
                    .await
                else {
                    return Err(BtError::Other("daemon stopping".into()));
                };
                if let Ok(Some(entry)) = resolve_out {
                    let floating = is_floating_tag_ref(tag.as_deref());
                    let entry_c = entry.clone();
                    let trusted_c = trusted.clone();
                    let data_dir = self.cfg.data_dir.clone();
                    let allow_unsafe = self.cfg.allow_unsafe_formats;
                    let Some(fetch_res) = self
                        .serving_ipc(async move {
                            fetch_and_verify_catalog_entry_static(
                                &catalog,
                                &entry_c,
                                true,
                                floating,
                                &trusted_c,
                                &data_dir,
                                allow_unsafe,
                            )
                            .await
                        })
                        .await
                    else {
                        return Err(BtError::Other("daemon stopping".into()));
                    };
                    let verified = fetch_res?;
                    self.install_verified_catalog_entry(verified, true, None, 0)
                        .await?;
                    self.state.save(&self.cfg.data_dir)?;
                    return Ok(json!({
                        "pinned": true,
                        "infohash_v2": entry.infohash_v2,
                        "model": entry.canonical_model_ref(),
                    }));
                }
            }
            // Serverless BEP-44 DHT fallback for pinning when Pipe API is unreachable
            if let (Some(node), Some(dht)) = (self.node.clone(), self.dht.clone()) {
                let tag_str = tag.clone().unwrap_or_else(|| "latest".into());
                let require_pq = if allow_dht_ed25519_fallback() {
                    trusted.requires_strict_pq()
                } else {
                    trusted.requires_pq()
                };
                let dht_c = dht.clone();
                let ns_c = ns.clone();
                let name_c = name.clone();
                let tag_c = tag.clone();
                let ed25519_pks = trusted.ed25519_pubkeys.clone();
                let data_dir = self.cfg.data_dir.clone();
                let Some(resolved_bep44_res) = self
                    .serving_ipc(async move {
                        resolve_bep44_with_hf_fallback(
                            &dht_c,
                            &ns_c,
                            &name_c,
                            tag_c.as_deref(),
                            &ed25519_pks,
                            require_pq,
                            &data_dir,
                        )
                        .await
                    })
                    .await
                else {
                    return Err(BtError::Other("daemon stopping".into()));
                };
                let resolved_bep44 = resolved_bep44_res?;
                if let Some((ptr, env, _)) = resolved_bep44 {
                    let default_trackers: Vec<String> = crate::manifest::DEFAULT_PIPE_TRACKERS
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect();
                    let magnet = MagnetLink {
                        infohash_v2: Some(ptr.infohash_v2),
                        infohash_v1: Some(ptr.infohash_v1),
                        display_name: Some(format!("{ns}/{name}@{tag_str}")),
                        trackers: default_trackers.clone(),
                        webseeds: Vec::new(),
                    };
                    let boot_override = self.dht_bootstrap_override.clone();
                    let allow_private = self.allow_insecure_loopback_webseed;
                    let Some(peers) = self
                        .serving_ipc(Self::discover_peers_for_pin_magnet_static(
                            magnet.clone(),
                            node.clone(),
                            dht.clone(),
                            boot_override,
                            allow_private,
                        ))
                        .await
                    else {
                        return Err(BtError::Other("daemon stopping".into()));
                    };
                    let peer_encryption = self.cfg.peer_encryption;
                    let magnet_for_meta = magnet.clone();
                    let peers_for_meta = peers.clone();
                    let node_for_meta = node.clone();
                    let Some(meta_res) = self
                        .serving_ipc(async move {
                            node_for_meta
                                .fetch_magnet_metadata_with_policy(
                                    &magnet_for_meta,
                                    &peers_for_meta,
                                    Duration::from_secs(10),
                                    peer_encryption,
                                    &std::collections::HashSet::new(),
                                )
                                .await
                        })
                        .await
                    else {
                        return Err(BtError::Other("daemon stopping".into()));
                    };
                    let meta = meta_res?;
                    if meta.is_private && !self.cfg.standalone {
                        return Err(BtError::Other(
                            "refusing to pin BEP-27 private torrent in a public seeder daemon (use --standalone)".into(),
                        ));
                    }
                    let ih = hex::encode(ptr.infohash_v2);
                    if self
                        .state
                        .archives
                        .get(&ih)
                        .is_some_and(|a| a.slice_files.is_empty())
                        && self.active_swarms.contains_key(&ih)
                    {
                        self.pending_delete_ihs.remove(&ih);
                        if let Some(arch) = self.state.archives.get_mut(&ih) {
                            arch.pinned = true;
                        }
                        self.state.save(&self.cfg.data_dir)?;
                        if let Some(sw) = self.active_swarms.get(&ih) {
                            sw.add_peers(peers).await;
                        }
                        return Ok(json!({
                            "pinned": true,
                            "infohash_v2": ih,
                            "resolved_via": "bep44_dht",
                        }));
                    }
                    let synthetic = build_synthetic_torrent(
                        &meta.raw_info,
                        &default_trackers,
                        &meta.webseeds,
                        &meta.piece_layers,
                    );
                    self.install_and_start_torrent(
                        &ih,
                        &synthetic,
                        meta,
                        &ns,
                        &name,
                        &tag_str,
                        true,
                        Some(env),
                        Vec::new(),
                        0,
                    )
                    .await?;
                    if let Some(sw) = self.active_swarms.get(&ih) {
                        sw.add_peers(peers).await;
                    }
                    return Ok(json!({
                        "pinned": true,
                        "infohash_v2": ih,
                        "resolved_via": "bep44_dht",
                    }));
                }
            }
        }

        Err(BtError::Other(format!(
            "could not resolve '{target}' to a local .torrent, magnet URI, managed swarm, or catalog/DHT model"
        )))
    }

    /// Atomically import a verified cross-seed staging directory into the live daemon:
    /// shuts down and drains any existing active swarm for `infohash_v2` BEFORE swapping staged
    /// hardlinked weights into `weight_dir` (with `.prev` rollback safety) so active `O_RDWR`
    /// piece writes can NEVER corrupt hardlinked user model caches, while preserving verified
    /// manifest metadata and any existing BEP-44 record.
    pub async fn import_cross_seed(
        &mut self,
        infohash_v2: &str,
        staging_dir: &str,
        torrent_path: &str,
        namespace: Option<&str>,
        name: Option<&str>,
        tag: Option<&str>,
    ) -> Result<Value> {
        let ih = infohash_v2.trim().to_ascii_lowercase();
        if ih.len() != 64 || !ih.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BtError::InvalidPath(
                "invalid cross-seed infohash_v2".into(),
            ));
        }
        let expected_stage_base = self.cfg.data_dir.join("cross-seed-staging");
        if fs::symlink_metadata(&expected_stage_base).is_ok_and(|md| md.file_type().is_symlink()) {
            return Err(BtError::InvalidPath(
                "refusing symlinked cross-seed staging base directory".into(),
            ));
        }
        let canon_stage_base = fs::canonicalize(&expected_stage_base).map_err(|e| {
            BtError::InvalidPath(format!("cross-seed staging base missing for {ih}: {e}"))
        })?;
        if fs::symlink_metadata(staging_dir).is_ok_and(|md| md.file_type().is_symlink())
            || fs::symlink_metadata(torrent_path).is_ok_and(|md| md.file_type().is_symlink())
        {
            return Err(BtError::InvalidPath(
                "refusing symlinked cross-seed staging path".into(),
            ));
        }
        let canon_weights = fs::canonicalize(staging_dir)
            .map_err(|e| BtError::InvalidPath(format!("cross-seed staged weights missing: {e}")))?;
        let canon_torrent = fs::canonicalize(torrent_path)
            .map_err(|e| BtError::InvalidPath(format!("cross-seed staged torrent missing: {e}")))?;
        let Some(canon_stage_root) = canon_weights.parent().map(Path::to_path_buf) else {
            return Err(BtError::InvalidPath(
                "cross-seed staging path has no parent directory".into(),
            ));
        };
        let valid_stage_name = canon_stage_root
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|dir_name| {
                dir_name == ih
                    || dir_name
                        .strip_prefix(&format!("{ih}-"))
                        .is_some_and(|suffix| !suffix.is_empty())
            });
        if canon_stage_root.parent() != Some(canon_stage_base.as_path())
            || !valid_stage_name
            || canon_weights == canon_stage_root
            || canon_weights != canon_stage_root.join("weights")
            || canon_torrent != canon_stage_root.join(format!("{ih}.torrent"))
            || !canon_weights.is_dir()
            || !canon_torrent.is_file()
        {
            return Err(BtError::InvalidPath(
                "cross-seed staging paths do not match expected staging layout".into(),
            ));
        }
        let torrent_bg = canon_torrent.clone();
        let (torrent_bytes, meta) = tokio::task::spawn_blocking(move || -> Result<_> {
            let bytes = crate::storage::read_regular_file_bounded_nofollow(
                &torrent_bg,
                crate::catalog::MAX_TORRENT_BODY_BYTES,
                "staged cross-seed torrent",
            )?;
            let meta = parse_torrent(&bytes)?;
            Ok((bytes, meta))
        })
        .await
        .map_err(|e| BtError::Other(format!("cross-seed torrent parse failed: {e}")))??;
        if meta.infohash_v2_hex().as_deref() != Some(ih.as_str()) {
            return Err(BtError::Integrity(
                "staged cross-seed torrent infohash mismatch".into(),
            ));
        }
        if meta.is_private {
            return Err(BtError::Other(
                "refusing to import private (BEP-27) torrent into seeder daemon".into(),
            ));
        }
        let safety = SafetyAudit::inspect(meta.files.iter().map(|f| f.path.as_str()));
        if !safety.status.is_safe() && !self.cfg.allow_unsafe_formats {
            return Err(BtError::Other(format!(
                "refusing to import '{}': {} can run code when loaded ({}); enable allow_unsafe_formats on the seeder daemon if you trust this archive",
                meta.name,
                safety.flagged_files.join(", "),
                safety.status.as_str()
            )));
        }

        // Cancel and await any running background scrub on `ih` and stop/drain its active swarm
        // BEFORE mutating `weight_dir` (prevents open-handle rename/delete failures on Windows).
        self.cancel_and_drain_scrub_for(&ih).await;
        let had_active_swarm = if let Some(old_swarm) = self.active_swarms.remove(&ih) {
            if let Some(node) = &self.node {
                node.remove_torrent(&old_swarm.wire_infohash()).await;
            }
            old_swarm.shutdown_and_drain(Duration::from_secs(5)).await;
            true
        } else {
            false
        };

        let target_wdir = BtConfig::archive_weight_dir(&self.cfg.data_dir, &ih, &meta.name);
        let swap_src = canon_weights.clone();
        let swap_dst = target_wdir.clone();
        let stage_cleanup = canon_stage_root.clone();
        // Swap staged weights into place while retaining any previous directory as `backup_dst`
        // until `install_and_start_torrent` succeeds so a failure there can roll back cleanly.
        let swap_res = tokio::task::spawn_blocking(move || -> Result<Option<PathBuf>> {
            let parent = swap_dst.parent().ok_or_else(|| {
                BtError::InvalidPath("cross-seed destination weight dir has no parent".into())
            })?;
            fs::create_dir_all(parent)?;
            crate::storage::evict_read_fd_cache_prefix(&swap_dst);
            let backup_dst = match fs::symlink_metadata(&swap_dst) {
                Ok(md) => {
                    if md.file_type().is_symlink() {
                        return Err(BtError::InvalidPath(format!(
                            "refusing symlinked destination weight dir {}",
                            swap_dst.display()
                        )));
                    }
                    let dst_name = swap_dst
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("weights");
                    let prev_path = parent.join(format!(
                        ".{dst_name}.prev-{}-{:016x}",
                        std::process::id(),
                        rand::random::<u64>()
                    ));
                    fs::rename(&swap_dst, &prev_path)?;
                    Some(prev_path)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            if let Err(rename_err) = fs::rename(&swap_src, &swap_dst) {
                if let Some(ref prev_path) = backup_dst {
                    let _ = fs::rename(prev_path, &swap_dst);
                }
                return Err(rename_err.into());
            }
            crate::storage::evict_read_fd_cache_prefix(&swap_dst);
            Ok(backup_dst)
        })
        .await
        .map_err(|e| BtError::Other(format!("cross-seed swap task failed: {e}")))
        .and_then(|r| r);

        let backup_dst = match swap_res {
            Ok(b) => b,
            Err(swap_err) => {
                // Restore the previously active swarm from disk so a failed staging swap
                // never leaves `state.archives` orphaned without a running swarm.
                if had_active_swarm && self.start_archive_swarm(&ih).await.is_err() {
                    self.pending_restart_ihs.insert(
                        ih.clone(),
                        (false, std::time::Instant::now() + Duration::from_secs(30)),
                    );
                }
                return Err(swap_err);
            }
        };

        let existing_arch = self.state.archives.get(&ih).cloned();
        let prev_tpath = BtConfig::torrents_dir(&self.cfg.data_dir).join(format!("{ih}.torrent"));
        let prev_tpath_bg = prev_tpath.clone();
        let prev_torrent_bytes: Option<Vec<u8>> = tokio::task::spawn_blocking(move || {
            crate::storage::read_regular_file_bounded_nofollow(
                &prev_tpath_bg,
                crate::catalog::MAX_TORRENT_BODY_BYTES,
                "previous archive torrent",
            )
            .ok()
        })
        .await
        .ok()
        .flatten();
        let preserved_bep44 = existing_arch.as_ref().and_then(|a| a.bep44_record.clone());
        let sanitize_meta = |opt: Option<&str>| -> Option<String> {
            opt.map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
                .map(str::to_owned)
        };
        let eff_ns = sanitize_meta(namespace)
            .or_else(|| {
                existing_arch
                    .as_ref()
                    .map(|a| a.namespace.clone())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "local".to_owned());
        let eff_name = sanitize_meta(name)
            .or_else(|| {
                existing_arch
                    .as_ref()
                    .map(|a| a.name.clone())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| meta.name.clone());
        let eff_tag = sanitize_meta(tag)
            .or_else(|| {
                existing_arch
                    .as_ref()
                    .map(|a| a.tag.clone())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "cross-seed".to_owned());
        self.pending_delete_ihs.remove(&ih);
        if let Err(install_err) = self
            .install_and_start_torrent(
                &ih,
                &torrent_bytes,
                meta,
                &eff_ns,
                &eff_name,
                &eff_tag,
                true,
                preserved_bep44,
                Vec::new(),
                0,
            )
            .await
        {
            // Ensure no newly started swarm still holds handles to `target_wdir` before rollback.
            if let Some(swarm) = self.active_swarms.remove(&ih) {
                if let Some(node) = &self.node {
                    node.remove_torrent(&swarm.wire_infohash()).await;
                }
                swarm.shutdown_and_drain(Duration::from_secs(5)).await;
            }
            match existing_arch {
                Some(prev) => {
                    self.state.archives.insert(ih.clone(), prev);
                }
                None => {
                    self.state.archives.remove(&ih);
                }
            }
            // Restore prior `<ih>.torrent` (or delete newly written one) and roll back swapped
            // weights from `backup_dst` before restarting the previous swarm directly.
            let rollback_dst = target_wdir.clone();
            let rollback_backup = backup_dst;
            let rollback_tpath = prev_tpath;
            let rollback_tbytes = prev_torrent_bytes;
            let _ = tokio::task::spawn_blocking(move || {
                match rollback_tbytes {
                    Some(bytes) => {
                        let _ = write_private_file(&rollback_tpath, &bytes);
                    }
                    None => {
                        let _ = fs::remove_file(&rollback_tpath);
                    }
                }
                crate::storage::evict_read_fd_cache_prefix(&rollback_dst);
                let _ = fs::remove_dir_all(&rollback_dst);
                if let Some(prev_path) = rollback_backup {
                    let _ = fs::rename(&prev_path, &rollback_dst);
                }
            })
            .await;
            if had_active_swarm && self.start_archive_swarm(&ih).await.is_err() {
                self.pending_restart_ihs.insert(
                    ih.clone(),
                    (false, std::time::Instant::now() + Duration::from_secs(30)),
                );
            }
            return Err(install_err);
        }
        // Only delete backup & staging dir once the new swarm is installed and running.
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(prev_path) = backup_dst {
                let _ = fs::remove_dir_all(&prev_path);
            }
            let _ = fs::remove_dir_all(&stage_cleanup);
        })
        .await;
        Ok(json!({"imported": true, "pinned": true, "infohash_v2": ih}))
    }

    pub async fn unpin(&mut self, id: &str) -> Result<Value> {
        let key = self
            .find_managed_key(id)
            .ok_or_else(|| BtError::Other(format!("archive '{id}' is not managed by this node")))?;
        if let Some(arch) = self.state.archives.get_mut(&key) {
            arch.pinned = false;
        }
        self.state.save(&self.cfg.data_dir)?;
        if self.active_swarms.contains_key(&key)
            && !self.state.archives.get(&key).is_some_and(serves_archive)
        {
            self.stop_swarm(&key).await;
        }
        Ok(json!({"unpinned": true, "infohash_v2": key}))
    }

    pub async fn prune(&mut self, delisted_only: bool) -> Result<Value> {
        let targets: Vec<String> = self
            .state
            .archives
            .iter()
            .filter(|(_, a)| !a.pinned && (!delisted_only || a.delisted_remote))
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed = Vec::new();
        for ih in targets {
            if self.remove_archive_files(&ih).await.is_ok() {
                self.pending_delete_ihs.remove(&ih);
                removed.push(ih);
            } else {
                self.pending_delete_ihs.insert(ih);
            }
        }
        self.state.save(&self.cfg.data_dir)?;
        Ok(json!({"pruned": removed}))
    }

    fn effective_bulk_budget_bytes(&self) -> u64 {
        let edge_reserved = self.cfg.effective_edge_cache_bytes();
        // Reserve the workload supervisor's configured disk budget whenever workloads are enabled
        // (matching `WorkloadSupervisorOptions::max_disk_bytes`) so BitTorrent does not consume
        // 80% of the storage budget before workloads activate and push total usage to 125%.
        let workload_reserved = if !self.cfg.standalone && self.cfg.enable_workloads {
            self.cfg.effective_workload_disk_bytes()
        } else {
            0
        };
        self.cfg
            .storage_budget_bytes
            .saturating_sub(edge_reserved)
            .saturating_sub(workload_reserved)
    }

    async fn install_verified_catalog_entry(
        &mut self,
        verified: VerifiedCatalogAdoption,
        pinned: bool,
        max_slice_bytes: Option<u64>,
        rebalance_credit_bytes: u64,
    ) -> Result<()> {
        let slice_files = if let Some(cap) = max_slice_bytes {
            let file_sizes: Vec<(String, u64)> = verified
                .meta
                .files
                .iter()
                .map(|f| (f.path.clone(), f.length))
                .collect();
            let node_pk = hex::encode(self.node_key.verifying_key().to_bytes());
            let (chosen, chosen_bytes) =
                select_deterministic_slice(&node_pk, &verified.infohash_v2, &file_sizes, cap);
            if chosen.is_empty() || chosen_bytes == 0 {
                return Err(BtError::Budget(format!(
                    "no file slice of {} fits remaining budget {}",
                    verified.meta.name, cap
                )));
            }
            chosen
        } else {
            Vec::new()
        };

        self.install_and_start_torrent(
            &verified.infohash_v2,
            &verified.torrent_bytes,
            verified.meta,
            &verified.manifest.namespace,
            &verified.manifest.name,
            &verified.manifest.tag,
            pinned,
            verified.bep44_record,
            slice_files,
            rebalance_credit_bytes,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_and_start_torrent(
        &mut self,
        ih_key: &str,
        torrent_bytes: &[u8],
        meta: TorrentMeta,
        namespace: &str,
        name: &str,
        tag: &str,
        pinned: bool,
        bep44_record: Option<crate::manifest::Bep44Envelope>,
        slice_files: Vec<String>,
        rebalance_credit_bytes: u64,
    ) -> Result<()> {
        if meta.is_private && !self.cfg.standalone {
            return Err(BtError::Other(
                "refusing to install BEP-27 private torrent in a public seeder daemon (use --standalone)".into(),
            ));
        }
        let committed_bytes = if slice_files.is_empty() {
            meta.total_bytes
        } else {
            meta.files
                .iter()
                .filter(|f| slice_files.contains(&f.path))
                .map(|f| f.length)
                .sum()
        };

        // Re-verify real committed bytes against bulk storage budget (after reserving Edge CDN
        // & active WASM workload space) and disk headroom for non-pinned auto-adoptions.
        if !pinned && !self.state.archives.contains_key(ih_key) {
            let current_committed: u64 = self.state.archives.values().map(|a| a.total_bytes).sum();
            let effective_committed = current_committed.saturating_sub(rebalance_credit_bytes);
            let budget_rem = self
                .effective_bulk_budget_bytes()
                .saturating_sub(effective_committed);
            let headroom = measure_disk_headroom(&self.cfg.data_dir, &self.cfg)?;
            let pending = self.pending_download_bytes().await;
            let net_disk_rem = i128::from(headroom.headroom_above_floor_bytes)
                + i128::from(rebalance_credit_bytes)
                - i128::from(pending);
            if committed_bytes > budget_rem || i128::from(committed_bytes) > net_disk_rem {
                return Err(BtError::Budget(format!(
                    "verified archive size ({committed_bytes} B) exceeds remaining budget ({budget_rem} B) or disk headroom ({net_disk_rem} B)"
                )));
            }
        }

        let torrent_file =
            BtConfig::torrents_dir(&self.cfg.data_dir).join(format!("{ih_key}.torrent"));
        let torrent_bytes_owned = torrent_bytes.to_vec();
        let watch_dir_opt = if !meta.is_private
            && slice_files.is_empty()
            && crate::pack::valid_torrent_name(&meta.name)
        {
            self.cfg.watch_dir.clone()
        } else {
            None
        };
        let meta_name_for_fs = meta.name.clone();
        let scoped_weight_dir = self.resolve_weight_dir(ih_key, &meta.name);
        let weight_dir_opt = self.node.as_ref().map(|_| scoped_weight_dir.clone());
        tokio::task::spawn_blocking(move || -> Result<()> {
            write_private_file(&torrent_file, &torrent_bytes_owned)?;
            // Watch-dir handoff (e.g. qBittorrent / Transmission / aria2c) with symlink + atomic write checks
            if let Some(watch_dir) = watch_dir_opt {
                if fs::symlink_metadata(&watch_dir).is_ok_and(|md| md.file_type().is_symlink()) {
                    return Err(BtError::InvalidPath(format!(
                        "refusing symlinked --watch-dir {}",
                        watch_dir.display()
                    )));
                }
                fs::create_dir_all(&watch_dir)?;
                let drop_path = watch_dir.join(format!("{meta_name_for_fs}.pipe.torrent"));
                if fs::symlink_metadata(&drop_path).is_err() {
                    write_private_file(&drop_path, &torrent_bytes_owned)?;
                }
            }
            if let Some(weight_dir) = weight_dir_opt {
                fs::create_dir_all(&weight_dir)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| BtError::Other(format!("torrent persist task failed: {e}")))??;

        if let Some(node) = self.node.clone() {
            // Cancel any active scrub and drain any superseded swarm for `ih_key` before opening
            // new `TorrentStorage` so duplicate installs never leak zombie WebSeed/peer/scrub
            // tasks, leave stale upload baselines, or race on `weight_dir`.
            self.cancel_and_drain_scrub_for(ih_key).await;
            let had_old_swarm = if let Some(old_swarm) = self.active_swarms.remove(ih_key) {
                node.remove_torrent(&old_swarm.wire_infohash()).await;
                old_swarm.shutdown_and_drain(Duration::from_secs(5)).await;
                self.last_uploaded_by_ih.remove(ih_key);
                true
            } else {
                false
            };
            let weight_dir = scoped_weight_dir;

            let swarm = match node
                .add_torrent(
                    meta.clone(),
                    &weight_dir,
                    &slice_files,
                    SwarmConfig {
                        allow_webseed: true,
                        allow_insecure_loopback_webseed: self.allow_insecure_loopback_webseed,
                        peer_encryption: self.cfg.peer_encryption,
                        ..SwarmConfig::default()
                    },
                )
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    if had_old_swarm || self.state.archives.contains_key(ih_key) {
                        self.pending_restart_ihs.insert(
                            ih_key.to_owned(),
                            (false, std::time::Instant::now() + Duration::from_secs(30)),
                        );
                    }
                    return Err(err);
                }
            };

            self.active_swarms.insert(ih_key.to_owned(), swarm.clone());
            tokio::spawn(async move {
                let _ = swarm.announce_trackers(TrackerEvent::Started).await;
            });
        }

        let prev_arch = self.state.archives.get(ih_key).cloned();
        self.state.archives.insert(
            ih_key.to_owned(),
            ManagedArchive {
                infohash_v2: ih_key.to_owned(),
                infohash_v1: meta.infohash_v1_hex().unwrap_or_default(),
                torrent_name: meta.name.clone(),
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                tag: tag.to_owned(),
                total_bytes: committed_bytes,
                pinned,
                is_private: meta.is_private,
                delisted_remote: false,
                adopted_at: Utc::now(),
                bep44_record,
                slice_files,
                scrubbed_at: None,
            },
        );
        if let Err(save_err) = self.state.save(&self.cfg.data_dir) {
            if let Some(swarm) = self.active_swarms.remove(ih_key) {
                if let Some(node) = &self.node {
                    node.remove_torrent(&swarm.wire_infohash()).await;
                }
                swarm.shutdown_and_drain(Duration::from_secs(5)).await;
            }
            match prev_arch {
                Some(old) => {
                    self.state.archives.insert(ih_key.to_owned(), old);
                    self.pending_restart_ihs.insert(
                        ih_key.to_owned(),
                        (false, std::time::Instant::now() + Duration::from_secs(30)),
                    );
                }
                None => {
                    self.state.archives.remove(ih_key);
                }
            }
            return Err(save_err);
        }
        self.pending_delete_ihs.remove(ih_key);
        self.pending_restart_ihs.remove(ih_key);
        Ok(())
    }

    /// Act on the control plane's report about this node's storage challenges: tell the operator
    /// when it changes, and repair archives in which a challenge found data that does not hash
    /// correctly (at most one per heartbeat, each at most every
    /// [`DATA_MISMATCH_RECHECK_INTERVAL`]).
    async fn note_seeder_challenge(&mut self, status: SeederChallengeStatus) {
        let prev = std::mem::replace(&mut self.last_seeder_challenge, status.clone());
        if status.distrusted && !prev.distrusted {
            eprintln!(
                "pipe bt seed: storage challenges keep failing, so the control plane distrusts \
                 this node for {}s: {}",
                status.retry_after_secs.unwrap_or(0),
                status
                    .reason
                    .as_deref()
                    .unwrap_or("check that the listen port is reachable")
            );
        } else if !status.distrusted && prev.distrusted {
            eprintln!("pipe bt seed: the control plane no longer distrusts this node");
        }
        let now = std::time::Instant::now();
        let due = status.data_mismatch_archives.iter().find(|ih| {
            self.active_swarms.contains_key(*ih)
                && self
                    .rechecked_at_by_ih
                    .get(*ih)
                    .is_none_or(|at| now.duration_since(*at) >= DATA_MISMATCH_RECHECK_INTERVAL)
        });
        let Some(ih) = due.cloned() else {
            return;
        };
        self.rechecked_at_by_ih.insert(ih.clone(), now);
        let name = self
            .state
            .archives
            .get(&ih)
            .map(|a| a.torrent_name.clone())
            .unwrap_or_else(|| ih.clone());
        eprintln!(
            "pipe bt seed: a storage challenge found data in {name} that does not match its \
             hashes; re-checking it on disk and fetching damaged pieces again"
        );
        match self.restart_swarm(&ih, true).await {
            Ok(Some((have, total))) => eprintln!(
                "pipe bt seed: {name}: {have} of {total} pieces verified on disk; fetching the rest"
            ),
            Ok(None) => {}
            Err(err) => eprintln!(
                "pipe bt seed: re-checking {name} failed: {err} (restart the node to retry)"
            ),
        }
    }

    /// Restart one archive's swarm from its files on disk and fetch every piece it lacks. With
    /// `rehash_all` the `(size, mtime)` fast-resume snapshot is discarded first, so the normal
    /// start path hashes every piece again and then downloads only the pieces that failed;
    /// without it the snapshot says which pieces are present (a scrub has just written one
    /// without its damaged pieces). Returns the verified and total piece counts, or `None` if
    /// the archive is not active here.
    async fn cancel_and_drain_scrub_for(&mut self, ih: &str) {
        if self.scrub.as_ref().is_some_and(|s| s.ih == ih) {
            if let Some(running) = self.scrub.take() {
                running.cancel.store(true, Ordering::Release);
                let _ = tokio::time::timeout(Duration::from_secs(5), running.task).await;
            }
        }
    }

    async fn start_archive_swarm_with_rehash(
        &mut self,
        ih: &str,
        rehash_all: bool,
    ) -> Result<bool> {
        let (Some(node), Some(arch)) = (self.node.clone(), self.state.archives.get(ih).cloned())
        else {
            return Ok(true);
        };
        let tpath = BtConfig::torrents_dir(&self.cfg.data_dir).join(format!("{ih}.torrent"));
        let torrent_bytes = tokio::task::spawn_blocking(move || {
            crate::storage::read_regular_file_bounded_nofollow(
                &tpath,
                crate::catalog::MAX_TORRENT_BODY_BYTES,
                "stored torrent",
            )
        })
        .await
        .map_err(|e| BtError::Other(format!("torrent read task failed: {e}")))??;
        let meta = parse_torrent(&torrent_bytes)?;
        if meta.is_private {
            if let Some(a) = self.state.archives.get_mut(ih) {
                a.is_private = true;
            }
            if !self.cfg.standalone {
                eprintln!(
                    "pipe bt seed: refusing to start BEP-27 private archive {} in public seeder mode (use --standalone)",
                    arch.torrent_name
                );
                return Ok(true);
            }
        }
        let weight_dir = self.resolve_weight_dir(ih, &arch.torrent_name);
        if rehash_all {
            crate::storage::discard_fast_resume(&weight_dir)?;
        }
        let add_fut = node.add_torrent(
            meta,
            &weight_dir,
            &arch.slice_files,
            SwarmConfig {
                allow_webseed: true,
                allow_insecure_loopback_webseed: self.allow_insecure_loopback_webseed,
                peer_encryption: self.cfg.peer_encryption,
                ..SwarmConfig::default()
            },
        );
        let Some(add_res) = self.serving_ipc(add_fut).await else {
            return Ok(false);
        };
        let swarm = add_res?;
        self.active_swarms.insert(ih.to_owned(), swarm.clone());
        tokio::spawn(async move {
            let _ = swarm.announce_trackers(TrackerEvent::Started).await;
        });
        Ok(true)
    }

    async fn restart_swarm(
        &mut self,
        ih: &str,
        rehash_all: bool,
    ) -> Result<Option<(usize, usize)>> {
        self.cancel_and_drain_scrub_for(ih).await;
        let (Some(node), Some(arch)) = (self.node.clone(), self.state.archives.get(ih).cloned())
        else {
            return Ok(None);
        };
        let Some(old_swarm) = self.active_swarms.remove(ih) else {
            return Ok(None);
        };
        let meta = old_swarm.meta().clone();
        node.remove_torrent(&old_swarm.wire_infohash()).await;
        old_swarm.shutdown_and_drain(Duration::from_secs(5)).await;
        // A restarted swarm counts uploads from zero again.
        self.last_uploaded_by_ih.remove(ih);
        let weight_dir = self.resolve_weight_dir(ih, &arch.torrent_name);
        if rehash_all {
            if let Err(err) = crate::storage::discard_fast_resume(&weight_dir) {
                self.pending_restart_ihs.insert(
                    ih.to_owned(),
                    (
                        rehash_all,
                        std::time::Instant::now() + Duration::from_secs(30),
                    ),
                );
                return Err(err.into());
            }
        }
        let add_fut = node.add_torrent(
            meta,
            &weight_dir,
            &arch.slice_files,
            SwarmConfig {
                allow_webseed: true,
                allow_insecure_loopback_webseed: self.allow_insecure_loopback_webseed,
                peer_encryption: self.cfg.peer_encryption,
                ..SwarmConfig::default()
            },
        );
        let Some(add_res) = self.serving_ipc(add_fut).await else {
            return Ok(None);
        };
        let swarm = match add_res {
            Ok(s) => s,
            Err(err) => {
                // Schedule automatic retry on future reconcile ticks instead of permanently
                // orphaning the archive until full daemon restart.
                self.pending_restart_ihs.insert(
                    ih.to_owned(),
                    (
                        rehash_all,
                        std::time::Instant::now() + Duration::from_secs(30),
                    ),
                );
                return Err(err);
            }
        };
        self.pending_restart_ihs.remove(ih);
        let st = swarm.stats().await;
        self.active_swarms.insert(ih.to_owned(), swarm.clone());
        tokio::spawn(async move {
            let _ = swarm.announce_trackers(TrackerEvent::Started).await;
        });
        if rehash_all {
            // Every piece on disk was just hashed again: that counts as a scrub.
            if let Some(arch) = self.state.archives.get_mut(ih) {
                arch.scrubbed_at = Some(Utc::now());
            }
            let _ = self.state.save(&self.cfg.data_dir);
        }
        Ok(Some((st.have_pieces, st.total_pieces)))
    }

    /// The archive to scrub next: one an operator asked for, else the active archive whose last
    /// scrub (or adoption) lies furthest back, once that is a scrub interval ago. Only archives
    /// complete on disk: while a download runs, every piece is hashed as it arrives.
    async fn next_scrub_target(&mut self) -> Option<String> {
        while let Some(ih) = self.scrub_queue.pop_front() {
            if self.active_swarms.contains_key(&ih) {
                return Some(ih);
            }
        }
        if self.cfg.scrub_interval_days == 0 {
            return None;
        }
        let interval = chrono::Duration::days(i64::from(self.cfg.scrub_interval_days));
        let now = Utc::now();
        let mut due: Vec<(chrono::DateTime<Utc>, String)> = self
            .state
            .archives
            .iter()
            .filter(|(ih, _)| self.active_swarms.contains_key(*ih))
            .map(|(ih, arch)| (arch.scrubbed_at.unwrap_or(arch.adopted_at), ih.clone()))
            .filter(|(at, _)| now.signed_duration_since(*at) >= interval)
            .collect();
        due.sort();
        for (_, ih) in due {
            if let Some(swarm) = self.active_swarms.get(&ih) {
                if swarm.stats().await.complete {
                    return Some(ih);
                }
            }
        }
        None
    }

    /// Start the next due scrub unless one is running. It reads at most
    /// `scrub_max_read_bps` and leaves the swarm serving.
    async fn start_due_scrub(&mut self) {
        if self.scrub.is_some() {
            return;
        }
        let Some(ih) = self.next_scrub_target().await else {
            return;
        };
        let Some(swarm) = self.active_swarms.get(&ih).cloned() else {
            return;
        };
        let Ok(job) = swarm.prepare_scrub().await else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(AtomicU64::new(0));
        let total_pieces = job.piece_count();
        let max_read_bps = self.cfg.scrub_max_read_bps;
        let done = Arc::clone(&self.scrub_done);
        let (job_cancel, job_progress) = (Arc::clone(&cancel), Arc::clone(&progress));
        let outcome = Arc::new(std::sync::Mutex::new(None));
        let slot = Arc::clone(&outcome);
        let io_guard = swarm.enter_io_job();
        let task = tokio::task::spawn_blocking(move || {
            let _io_guard = io_guard;
            let result = job.run(&job_cancel, &job_progress, max_read_bps);
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
            done.notify_one();
        });
        if self.verbose {
            eprintln!(
                "pipe bt seed: re-hashing {} on disk ({} pieces)",
                self.archive_display_name(&ih),
                total_pieces
            );
        }
        self.scrub = Some(RunningScrub {
            ih,
            swarm_instance_id: swarm.instance_id(),
            total_pieces,
            started_at: Utc::now(),
            cancel,
            progress,
            outcome,
            task,
        });
    }

    /// Act on a finished scrub: record it, and fetch again the pieces it found damaged. A scrub
    /// whose swarm stopped or restarted meanwhile is dropped and stays due.
    async fn finish_scrub(&mut self) {
        let Some(running) = &self.scrub else {
            return;
        };
        if !self
            .active_swarms
            .get(&running.ih)
            .is_some_and(|s| s.instance_id() == running.swarm_instance_id)
        {
            running.cancel.store(true, Ordering::Release);
        }
        let finished = running
            .outcome
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(outcome) = finished else {
            // A scrub thread that ended without an outcome panicked: drop the scrub, which
            // stays due.
            if running.task.is_finished() {
                self.scrub = None;
            }
            return;
        };
        let Some(running) = self.scrub.take() else {
            return;
        };
        let ih = running.ih;
        if outcome.cancelled || outcome.is_stale() {
            return;
        }
        let Some(swarm) = self
            .active_swarms
            .get(&ih)
            .filter(|s| s.instance_id() == running.swarm_instance_id)
            .cloned()
        else {
            return;
        };
        if let Some(arch) = self.state.archives.get_mut(&ih) {
            arch.scrubbed_at = Some(Utc::now());
        }
        let _ = self.state.save(&self.cfg.data_dir);
        let name = self.archive_display_name(&ih);
        if outcome.bad.is_empty() {
            if self.verbose {
                eprintln!(
                    "pipe bt seed: re-hashed {name}: all {} pieces intact",
                    outcome.checked
                );
            }
            return;
        }
        eprintln!(
            "pipe bt seed: re-hashing {name} on disk found {} of {} pieces damaged; this node \
             stopped serving them and fetches them again",
            outcome.bad.len(),
            outcome.checked
        );
        // The swarm would fetch the forgotten pieces by itself, but its peers still hold a
        // bitfield that lists them: restart it, from the snapshot just written, so they learn
        // what it lacks and only the damaged pieces are fetched. If the files changed during the
        // scrub, the snapshot cannot be trusted: hash everything again.
        let rehash_all = !matches!(swarm.forget_damaged_pieces(&outcome).await, Ok(true));
        match self.restart_swarm(&ih, rehash_all).await {
            Ok(Some((have, total))) if have < total => eprintln!(
                "pipe bt seed: {name}: {have} of {total} pieces verified on disk; fetching the rest"
            ),
            Ok(_) => {}
            Err(err) => eprintln!(
                "pipe bt seed: restarting {name} after its scrub failed: {err} (restart the node \
                 to retry)"
            ),
        }
    }

    /// Queue archives to scrub now (`pipe bt scrub`): the one `id` names, or every archive this
    /// node serves completely. Scrubs run one at a time.
    pub async fn request_scrub(&mut self, id: Option<&str>) -> Result<Value> {
        let targets = match id {
            Some(id) => vec![self.find_managed_key(id).ok_or_else(|| {
                BtError::Other(format!("archive '{id}' is not managed by this node"))
            })?],
            None => {
                let mut all: Vec<String> = self.active_swarms.keys().cloned().collect();
                all.sort();
                all
            }
        };
        let mut queued = Vec::new();
        for ih in targets {
            let complete = match self.active_swarms.get(&ih) {
                Some(swarm) => swarm.stats().await.complete,
                None if id.is_some() => {
                    return Err(BtError::Other(format!(
                        "{} is not being served, so there is nothing to scrub",
                        self.archive_display_name(&ih)
                    )))
                }
                None => continue,
            };
            if !complete {
                if id.is_some() {
                    return Err(BtError::Other(format!(
                        "{} is still downloading; every piece is hashed as it arrives",
                        self.archive_display_name(&ih)
                    )));
                }
                continue;
            }
            if self.scrub.as_ref().is_some_and(|s| s.ih == ih) || self.scrub_queue.contains(&ih) {
                continue;
            }
            self.scrub_queue.push_back(ih.clone());
            queued.push(ih);
        }
        self.start_due_scrub().await;
        Ok(json!({ "queued": queued, "scrub": self.scrub_status_json() }))
    }

    fn scrub_status_json(&self) -> Value {
        let running = self.scrub.as_ref().map(|s| {
            json!({
                "infohash_v2": s.ih,
                "model": self.archive_display_name(&s.ih),
                "checked_pieces": s.progress.load(Ordering::Relaxed),
                "total_pieces": s.total_pieces,
                "started_at": s.started_at,
            })
        });
        json!({
            "interval_days": self.cfg.scrub_interval_days,
            "max_read_bps": self.cfg.scrub_max_read_bps,
            "running": running,
            "queued": self.scrub_queue.len(),
        })
    }

    async fn restore_persisted_archives(&mut self) -> Result<()> {
        let keys: Vec<String> = self
            .state
            .archives
            .iter()
            .filter(|(_, arch)| serves_archive(arch))
            .map(|(k, _)| k.clone())
            .collect();
        let mut pruned_ghost = false;
        for ih in keys {
            match self.start_archive_swarm(&ih).await {
                Ok(()) => {}
                Err(BtError::Io(ref e))
                    if e.kind() == std::io::ErrorKind::NotFound
                        && !BtConfig::torrents_dir(&self.cfg.data_dir)
                            .join(format!("{ih}.torrent"))
                            .exists() =>
                {
                    // Ghost entry whose `.torrent` is genuinely absent on disk (e.g. crashed
                    // mid-eviction): clean up any leftover weight dir BEFORE pruning from
                    // `state.archives` so it cannot leak disk space or consume budget.
                    if self.remove_archive_files(&ih).await.is_ok() {
                        self.pending_delete_ihs.remove(&ih);
                        pruned_ghost = true;
                    } else {
                        self.pending_delete_ihs.insert(ih);
                    }
                }
                Err(_) => {
                    // Transient I/O or lock error while `.torrent` still exists: queue automatic
                    // retry so the archive does not remain permanently stopped until daemon restart.
                    self.pending_restart_ihs.insert(
                        ih.clone(),
                        (false, std::time::Instant::now() + Duration::from_secs(30)),
                    );
                }
            }
        }
        if pruned_ghost {
            let _ = self.state.save(&self.cfg.data_dir);
        }
        Ok(())
    }

    /// Start seeding a persisted archive from its stored `.torrent` and its files on disk.
    async fn start_archive_swarm(&mut self, ih: &str) -> Result<()> {
        let (Some(node), Some(arch)) = (self.node.clone(), self.state.archives.get(ih).cloned())
        else {
            return Ok(());
        };
        let tpath = BtConfig::torrents_dir(&self.cfg.data_dir).join(format!("{ih}.torrent"));
        let meta = tokio::task::spawn_blocking(move || -> Result<TorrentMeta> {
            let bytes = crate::storage::read_regular_file_bounded_nofollow(
                &tpath,
                crate::catalog::MAX_TORRENT_BODY_BYTES,
                "stored torrent",
            )?;
            parse_torrent(&bytes)
        })
        .await
        .map_err(|e| BtError::Other(format!("torrent load task failed: {e}")))??;
        if meta.is_private {
            if let Some(a) = self.state.archives.get_mut(ih) {
                a.is_private = true;
            }
            if !self.cfg.standalone {
                eprintln!(
                    "pipe bt seed: refusing to start BEP-27 private archive {} in public seeder mode (use --standalone)",
                    arch.torrent_name
                );
                return Ok(());
            }
        }
        let weight_dir = self.resolve_weight_dir(ih, &arch.torrent_name);
        let swarm = node
            .add_torrent(
                meta,
                &weight_dir,
                &arch.slice_files,
                SwarmConfig {
                    allow_webseed: true,
                    allow_insecure_loopback_webseed: self.allow_insecure_loopback_webseed,
                    peer_encryption: self.cfg.peer_encryption,
                    ..SwarmConfig::default()
                },
            )
            .await?;
        self.active_swarms.insert(ih.to_owned(), swarm);
        Ok(())
    }

    /// Stop seeding and announcing one archive, keeping its files.
    async fn stop_swarm(&mut self, ih: &str) {
        self.pending_restart_ihs.remove(ih);
        if let Some(swarm) = self.active_swarms.remove(ih) {
            if let Some(node) = &self.node {
                node.remove_torrent(&swarm.wire_infohash()).await;
            }
            swarm.shutdown_and_drain(Duration::from_secs(5)).await;
            self.last_uploaded_by_ih.remove(ih);
        }
    }

    fn archive_display_name(&self, ih: &str) -> String {
        self.state
            .archives
            .get(ih)
            .map(|a| format!("{}/{}@{}", a.namespace, a.name, a.tag))
            .unwrap_or_else(|| ih.to_owned())
    }

    async fn remove_archive_files(&mut self, ih: &str) -> Result<()> {
        self.cancel_and_drain_scrub_for(ih).await;
        self.pending_restart_ihs.remove(ih);
        if let Some(swarm) = self.active_swarms.remove(ih) {
            if let Some(node) = &self.node {
                node.remove_torrent(&swarm.wire_infohash()).await;
            }
            // Drain all in-flight storage read/write workers and revoke cached FDs BEFORE unlinking
            // weight files so deleted multi-GB inodes cannot remain pinned or get recreated.
            swarm.shutdown_and_drain(Duration::from_secs(5)).await;
        }
        self.last_uploaded_by_ih.remove(ih);
        self.upload_sampled_by_ih.remove(ih);
        self.rechecked_at_by_ih.remove(ih);
        if let Some(arch) = self.state.archives.get(ih).cloned() {
            let tpath = BtConfig::torrents_dir(&self.cfg.data_dir).join(format!("{ih}.torrent"));
            let scoped_dir =
                BtConfig::archive_weight_dir(&self.cfg.data_dir, ih, &arch.torrent_name);
            let legacy_claimed_by_other = BtConfig::legacy_weight_dir_claimed_by_other(
                &self.cfg.data_dir,
                self.state
                    .archives
                    .values()
                    .filter(|o| o.infohash_v2 != ih)
                    .map(|o| (o.infohash_v2.as_str(), o.torrent_name.as_str())),
                ih,
                &arch.torrent_name,
            );
            let legacy_dir_opt = if legacy_claimed_by_other {
                None
            } else {
                BtConfig::legacy_weight_dir(&self.cfg.data_dir, &arch.torrent_name)
            };
            let verbose = self.verbose;
            tokio::task::spawn_blocking(move || -> Result<()> {
                // Evict cached read FDs BEFORE unlinking directories so Windows/Linux handles
                // are released first and deleted multi-GB inodes cannot remain pinned open.
                // Remove weight directories FIRST and only unlink `<ih>.torrent` once directory
                // deletion succeeded so a failed/interrupted eviction leaves `.torrent` intact
                // for clean retry instead of creating a half-deleted ghost.
                crate::storage::evict_read_fd_cache_prefix(&scoped_dir);
                let mut first_err: Option<std::io::Error> = None;
                if fs::symlink_metadata(&scoped_dir).is_ok_and(|md| md.is_dir()) {
                    if let Err(e) = fs::remove_dir_all(&scoped_dir) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            if verbose {
                                eprintln!(
                                    "failed removing weight dir {}: {e}",
                                    scoped_dir.display()
                                );
                            }
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if let Some(wdir) = legacy_dir_opt {
                    crate::storage::evict_read_fd_cache_prefix(&wdir);
                    if fs::symlink_metadata(&wdir).is_ok_and(|md| md.is_dir()) {
                        if let Err(e) = fs::remove_dir_all(&wdir) {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                if verbose {
                                    eprintln!(
                                        "failed removing legacy weight dir {}: {e}",
                                        wdir.display()
                                    );
                                }
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        }
                    }
                }
                if first_err.is_none() {
                    if let Err(e) = fs::remove_file(&tpath) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            if verbose {
                                eprintln!("failed removing torrent file {}: {e}", tpath.display());
                            }
                            first_err = Some(e);
                        }
                    }
                }
                if let Some(e) = first_err {
                    return Err(e.into());
                }
                Ok(())
            })
            .await
            .map_err(|e| BtError::Other(format!("archive delete task failed: {e}")))??;
            // Remove from tracked state ONLY after on-disk files are actually unlinked so failed
            // deletions never silently leak untracked multi-GB directories.
            self.state.archives.remove(ih);
        }
        Ok(())
    }

    /// Resolve the on-disk weight directory for an archive: prefer infohash-scoped
    /// storage (`data/<name>--<ih16>`) to prevent collisions across torrents sharing
    /// `meta.name`, falling back to a pre-existing unclaimed legacy `data/<name>`
    /// directory only when it is a real directory not already claimed by another archive.
    fn resolve_weight_dir(&self, ih: &str, torrent_name: &str) -> PathBuf {
        let scoped_dir = BtConfig::archive_weight_dir(&self.cfg.data_dir, ih, torrent_name);
        if fs::symlink_metadata(&scoped_dir).is_ok_and(|md| md.is_dir()) {
            return scoped_dir;
        }
        let legacy_claimed_by_other = BtConfig::legacy_weight_dir_claimed_by_other(
            &self.cfg.data_dir,
            self.state
                .archives
                .values()
                .map(|o| (o.infohash_v2.as_str(), o.torrent_name.as_str())),
            ih,
            torrent_name,
        );
        if !legacy_claimed_by_other {
            if let Some(legacy_dir) = BtConfig::legacy_weight_dir(&self.cfg.data_dir, torrent_name)
            {
                if fs::symlink_metadata(&legacy_dir).is_ok_and(|md| md.is_dir()) {
                    return legacy_dir;
                }
            }
        }
        scoped_dir
    }

    async fn refresh_swarms_and_bep44(&mut self) {
        use futures_util::stream::{self, StreamExt};

        let (Some(node), Some(dht)) = (self.node.clone(), self.dht.clone()) else {
            return;
        };
        // Recover from startup offline races or WAN outages where the DHT routing table emptied:
        // `DhtNode::self_refresh_wanted()` intentionally leaves empty-table re-bootstrap to the daemon.
        if dht.routing_table_size().await > 0 {
            self.dht_rebootstrap_backoff = Duration::from_secs(60);
            self.last_dht_rebootstrap_at = None;
        } else if !matches!(self.dht_bootstrap_override.as_deref(), Some([]))
            && self
                .last_dht_rebootstrap_at
                .is_none_or(|t| t.elapsed() >= self.dht_rebootstrap_backoff)
        {
            self.last_dht_rebootstrap_at = Some(std::time::Instant::now());
            let boot_override = self.dht_bootstrap_override.clone();
            let dht_boot = dht.clone();
            let completed = self
                .serving_ipc(async move {
                    match boot_override {
                        Some(addrs) if !addrs.is_empty() => {
                            let _ = dht_boot.bootstrap(&addrs).await;
                        }
                        Some(_) => {}
                        None => {
                            let _ = dht_boot.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
                        }
                    }
                })
                .await;
            if completed.is_none() || self.stop_requested {
                return;
            }
            if dht.routing_table_size().await == 0 {
                self.dht_rebootstrap_backoff = self
                    .dht_rebootstrap_backoff
                    .saturating_mul(2)
                    .min(Duration::from_secs(900));
            } else {
                self.dht_rebootstrap_backoff = Duration::from_secs(60);
            }
        }
        const MAX_REFRESH_SWARMS_PER_TICK: usize = 24;
        const REFRESH_WALL_BUDGET: Duration = Duration::from_secs(45);

        let port = node.advertised_port();
        let mut keys: Vec<String> = self.active_swarms.keys().cloned().collect();
        keys.sort_unstable();
        if keys.len() > MAX_REFRESH_SWARMS_PER_TICK {
            let start = self.refresh_cursor % keys.len();
            keys.rotate_left(start);
            keys.truncate(MAX_REFRESH_SWARMS_PER_TICK);
            self.refresh_cursor = start.wrapping_add(MAX_REFRESH_SWARMS_PER_TICK);
        }
        let items: Vec<_> = keys
            .into_iter()
            .filter_map(|ih| {
                let swarm = self.active_swarms.get(&ih)?.clone();
                let env = self
                    .state
                    .archives
                    .get(&ih)
                    .and_then(|a| a.bep44_record.clone());
                Some((swarm, env))
            })
            .collect();
        let _ = self
            .serving_ipc(async move {
                let _ = tokio::time::timeout(
                    REFRESH_WALL_BUDGET,
                    stream::iter(items).for_each_concurrent(4, |(swarm, bep44_env)| {
                        let dht = dht.clone();
                        async move {
                            let wire_hashes = swarm.all_wire_infohashes();
                            let is_private = swarm.meta().is_private;
                            let dht_fut = async {
                                if is_private {
                                    return;
                                }
                                for wire_hash in wire_hashes {
                                    let (dht_peers, _) =
                                        dht.get_and_announce_peers(wire_hash, port).await;
                                    if !dht_peers.is_empty() {
                                        swarm.add_peers(dht_peers).await;
                                    }
                                }
                                if let Some(ref env) = bep44_env {
                                    let _ = dht.put_mutable(env).await;
                                }
                            };
                            let tracker_fut = async {
                                let _ = swarm.announce_trackers(TrackerEvent::None).await;
                            };
                            tokio::join!(dht_fut, tracker_fut);
                        }
                    }),
                )
                .await;
            })
            .await;
    }

    fn find_managed_key(&self, query: &str) -> Option<String> {
        if self.state.archives.contains_key(query) {
            return Some(query.to_owned());
        }
        self.state.archives.iter().find_map(|(k, v)| {
            let full = format!("{}/{}@{}", v.namespace, v.name, v.tag);
            let short = format!("{}/{}", v.namespace, v.name);
            (v.torrent_name == query || full == query || short == query).then(|| k.clone())
        })
    }

    pub async fn shutdown(self) {
        if let Some(scrub) = &self.scrub {
            scrub.cancel.store(true, Ordering::Release);
        }
        if let Some(tx) = self.webrtc_shutdown_tx {
            let _ = tx.send(true);
        }
        if let Some(task) = self.webrtc_task {
            task.abort();
        }
        if let Some(task) = self.pos_challenge_task {
            task.abort();
        }
        for (_, task) in self.webrtc_rebalance_pulls {
            task.abort();
        }
        if let Some(task) = self.nat_task {
            task.abort();
        }
        if let Some(task) = self.edge_nat_task {
            task.abort();
        }
        if let (Some(mapped), Some(node)) = (self.nat_mapping.lock().await.clone(), &self.node) {
            unmap_ports(&mapped, node.tcp_addr().port(), Duration::from_secs(2)).await;
        }
        if let Some(mapped) = self.edge_nat_mapping.lock().await.clone() {
            if self.edge_port != 0 {
                unmap_ports(&mapped, self.edge_port, Duration::from_secs(2)).await;
            }
        }
        let _ = self.state.save(&self.cfg.data_dir);
        if let Some(dht) = self.dht {
            dht.shutdown().await;
        }
        if let Some(node) = self.node {
            node.shutdown().await;
        }
    }
}

struct VerifiedCatalogAdoption {
    infohash_v2: String,
    torrent_bytes: Vec<u8>,
    meta: TorrentMeta,
    manifest: ModelManifest,
    bep44_record: Option<crate::manifest::Bep44Envelope>,
}

pub(crate) fn is_floating_tag_ref(tag: Option<&str>) -> bool {
    tag.is_none_or(|t| t.eq_ignore_ascii_case("latest") || t.eq_ignore_ascii_case("main"))
}

fn allow_dht_ed25519_fallback() -> bool {
    matches!(
        std::env::var("PIPE_BT_ALLOW_DHT_ED25519_FALLBACK")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Resolve a BEP-44 pointer trying `pipe:{ns}/{name}:{tag}` (and `"main"` if tag omitted)
/// plus Hugging Face's canonical `hf:{ns}/{name}` key so HF-indexed repos work over DHT.
///
/// SECURITY: Mainline DHT BEP-44 enforces a hard 1,000-byte value limit and cannot carry
/// 3,309-byte FIPS 204 `ML-DSA-65` witness signatures. When strict post-quantum witness
/// verification is enabled (`PIPE_BT_REQUIRE_PQ_WITNESS=1` or pinned `PIPE_BT_PQ_WITNESS_KEYS`),
/// this helper fails closed so models must resolve from the Pipe API or static mirrors with
/// verified `ML-DSA-65` witness co-signatures.
pub(crate) async fn resolve_bep44_with_hf_fallback(
    dht: &DhtNode,
    ns: &str,
    name: &str,
    explicit_tag: Option<&str>,
    trusted: &[String],
    require_pq: bool,
    floor_dir: &Path,
) -> Result<
    Option<(
        crate::manifest::Bep44Pointer,
        crate::manifest::Bep44Envelope,
        String,
    )>,
> {
    if require_pq || crate::manifest::require_pq_witness() {
        return Err(BtError::Witness(format!(
            "refusing Ed25519-only BEP-44 DHT resolution for '{ns}/{name}' under post-quantum witness mode (use Pipe API/mirrors with ML-DSA-65 witness signatures, pass `--dht` explicitly when using zero-ceremony cached keys, or set PIPE_BT_ALLOW_DHT_ED25519_FALLBACK=1)"
        )));
    }
    let is_floating = is_floating_tag_ref(explicit_tag);
    let mut keys: Vec<(String, String)> = Vec::new();
    match explicit_tag {
        Some(t) => {
            keys.push((format!("pipe:{ns}/{name}:{t}"), t.to_owned()));
            keys.push((format!("hf:{ns}/{name}:{t}"), t.to_owned()));
            if is_floating {
                keys.push((format!("hf:{ns}/{name}"), "main".to_owned()));
            }
        }
        None => {
            keys.push((format!("pipe:{ns}/{name}:latest"), "latest".to_owned()));
            keys.push((format!("pipe:{ns}/{name}:main"), "main".to_owned()));
            keys.push((format!("hf:{ns}/{name}"), "main".to_owned()));
        }
    }
    let results =
        futures_util::future::join_all(keys.into_iter().map(|(key, matched_tag)| async move {
            let res = dht.resolve_pointer(&key, trusted).await;
            (key, matched_tag, res)
        }))
        .await;
    let mut best: Option<(
        String,
        String,
        (
            crate::manifest::Bep44Pointer,
            crate::manifest::Bep44Envelope,
            String,
        ),
    )> = None;
    let mut first_err: Option<BtError> = None;
    for (key, matched_tag, res) in results {
        match res {
            Ok(Some(found)) => {
                let replace = match &best {
                    None => true,
                    Some((_, _, cur)) => {
                        (found.0.timestamp, found.1.seq) > (cur.0.timestamp, cur.1.seq)
                    }
                };
                if replace {
                    best = Some((key, matched_tag, found));
                }
            }
            Ok(None) => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    let Some((key, matched_tag, found)) = best else {
        if let Some(err) = first_err {
            return Err(err);
        }
        return Ok(None);
    };
    let ih_hex = hex::encode(found.0.infohash_v2);
    // Atomically enforce the per-signer BEP-44 monotonic `seq` floor, BOTH the requested
    // tag floor and the matched tag floor (so `@latest` falling back to `hf:` -> `main`
    // cannot bypass a prior `@latest` floor), and the shared floating floor whenever the
    // lookup is floating (`None`, `"latest"`, or `"main"`).
    let mut floors: Vec<(String, i64)> = vec![
        (crate::rollback::bep44_name_key(&key, &found.2), found.1.seq),
        (
            crate::rollback::manifest_name_key(ns, name, &matched_tag),
            found.0.timestamp,
        ),
    ];
    if let Some(req_tag) = explicit_tag {
        let req_key = crate::rollback::manifest_name_key(ns, name, req_tag);
        if !floors.iter().any(|(k, _)| k == &req_key) {
            floors.push((req_key, found.0.timestamp));
        }
    }
    if is_floating {
        floors.push((
            crate::rollback::manifest_floating_name_key(ns, name),
            found.0.timestamp,
        ));
    }
    let floor_refs: Vec<(&str, i64)> = floors.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    crate::rollback::check_and_advance_all(floor_dir, &floor_refs, &ih_hex)?;
    Ok(Some(found))
}

async fn wait_term_watch(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn fetch_and_verify_catalog_entry_static(
    catalog: &CatalogClient,
    entry: &SwarmCatalogEntry,
    pinned: bool,
    floating_name: bool,
    trusted: &TrustedWitnessKeySet,
    data_dir: &Path,
    allow_unsafe_formats: bool,
) -> Result<VerifiedCatalogAdoption> {
    let manifest = catalog.fetch_manifest(&entry.manifest_url).await?;
    manifest.verify_witnesses_with_pq(
        &trusted.ed25519_pubkeys,
        &trusted.pq_pubkey_sha256,
        trusted.requires_pq(),
    )?;
    if manifest.infohash_v2 != entry.infohash_v2
        || !manifest.namespace.eq_ignore_ascii_case(&entry.namespace)
        || !manifest.name.eq_ignore_ascii_case(&entry.name)
        || !manifest.tag.eq_ignore_ascii_case(&entry.tag)
        || manifest.total_bytes != entry.total_bytes
    {
        return Err(BtError::Integrity(
            "manifest identity or total_bytes does not match catalog entry".into(),
        ));
    }
    if pinned {
        // An operator asked for this NAME: refuse an older manifest than the one this node
        // already accepted for it. (Auto-adoption follows the catalog by infohash instead.)
        manifest.verify_for_name_resolution_floating(trusted, data_dir, floating_name)?;
    }
    if !pinned && !allow_unsafe_formats && !manifest.safety.status.is_safe() {
        return Err(BtError::UnsafeFormat(format!(
            "refusing auto-adoption of non-safe format {:?} for {}",
            manifest.safety.status, entry.torrent_name
        )));
    }
    let raw_torrent = catalog.fetch_torrent(&entry.torrent_url).await?;
    let mut meta = tokio::task::spawn_blocking(move || parse_torrent(&raw_torrent))
        .await
        .map_err(|e| BtError::Other(format!("torrent parse task failed: {e}")))??;
    if meta.is_private {
        return Err(BtError::Integrity(
            "public catalog torrent cannot be marked BEP-27 private".into(),
        ));
    }
    if meta.infohash_v2_hex().as_deref() != Some(entry.infohash_v2.as_str())
        || meta.name != manifest.torrent_name
        || meta.total_bytes != manifest.total_bytes
    {
        return Err(BtError::Integrity(
            "downloaded .torrent infohash_v2, name, or total_bytes mismatch against verified manifest"
                .into(),
        ));
    }
    // SECURITY: Top-level `.torrent` keys (`announce`, `announce-list`, `url-list`) are
    // NOT covered by `infohash_v2`. Always overwrite them from the Ed25519 witness-signed
    // `ModelManifest` and re-wrap verbatim `raw_info` + `piece layers` so a poisoned catalog
    // mirror cannot inject rogue trackers or redirect Paid Turbo WebSeed leases.
    meta.trackers = manifest.trackers.clone();
    meta.webseeds = manifest.webseeds.clone();
    let (meta, sanitized_torrent) = tokio::task::spawn_blocking(move || {
        let sanitized = build_synthetic_torrent(
            &meta.raw_info,
            &meta.trackers,
            &meta.webseeds,
            &meta.piece_layers,
        );
        (meta, sanitized)
    })
    .await
    .map_err(|e| BtError::Other(format!("torrent wrap task failed: {e}")))?;
    let verified_bep44 = entry.bep44_record.as_ref().and_then(|env| {
        validate_trusted_bep44_for_manifest(env, &manifest.infohash_v2, &trusted.ed25519_pubkeys)
    });
    Ok(VerifiedCatalogAdoption {
        infohash_v2: entry.infohash_v2.clone(),
        torrent_bytes: sanitized_torrent,
        meta,
        manifest,
        bep44_record: verified_bep44,
    })
}

/// Callback type invoked periodically with live download/peer stats during `pull_archive`.
pub type PullProgressFn = Arc<dyn Fn(&SwarmStats) + Send + Sync>;

/// Future returned by [`PullLeaseResolverFn`] to acquire or resolve a WebSeed lease lazily after
/// target resolution, safety audit, and local-daemon zero-copy hydration checks have succeeded.
pub type PullLeaseResolverFut = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Option<crate::webseed::WebSeedLease>>> + Send>,
>;

/// Lazy WebSeed lease resolver invoked right before creating the download swarm so Paid Turbo
/// USDC purchases never execute for invalid targets, refused unsafe formats, or local-daemon hits.
pub type PullLeaseResolverFn = Arc<dyn Fn(&TorrentMeta) -> PullLeaseResolverFut + Send + Sync>;

/// Options for one-shot `pipe bt pull` or `pipe models pull`.
#[derive(Clone)]
pub struct PullOptions {
    pub target: String,
    pub output_dir: PathBuf,
    pub include_globs: Vec<String>,
    pub seed_after: bool,
    /// After a verified full pull completes, zero-copy hardlink-import the archive into a running
    /// local `pipe bt seed` daemon over IPC so seeding continues in the background after the CLI exits.
    pub handoff_to_daemon: bool,
    pub max_upload_bps: u64,
    pub max_download_bps: u64,
    pub allow_webseed: bool,
    pub allow_insecure_loopback_webseed: bool,
    pub dht_only: bool,
    pub api_url: String,
    pub data_dir: Option<PathBuf>,
    pub catalog_mirrors: Vec<String>,
    pub disable_default_mirrors: bool,
    pub witness_keys: Vec<String>,
    pub webseed_lease: Option<crate::webseed::WebSeedLease>,
    /// Optional lazy lease resolver invoked after target resolution, safety audit, and local
    /// daemon hydration checks succeed, only when `webseed_lease` is `None`, `allow_webseed` is
    /// `true`, and `meta.webseeds` is non-empty.
    pub webseed_lease_resolver: Option<PullLeaseResolverFn>,
    pub webseed_concurrency: usize,
    pub extra_peers: Vec<SocketAddr>,
    /// Enable BEP-14 Local Peer Discovery (LAN multicast) for public swarms (default `true`).
    pub enable_lpd: bool,
    /// Peer wire encryption policy (default `Prefer` PQ TLS 1.3 with plaintext fallback).
    pub peer_encryption: crate::peer_tls::PeerEncryptionMode,
    /// Optional Ed25519 peer pubkey allowlist for private/team mutual-TLS swarms.
    pub allowed_peer_pubkeys: Vec<String>,
    pub dht_bootstrap_override: Option<Vec<SocketAddr>>,
    pub progress: bool,
    pub progress_cb: Option<PullProgressFn>,
    /// Download pickle-family weights or bundled code (which can run code when loaded).
    /// Off by default: such a pull is refused before any byte is fetched.
    pub allow_unsafe_formats: bool,
    /// Disable anonymous Day-1 pull completion telemetry (`--no-telemetry` / `PIPE_BT_NO_TELEMETRY=1`).
    pub disable_telemetry: bool,
}

impl PullOptions {
    pub fn new(target: impl Into<String>, output_dir: PathBuf) -> Self {
        Self {
            target: target.into(),
            output_dir,
            include_globs: Vec::new(),
            seed_after: false,
            handoff_to_daemon: false,
            max_upload_bps: DEFAULT_PULL_SEED_UPLOAD_BPS,
            max_download_bps: 0,
            allow_webseed: true,
            allow_insecure_loopback_webseed: false,
            dht_only: false,
            api_url: crate::config::DEFAULT_PIPE_API_URL.into(),
            data_dir: None,
            catalog_mirrors: Vec::new(),
            disable_default_mirrors: false,
            witness_keys: Vec::new(),
            webseed_lease: None,
            webseed_lease_resolver: None,
            webseed_concurrency: 4,
            extra_peers: Vec::new(),
            enable_lpd: true,
            peer_encryption: crate::peer_tls::PeerEncryptionMode::Prefer,
            allowed_peer_pubkeys: Vec::new(),
            dht_bootstrap_override: None,
            progress: false,
            progress_cb: None,
            allow_unsafe_formats: false,
            disable_telemetry: crate::catalog::pull_telemetry_disabled_by_env(),
        }
    }
}

/// The paths a pull with these `--include` globs will write (all of them when there are none).
/// Mirrors the selection in `storage::TorrentStorage::open_with_options`.
fn pull_selected_paths<'a>(meta: &'a TorrentMeta, include_globs: &[String]) -> Vec<&'a str> {
    meta.files
        .iter()
        .map(|f| f.path.as_str())
        .filter(|path| {
            include_globs.is_empty()
                || include_globs.iter().any(|g| {
                    crate::pack::glob_match_pattern(g.strip_prefix("opt:").unwrap_or(g), path)
                })
        })
        .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PullReport {
    pub torrent_name: String,
    pub infohash_v2: Option<String>,
    pub infohash_v1: Option<String>,
    pub output_dir: PathBuf,
    pub bytes_verified: u64,
    pub files_total: usize,
    pub pieces_verified: usize,
    pub witness_verified: bool,
    pub safety: SafetyAudit,
    pub resolved_via: String,
    /// True when the verified files were hydrated zero-copy from a local `pipe bt seed` daemon.
    #[serde(default)]
    pub reused_local_daemon: bool,
    /// True when the completed archive was handed off to a running `pipe bt seed` daemon over IPC.
    #[serde(default)]
    pub handed_off_to_daemon: bool,
    /// Total pull elapsed wall-clock milliseconds.
    #[serde(default)]
    pub duration_ms: u64,
    /// Time to first verified byte in milliseconds (if network transfer occurred).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u32>,
    /// Verified bytes downloaded from BitTorrent / WebRTC P2P peers.
    #[serde(default)]
    pub bytes_from_p2p: u64,
    /// Verified bytes downloaded from HTTP WebSeed fallback.
    #[serde(default)]
    pub bytes_from_webseed: u64,
    /// Average sustained throughput (bytes/sec) across the download.
    #[serde(default)]
    pub sustained_bps: u64,
    /// Peak concurrent connected P2P peers observed during the pull.
    #[serde(default)]
    pub peers_connected_max: usize,
}

/// Attempt zero-copy hydration of all wanted files from the local `pipe bt seed` daemon's
/// managed weights directory under `data_dir` without modifying the daemon's weight directory.
/// Hardlinks verified files into `dest_dir` (falling back to copy across filesystems).
/// Resolve `root/rel` while rejecting `..`, absolute components, and any symlink on intermediate
/// parent directories or the leaf entry.
fn resolve_no_symlink_components(root: &Path, rel: &str) -> Result<PathBuf> {
    if !crate::pack::valid_relative_path(rel) {
        return Err(BtError::InvalidPath(format!("unsafe file path '{rel}'")));
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        cur.push(comp);
        if let Ok(md) = fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return Err(BtError::InvalidPath(format!(
                    "refusing symlink at '{}'",
                    cur.display()
                )));
            }
        }
    }
    Ok(cur)
}

async fn try_hydrate_from_local_daemon(
    data_dir: &Path,
    meta: &TorrentMeta,
    include_globs: &[String],
    dest_dir: &Path,
) -> Option<(u64, usize)> {
    let ih_key = meta.infohash_v2_hex().or_else(|| meta.infohash_v1_hex())?;
    let mut candidates = vec![BtConfig::archive_weight_dir(data_dir, &ih_key, &meta.name)];
    if let Some(legacy) = BtConfig::legacy_weight_dir(data_dir, &meta.name) {
        if !candidates.contains(&legacy) {
            candidates.push(legacy);
        }
    }
    let selected: Vec<String> = pull_selected_paths(meta, include_globs)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if selected.is_empty() {
        return None;
    }
    let meta_bg = meta.clone();
    let globs_bg = include_globs.to_vec();
    let dest_bg = dest_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Option<(u64, usize)> {
        for cand_dir in candidates {
            let Ok(mut st) = crate::storage::TorrentStorage::open_readonly(
                &cand_dir,
                meta_bg.clone(),
                &globs_bg,
            ) else {
                continue;
            };
            if st.verify_existing_readonly().is_err() || !st.is_complete() {
                continue;
            }
            let same_dir = fs::canonicalize(&cand_dir)
                .ok()
                .zip(fs::canonicalize(&dest_bg).ok())
                .is_some_and(|(a, b)| a == b);
            if !same_dir {
                let mut ok = true;
                for rel in &selected {
                    let Ok(src) = resolve_no_symlink_components(&cand_dir, rel) else {
                        ok = false;
                        break;
                    };
                    let Ok(dst) = resolve_no_symlink_components(&dest_bg, rel) else {
                        ok = false;
                        break;
                    };
                    if fs::symlink_metadata(&src)
                        .ok()
                        .is_none_or(|md| md.file_type().is_symlink() || !md.is_file())
                    {
                        ok = false;
                        break;
                    }
                    if let Some(parent) = dst.parent() {
                        if fs::create_dir_all(parent).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    if let Ok(dmd) = fs::symlink_metadata(&dst) {
                        if dmd.file_type().is_symlink() || dmd.is_dir() {
                            ok = false;
                            break;
                        }
                        if fs::remove_file(&dst).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    if fs::hard_link(&src, &dst).is_err() && fs::copy(&src, &dst).is_err() {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    continue;
                }
            }
            return Some((st.bytes_verified(), st.have_count()));
        }
        None
    })
    .await
    .ok()
    .flatten()
}

/// Zero-copy hardlink-stage a verified local archive and register it into a running local
/// `pipe bt seed` daemon via `IpcRequest::ImportCrossSeed`.
///
/// Returns `Ok(true)` if imported into the running daemon, `Ok(false)` if no daemon is listening
/// on local IPC, or `Err(...)` if staging or the daemon rejected the archive.
pub async fn handoff_archive_to_daemon(
    data_dir: &Path,
    meta: &TorrentMeta,
    source_dir: &Path,
    namespace: Option<&str>,
    name: Option<&str>,
    tag: Option<&str>,
) -> Result<bool> {
    if meta.is_private {
        return Err(BtError::Other(
            "refusing to hand off private (BEP-27) torrent to public seeder daemon".into(),
        ));
    }
    let Some(ih2) = meta.infohash_v2_hex() else {
        return Err(BtError::InvalidTorrent(
            "cannot hand off legacy v1-only torrent without infohash_v2 to daemon".into(),
        ));
    };
    // Quick check that a local daemon is reachable before staging hardlinks.
    match crate::ipc::send_ipc_request(data_dir, &crate::ipc::IpcRequest::Status).await {
        Ok(crate::ipc::IpcResponse::Ok { .. }) => {}
        Ok(crate::ipc::IpcResponse::Err { message }) => {
            return Err(BtError::Ipc(format!(
                "local daemon rejected status check: {message}"
            )));
        }
        Err(_) => return Ok(false),
    }

    let stage_base = data_dir.join("cross-seed-staging");
    let nonce: u64 = rand::random();
    let stage_root = stage_base.join(format!("{ih2}-{nonce:016x}"));
    let weights_stage = stage_root.join("weights");
    let torrent_stage = stage_root.join(format!("{ih2}.torrent"));

    let torrent_bytes = build_synthetic_torrent(
        &meta.raw_info,
        &meta.trackers,
        &meta.webseeds,
        &meta.piece_layers,
    );
    let files: Vec<String> = meta.files.iter().map(|f| f.path.clone()).collect();
    let src_bg = source_dir.to_path_buf();
    let weights_bg = weights_stage.clone();
    let torrent_bg = torrent_stage.clone();
    let stage_root_bg = stage_root.clone();
    let stage_res = tokio::task::spawn_blocking(move || -> Result<()> {
        fs::create_dir_all(&weights_bg)?;
        for rel in &files {
            let src = resolve_no_symlink_components(&src_bg, rel)?;
            let dst = resolve_no_symlink_components(&weights_bg, rel)?;
            if fs::symlink_metadata(&src)
                .ok()
                .is_none_or(|md| md.file_type().is_symlink() || !md.is_file())
            {
                return Err(BtError::InvalidPath(format!(
                    "missing or symlinked source file '{}'",
                    src.display()
                )));
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if fs::hard_link(&src, &dst).is_err() {
                fs::copy(&src, &dst)?;
            }
        }
        write_private_file(&torrent_bg, &torrent_bytes)?;
        Ok(())
    })
    .await
    .map_err(|e| BtError::Other(format!("handoff staging task panicked: {e}")))?;
    if let Err(e) = stage_res {
        let _ = fs::remove_dir_all(&stage_root_bg);
        return Err(e);
    }

    let req = crate::ipc::IpcRequest::ImportCrossSeed {
        infohash_v2: ih2,
        staging_dir: weights_stage.display().to_string(),
        torrent_path: torrent_stage.display().to_string(),
        namespace: namespace.map(str::to_owned),
        name: name.map(str::to_owned),
        tag: tag.map(str::to_owned),
    };
    match crate::ipc::send_ipc_request(data_dir, &req).await {
        Ok(crate::ipc::IpcResponse::Ok { .. }) => {
            let _ = fs::remove_dir_all(&stage_root);
            Ok(true)
        }
        Ok(crate::ipc::IpcResponse::Err { message }) => {
            let _ = fs::remove_dir_all(&stage_root);
            Err(BtError::Ipc(format!(
                "daemon rejected pull handoff: {message}"
            )))
        }
        Err(e) => {
            // Do not delete `stage_root` on IPC transport timeout in case the daemon already
            // started moving it; let next startup/reconcile sweep any leftover staging dir.
            Err(e)
        }
    }
}

/// Pull a public model via `.torrent`, `magnet:`, Pipe Swarm API, or serverless BEP-44 DHT.
pub async fn pull_archive(opts: PullOptions) -> Result<PullReport> {
    struct PullShutdownGuard {
        node: Arc<SwarmNode>,
        dht: Arc<DhtNode>,
        disarmed: bool,
    }
    impl Drop for PullShutdownGuard {
        fn drop(&mut self) {
            if !self.disarmed {
                self.dht.abort_sync();
                self.node.shutdown_sync();
            }
        }
    }

    let started = SwarmNode::bind(
        "0.0.0.0:0".parse().unwrap(),
        opts.max_upload_bps,
        opts.max_download_bps,
    )
    .await?;
    let node = started.node;
    if let Some(ref data_dir) = opts.data_dir {
        if let Ok(key) = load_or_create_node_key(data_dir) {
            node.set_identity_key(Arc::new(key));
        }
    }
    if opts.enable_lpd {
        let _ = node.enable_lpd();
    }
    let dht = DhtNode::start(node.udp_mux(), started.dht_rx);
    let mut guard = PullShutdownGuard {
        node: node.clone(),
        dht: dht.clone(),
        disarmed: false,
    };

    let res = pull_archive_inner(&opts, &node, &dht).await;
    guard.disarmed = true;
    dht.shutdown().await;
    node.shutdown().await;
    res
}

async fn pull_archive_inner(
    opts: &PullOptions,
    node: &Arc<SwarmNode>,
    dht: &Arc<DhtNode>,
) -> Result<PullReport> {
    let pull_started = std::time::Instant::now();
    let (meta, witness_verified, resolved_via, mut seed_peers) =
        resolve_pull_target(opts, node, dht).await?;
    if opts.handoff_to_daemon && meta.is_private {
        return Err(BtError::Other(
            "refusing --handoff for private (BEP-27) torrent (use --seed for foreground seeding instead)".into(),
        ));
    }
    seed_peers.extend(opts.extra_peers.iter().copied());

    // Judge only what this pull will write: `--include '*.safetensors'` from a repository that
    // also carries pickle weights is a safe pull.
    let safety = SafetyAudit::inspect(pull_selected_paths(&meta, &opts.include_globs));
    if !safety.status.is_safe() {
        if !opts.allow_unsafe_formats {
            return Err(BtError::Other(format!(
                "refusing to download '{}': {} can run code when loaded ({}). Pull only the safe files (e.g. --include '*.safetensors' or --quant), or pass --allow-unsafe-formats if you trust this archive",
                meta.name,
                safety.flagged_files.join(", "),
                safety.status.as_str()
            )));
        }
        if opts.progress {
            eprintln!(
                "WARNING: archive '{}' contains {} files ({:?}); downloading because --allow-unsafe-formats was given. Inspect before loading.",
                meta.name,
                safety.status.as_str(),
                safety.flagged_files
            );
        }
    }

    // Validate peer allowlist BEFORE hydration/storage/payment so invalid pubkeys fail fast.
    let allowed_peer_pubkeys =
        crate::peer_tls::parse_allowed_peer_pubkeys(&opts.allowed_peer_pubkeys)?;
    let effective_encryption = if !allowed_peer_pubkeys.is_empty() {
        crate::peer_tls::PeerEncryptionMode::Require
    } else {
        opts.peer_encryption
    };

    let dest_dir = opts.output_dir.clone();
    fs::create_dir_all(&dest_dir)?;

    // Fast path: check if the local `pipe bt seed` daemon's managed weights directory already
    // holds a cryptographically verified copy of all requested files -> zero-copy hardlink hit!
    let mut hydrated_from_local_daemon = false;
    if let Some(ref data_dir) = opts.data_dir {
        if let Some((bytes_verified, pieces_verified)) =
            try_hydrate_from_local_daemon(data_dir, &meta, &opts.include_globs, &dest_dir).await
        {
            hydrated_from_local_daemon = true;
            if !opts.seed_after {
                return Ok(PullReport {
                    torrent_name: meta.name.clone(),
                    infohash_v2: meta.infohash_v2_hex(),
                    infohash_v1: meta.infohash_v1_hex(),
                    output_dir: dest_dir,
                    bytes_verified,
                    files_total: meta.files.len(),
                    pieces_verified,
                    witness_verified,
                    safety,
                    resolved_via: format!("{resolved_via}+local_daemon"),
                    reused_local_daemon: true,
                    handed_off_to_daemon: false,
                    duration_ms: pull_started.elapsed().as_millis().min(u128::from(u64::MAX))
                        as u64,
                    ttfb_ms: None,
                    bytes_from_p2p: 0,
                    bytes_from_webseed: 0,
                    sustained_bps: 0,
                    peers_connected_max: 0,
                });
            }
        }
    }

    // Open & verify on-disk storage BEFORE invoking `webseed_lease_resolver` so unmatched
    // `--include`/`--quant` globs fail locally and already-complete destinations (or `--seed`
    // after local daemon hydration) never spend Paid Turbo USDC for 0 bytes of download.
    let storage =
        SwarmNode::open_storage(meta.clone(), &dest_dir, &opts.include_globs, false).await?;
    let needs_network_download = !hydrated_from_local_daemon && !storage.is_complete();

    let effective_webseed_lease = if opts.webseed_lease.is_some() {
        opts.webseed_lease.clone()
    } else if needs_network_download && opts.allow_webseed && !meta.webseeds.is_empty() {
        if let Some(ref resolver) = opts.webseed_lease_resolver {
            resolver(&meta).await?
        } else {
            None
        }
    } else {
        None
    };

    let swarm = node
        .add_torrent_with_storage(
            meta.clone(),
            storage,
            SwarmConfig {
                allow_webseed: opts.allow_webseed,
                allow_insecure_loopback_webseed: opts.allow_insecure_loopback_webseed,
                webseed_concurrency: opts.webseed_concurrency,
                webseed_lease: effective_webseed_lease,
                webseed_grace: if seed_peers.is_empty() && meta.trackers.is_empty() {
                    Duration::from_millis(25)
                } else {
                    Duration::from_millis(1200)
                },
                peer_encryption: effective_encryption,
                allowed_peer_pubkeys,
                ..SwarmConfig::default()
            },
        )
        .await?;

    if !seed_peers.is_empty() {
        swarm.add_peers(seed_peers.clone()).await;
    }

    struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                h.abort();
            }
        }
    }

    // Background peer discovery task: initial + periodic tracker re-announce AND DHT `get_peers`
    // (fixes trackerless `.torrent`/Pipe-API pulls with `--no-webseed` and recovers if initial peers drop).
    let discovery_task = AbortOnDrop(Some({
        let s_clone = swarm.clone();
        let dht_clone = dht.clone();
        let has_trackers = !meta.trackers.is_empty();
        let wire_hashes = meta.all_wire_infohashes();
        let boot_override = opts.dht_bootstrap_override.clone();
        // BEP-27: Never leak private torrent infohashes or node IP/port to public Mainline DHT.
        let skip_dht = meta.is_private || matches!(&boot_override, Some(v) if v.is_empty());
        // `--peer` addresses and the peers the target resolved to are offered again each round:
        // a connection that drops (a restart, a network blip, a peer that hung up) is redialed
        // even when no tracker or DHT would name that peer again. Connected peers are skipped.
        let seed_peers = seed_peers.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PULL_REDISCOVERY_INTERVAL);
            let mut first = true;
            loop {
                tick.tick().await;
                if !first && !seed_peers.is_empty() {
                    s_clone.add_peers(seed_peers.iter().copied()).await;
                }
                if has_trackers {
                    let ev = if first {
                        TrackerEvent::Started
                    } else {
                        TrackerEvent::None
                    };
                    let _ = s_clone.announce_trackers(ev).await;
                }
                if !skip_dht {
                    if dht_clone.routing_table_size().await == 0 {
                        match &boot_override {
                            Some(addrs) if !addrs.is_empty() => {
                                let _ = dht_clone.bootstrap(addrs).await;
                            }
                            None => {
                                let _ = dht_clone.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
                            }
                            _ => {}
                        }
                    }
                    for &wh in &wire_hashes {
                        let peers = dht_clone.get_peers(wh).await;
                        if !peers.is_empty() {
                            s_clone.add_peers(peers).await;
                        }
                    }
                }
                first = false;
            }
        })
    }));

    // NAT-to-NAT WebRTC P2P pull fallback: when pulling a public archive via Lattice API (not
    // `--dht` / private / peer-allowlisted) and direct BitTorrent TCP/uTP/LPD peers make no
    // progress, establish a `str0m` WebRTC DataChannel (`pipe-bt-v1`) to a NATed Pipe seeder.
    let (_webrtc_shut_tx, webrtc_shut_rx) = tokio::sync::watch::channel(false);
    let _webrtc_pull_task = AbortOnDrop(
        if needs_network_download
            && !meta.is_private
            && !opts.dht_only
            && opts.allowed_peer_pubkeys.is_empty()
            && !opts.api_url.is_empty()
            && meta.infohash_v2.is_some()
        {
            let sw_w = swarm.clone();
            let api_w = opts.api_url.clone();
            let allow_lb = opts.allow_insecure_loopback_webseed;
            let shut_w = webrtc_shut_rx;
            let has_direct_peers = !seed_peers.is_empty();
            let enable_lpd = opts.enable_lpd;
            Some(tokio::spawn(async move {
                let mut prev_verified = sw_w.stats().await.bytes_verified;
                let mut delay = if has_direct_peers {
                    Duration::from_millis(750)
                } else if enable_lpd {
                    Duration::from_millis(200)
                } else {
                    Duration::ZERO
                };
                loop {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let st = sw_w.stats().await;
                    if st.complete {
                        break;
                    }
                    let made_progress = st.bytes_verified > prev_verified;
                    prev_verified = st.bytes_verified;
                    if st.connected_peers == 0 || !made_progress {
                        let _ = crate::webrtc::pull_swarm_via_webrtc(
                            &api_w,
                            sw_w.clone(),
                            allow_lb,
                            shut_w.clone(),
                        )
                        .await;
                        prev_verified = sw_w.stats().await.bytes_verified;
                    }
                    delay = Duration::from_secs(2);
                }
            }))
        } else {
            None
        },
    );

    struct SyncLeaseOnDrop {
        data_dir: Option<PathBuf>,
        swarm: Arc<crate::swarm::Swarm>,
    }
    impl Drop for SyncLeaseOnDrop {
        fn drop(&mut self) {
            if let Some(ref data_dir) = self.data_dir {
                if let Some(outcome) = self.swarm.webseed_lease_outcome() {
                    let _ =
                        crate::config::StoredSwarmLease::sync_observed_outcome(data_dir, &outcome);
                }
            }
        }
    }
    let _lease_sync_guard = SyncLeaseOnDrop {
        data_dir: opts.data_dir.clone(),
        swarm: swarm.clone(),
    };

    if let Some(cb) = &opts.progress_cb {
        let sw_p = swarm.clone();
        let cb_p = cb.clone();
        let _reporter = AbortOnDrop(Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(200));
            loop {
                tick.tick().await;
                let st = sw_p.stats().await;
                cb_p(&st);
                if st.complete {
                    break;
                }
            }
        })));
        swarm.wait_complete().await;
        drop(_reporter);
        let final_st = swarm.stats().await;
        cb(&final_st);
    } else {
        swarm.wait_complete().await;
    }
    drop(_lease_sync_guard);
    let stats = swarm.stats().await;

    let mut handed_off_to_daemon = false;
    if opts.handoff_to_daemon && opts.include_globs.is_empty() {
        if let Some(ref data_dir) = opts.data_dir {
            let (ns_opt, name_opt, tag_opt) = parse_model_ref(opts.target.trim())
                .map(|(ns, n, t)| (Some(ns), Some(n), t))
                .unwrap_or((None, None, None));
            match handoff_archive_to_daemon(
                data_dir,
                &meta,
                &dest_dir,
                ns_opt.as_deref(),
                name_opt.as_deref(),
                tag_opt.as_deref(),
            )
            .await
            {
                Ok(true) => {
                    handed_off_to_daemon = true;
                    if opts.progress {
                        eprintln!(
                            "Handed off '{}' to running local `pipe bt seed` daemon for background seeding.",
                            meta.name
                        );
                    }
                }
                Ok(false) if !opts.seed_after => {
                    return Err(BtError::Ipc(
                        "no running `pipe bt seed` daemon found for --handoff (start `pipe bt seed` or pass --seed for foreground seeding)".into(),
                    ));
                }
                Ok(false) => {}
                Err(e) => return Err(e),
            }
        }
    }

    if opts.seed_after && !handed_off_to_daemon {
        if !meta.trackers.is_empty() {
            let _ = swarm.announce_trackers(TrackerEvent::Completed).await;
        }
        if !meta.is_private && !matches!(&opts.dht_bootstrap_override, Some(v) if v.is_empty()) {
            for wh in meta.all_wire_infohashes() {
                let _ = dht.announce_peer(wh, node.tcp_addr().port()).await;
            }
        }
        if opts.progress {
            eprintln!(
                "Download verified ({}). Seeding at up to {} until Ctrl+C...",
                crate::config::format_bytes(stats.bytes_verified),
                if opts.max_upload_bps == 0 {
                    "unlimited".into()
                } else {
                    format!("{}/s", crate::config::format_bytes(opts.max_upload_bps))
                }
            );
        }
        wait_termination_signal().await;
    }

    drop(discovery_task);

    let duration_ms = pull_started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    let transferred_bytes = stats
        .bytes_from_p2p
        .saturating_add(stats.bytes_from_webseed);
    let sustained_bps = if duration_ms > 0 && transferred_bytes > 0 {
        ((u128::from(transferred_bytes) * 1000) / u128::from(duration_ms)).min(u128::from(u64::MAX))
            as u64
    } else {
        0
    };

    let infohash_v2 = meta.infohash_v2_hex();
    let infohash_v1 = meta.infohash_v1_hex();
    let files_total = meta.files.len();

    if !opts.disable_telemetry
        && !opts.dht_only
        && !meta.is_private
        && !crate::catalog::pull_telemetry_disabled_by_env()
        && transferred_bytes > 0
    {
        if let Some(ref ih2) = infohash_v2 {
            if let Ok(client) = CatalogClient::new(&opts.api_url) {
                let payload = crate::catalog::PullTelemetryReport {
                    infohash_v2: ih2.clone(),
                    client_kind: "cli_pull".into(),
                    outcome: "completed".into(),
                    ttfb_ms: stats.ttfb_ms,
                    duration_ms,
                    bytes_total: transferred_bytes,
                    bytes_from_p2p: stats.bytes_from_p2p,
                    bytes_from_webseed: stats.bytes_from_webseed,
                    bytes_from_pipe_edge: 0,
                    sustained_bps,
                    peers_connected_max: stats.peers_connected_max.min(u32::MAX as usize) as u32,
                };
                client.send_pull_telemetry(&payload).await;
            }
        }
    }

    Ok(PullReport {
        torrent_name: meta.name,
        infohash_v2,
        infohash_v1,
        output_dir: dest_dir,
        bytes_verified: stats.bytes_verified,
        files_total,
        pieces_verified: stats.have_pieces,
        witness_verified,
        safety,
        resolved_via,
        reused_local_daemon: false,
        handed_off_to_daemon,
        duration_ms,
        ttfb_ms: stats.ttfb_ms,
        bytes_from_p2p: stats.bytes_from_p2p,
        bytes_from_webseed: stats.bytes_from_webseed,
        sustained_bps,
        peers_connected_max: stats.peers_connected_max,
    })
}

async fn resolve_pull_target(
    opts: &PullOptions,
    node: &Arc<SwarmNode>,
    dht: &Arc<DhtNode>,
) -> Result<(TorrentMeta, bool, String, Vec<SocketAddr>)> {
    let target = opts.target.trim();

    // 1. Local `.torrent` file (reject symlinks, non-regular files, and >16 MiB inputs)
    let local_path = Path::new(target);
    if let Ok(md) = tokio::fs::symlink_metadata(local_path).await {
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlinked or non-regular local torrent '{}'",
                local_path.display()
            )));
        }
        let local_buf = local_path.to_path_buf();
        let meta = tokio::task::spawn_blocking(move || -> Result<TorrentMeta> {
            let raw = crate::storage::read_regular_file_bounded_nofollow(
                &local_buf,
                crate::catalog::MAX_TORRENT_BODY_BYTES,
                "torrent",
            )?;
            parse_torrent(&raw)
        })
        .await
        .map_err(|e| BtError::Other(format!("torrent parse task failed: {e}")))??;
        return Ok((meta, false, "local_torrent".into(), Vec::new()));
    }

    // 2. Magnet URI (standalone / zero API)
    if target.starts_with("magnet:?") {
        let allowed_peers =
            crate::peer_tls::parse_allowed_peer_pubkeys(&opts.allowed_peer_pubkeys)?;
        let magnet = MagnetLink::parse(target)?;
        let peers = discover_peers_for_magnet(&magnet, &opts.extra_peers, node, dht, opts).await;
        let meta = node
            .fetch_magnet_metadata_with_policy(
                &magnet,
                &peers,
                Duration::from_secs(10),
                opts.peer_encryption,
                &allowed_peers,
            )
            .await?;
        return Ok((meta, false, "magnet".into(), peers));
    }

    // 3. `namespace/name[@tag]` -> Try Pipe Swarm API first (unless `--dht`), then BEP-44 DHT
    let (ns, name, tag) = parse_model_ref(target).ok_or_else(|| {
        BtError::InvalidTorrent(format!(
            "target '{target}' must be a .torrent path, magnet URI, or namespace/name[@tag]"
        ))
    })?;
    let tag_str = tag.clone().unwrap_or_else(|| "latest".into());
    let cache_dir = opts
        .data_dir
        .clone()
        .unwrap_or_else(crate::config::default_data_dir);
    let mut trusted = TrustedWitnessKeySet::resolve_explicit_or_cached(
        &opts.witness_keys,
        Some(&cache_dir),
        &opts.api_url,
    );

    if !opts.dht_only {
        if let Ok(client) = CatalogClient::new(&opts.api_url) {
            trusted = client
                .resolve_trusted_witness_keys(&opts.witness_keys, Some(&cache_dir))
                .await;
            let mirrors = effective_catalog_mirrors(
                &opts.api_url,
                &opts.catalog_mirrors,
                opts.disable_default_mirrors,
            );
            if let Ok(Some(entry)) = client
                .resolve_model_with_mirrors(&ns, &name, tag.as_deref(), &mirrors)
                .await
            {
                // SECURITY: Fail closed unless a trusted Ed25519 + ML-DSA-65 witness signs the
                // manifest AND binds the exact requested `(namespace, name, tag)` and matches
                // both the catalog entry and `.torrent` infohash_v2/torrent_name/total_bytes.
                let manifest: ModelManifest = client.fetch_manifest(&entry.manifest_url).await?;
                manifest.verify_witnesses_with_pq(
                    &trusted.ed25519_pubkeys,
                    &trusted.pq_pubkey_sha256,
                    trusted.requires_pq(),
                )?;
                let tag_matches = match &tag {
                    Some(req_tag) => manifest.tag.eq_ignore_ascii_case(req_tag),
                    None => {
                        manifest.tag.eq_ignore_ascii_case(&entry.tag)
                            && (manifest.tag.eq_ignore_ascii_case("latest")
                                || manifest.tag.eq_ignore_ascii_case("main"))
                    }
                };
                if manifest.infohash_v2 != entry.infohash_v2
                    || !manifest.namespace.eq_ignore_ascii_case(&ns)
                    || !manifest.name.eq_ignore_ascii_case(&name)
                    || !tag_matches
                    || manifest.total_bytes != entry.total_bytes
                {
                    return Err(BtError::Integrity(
                        "manifest identity (namespace/name/tag/infohash_v2/total_bytes) does not match requested model"
                            .into(),
                    ));
                }
                manifest.verify_for_name_resolution_floating(
                    &trusted,
                    &cache_dir,
                    is_floating_tag_ref(tag.as_deref()),
                )?;
                let raw = client.fetch_torrent(&entry.torrent_url).await?;
                let mut meta = tokio::task::spawn_blocking(move || parse_torrent(&raw))
                    .await
                    .map_err(|e| BtError::Other(format!("torrent parse task failed: {e}")))??;
                if meta.infohash_v2_hex().as_deref() != Some(manifest.infohash_v2.as_str())
                    || meta.name != manifest.torrent_name
                    || meta.total_bytes != manifest.total_bytes
                {
                    return Err(BtError::Integrity(
                        "torrent infohash_v2, name, or total_bytes mismatch against witness-verified manifest"
                            .into(),
                    ));
                }
                // SECURITY: Overwrite unsigned top-level `.torrent` trackers & WebSeeds with
                // the Ed25519 witness-signed manifest values so a poisoned mirror cannot hijack
                // P2P discovery or redirect Paid Turbo leases to unrelated paths.
                meta.trackers = manifest.trackers.clone();
                meta.webseeds = manifest.webseeds.clone();
                return Ok((meta, true, "pipe_api".into(), Vec::new()));
            }
        }
    }

    // Serverless BEP-44 DHT fallback (works with zero DNS / zero HTTP, supports both pipe: and hf: keys)
    // Explicit `--dht` mode (or `PIPE_BT_ALLOW_DHT_ED25519_FALLBACK=1`) allows Ed25519 BEP-44
    // resolution when only zero-ceremony auto-cached PQ pins exist, while still failing closed
    // under strict/explicit PQ policy (`PIPE_BT_REQUIRE_PQ_WITNESS=1` / `PIPE_BT_PQ_WITNESS_KEYS`).
    let require_pq = if opts.dht_only || allow_dht_ed25519_fallback() {
        trusted.requires_strict_pq()
    } else {
        trusted.requires_pq()
    };
    bootstrap_dht_for_pull(dht, opts).await;
    if let Some((ptr, _env, _pk)) = resolve_bep44_with_hf_fallback(
        dht,
        &ns,
        &name,
        tag.as_deref(),
        &trusted.ed25519_pubkeys,
        require_pq,
        &cache_dir,
    )
    .await?
    {
        let magnet = MagnetLink {
            infohash_v2: Some(ptr.infohash_v2),
            infohash_v1: Some(ptr.infohash_v1),
            display_name: Some(format!("{ns}/{name}@{tag_str}")),
            trackers: crate::manifest::DEFAULT_PIPE_TRACKERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            webseeds: Vec::new(),
        };
        let allowed_peers =
            crate::peer_tls::parse_allowed_peer_pubkeys(&opts.allowed_peer_pubkeys)?;
        let peers = discover_peers_for_magnet(&magnet, &opts.extra_peers, node, dht, opts).await;
        let meta = node
            .fetch_magnet_metadata_with_policy(
                &magnet,
                &peers,
                Duration::from_secs(10),
                opts.peer_encryption,
                &allowed_peers,
            )
            .await?;
        return Ok((meta, true, "bep44_dht".into(), peers));
    }

    Err(BtError::Other(format!(
        "model '{ns}/{name}@{tag_str}' not found via Pipe API or BEP-44 DHT"
    )))
}

async fn bootstrap_dht_for_pull(dht: &DhtNode, opts: &PullOptions) {
    if dht.routing_table_size().await > 0 {
        return;
    }
    match &opts.dht_bootstrap_override {
        Some(addrs) if !addrs.is_empty() => {
            let _ = dht.bootstrap(addrs).await;
        }
        Some(_) => {}
        None => {
            let _ = dht.bootstrap_hosts(DEFAULT_DHT_BOOTSTRAP).await;
        }
    }
}

/// Further DHT lookups for a magnet link when the first one and its trackers found no peer.
/// How often a pull announces to its trackers, asks the DHT for peers and redials the peers it
/// was given (`--peer`, or what the target resolved to).
const PULL_REDISCOVERY_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(60)
};
const MAGNET_DHT_RETRIES: u32 = 2;
const MAGNET_DHT_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Look the infohash up in the DHT again, `retries` times at most, `delay` apart, bootstrapping
/// again first while the routing table is empty. A lookup right after bootstrapping can come
/// back empty: the table holds little more than the bootstrap nodes, and a query or answer lost
/// on the way (UDP, not resent) can leave it with nobody to ask.
async fn dht_peers_on_retry(
    dht: &DhtNode,
    opts: &PullOptions,
    info_hash: [u8; 20],
    retries: u32,
    delay: Duration,
) -> Vec<SocketAddr> {
    let nothing_to_bootstrap_from = opts
        .dht_bootstrap_override
        .as_ref()
        .is_some_and(|addrs| addrs.is_empty());
    for _ in 0..retries {
        if nothing_to_bootstrap_from && dht.routing_table_size().await == 0 {
            break;
        }
        tokio::time::sleep(delay).await;
        bootstrap_dht_for_pull(dht, opts).await;
        let peers = dht.get_peers(info_hash).await;
        if !peers.is_empty() {
            return peers;
        }
    }
    Vec::new()
}

async fn discover_peers_for_magnet(
    magnet: &MagnetLink,
    extra: &[SocketAddr],
    node: &SwarmNode,
    dht: &DhtNode,
    opts: &PullOptions,
) -> Vec<SocketAddr> {
    let mut peers = extra.to_vec();
    if peers.is_empty() {
        let hashes = magnet.all_wire_infohashes();
        // BEP-27 / private peer-pinned pulls (`--allow-peer`): never broadcast the magnet's
        // infohashes onto public Mainline DHT routers before fetching metadata; rely strictly on
        // explicit `--peer` addresses and `&tr=` trackers.
        let skip_dht = !opts.allowed_peer_pubkeys.is_empty();
        if !skip_dht {
            bootstrap_dht_for_pull(dht, opts).await;
            let dht_lists =
                futures_util::future::join_all(hashes.iter().copied().map(|wh| dht.get_peers(wh)))
                    .await;
            for list in dht_lists {
                for addr in list {
                    if !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
            }
        }
        pipe_pq::tls::install_default();
        let http_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(6));
        let http_opt = if opts.allow_insecure_loopback_webseed {
            http_builder.dns_resolver(Arc::new(crate::webseed::LoopbackOrPublicDnsResolver))
        } else {
            http_builder.dns_resolver(Arc::new(crate::webseed::PublicDnsResolver))
        }
        .build()
        .ok();
        if let Some(http) = http_opt {
            let udp_mux = node.udp_mux();
            let advertised_port = node.advertised_port();
            let allow_private = opts.allow_insecure_loopback_webseed;
            let mut futs = Vec::new();
            for &wh in &hashes {
                let req = crate::tracker::AnnounceRequest {
                    info_hash: wh,
                    peer_id: node.peer_id(),
                    port: advertised_port,
                    uploaded: 0,
                    downloaded: 0,
                    left: 1,
                    event: TrackerEvent::Started,
                };
                for tr in &magnet.trackers {
                    let req_c = req.clone();
                    let http_c = http.clone();
                    let mux_c = udp_mux.clone();
                    let tr_s = tr.clone();
                    futs.push(async move {
                        crate::tracker::announce_with_options(
                            &tr_s,
                            &req_c,
                            Some(&mux_c),
                            &http_c,
                            Duration::from_secs(4),
                            allow_private,
                        )
                        .await
                    });
                }
            }
            for resp in futures_util::future::join_all(futs)
                .await
                .into_iter()
                .flatten()
            {
                for addr in resp.peers {
                    if !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
            }
        }
        if peers.is_empty() && !skip_dht {
            for &wh in &hashes {
                for addr in
                    dht_peers_on_retry(dht, opts, wh, MAGNET_DHT_RETRIES, MAGNET_DHT_RETRY_DELAY)
                        .await
                {
                    if !peers.contains(&addr) {
                        peers.push(addr);
                    }
                }
                if !peers.is_empty() {
                    break;
                }
            }
        }
    }
    peers
}

/// Validate that an unsigned catalog-supplied BEP-44 record is signed by a trusted witness key
/// and points to `expected_infohash_v2` before storing or republishing it onto Mainline DHT.
fn validate_trusted_bep44_for_manifest(
    env: &crate::manifest::Bep44Envelope,
    expected_infohash_v2: &str,
    trusted_witnesses: &[String],
) -> Option<crate::manifest::Bep44Envelope> {
    let env_pk = crate::manifest::parse_hex_32(&env.public_key_hex).ok()?;
    let trusted_hit = trusted_witnesses
        .iter()
        .filter_map(|k| crate::manifest::parse_hex_32(k).ok())
        .any(|pk| pk == env_pk);
    if !trusted_hit {
        return None;
    }
    let (_, _, val_bytes) = env.verify().ok()?;
    let ptr = crate::manifest::Bep44Pointer::decode_bencode(&val_bytes).ok()?;
    if !hex::encode(ptr.infohash_v2).eq_ignore_ascii_case(expected_infohash_v2) {
        return None;
    }
    Some(env.clone())
}

/// Reclaim abandoned `cross-seed-staging` subdirectories left behind by crashed imports once
/// their modification timestamp is older than 1 hour (never following symlinks).
fn sweep_stale_cross_seed_staging(data_dir: &Path) {
    const STALE_STAGE_AGE: Duration = Duration::from_secs(3600);
    let stage_base = data_dir.join("cross-seed-staging");
    let Ok(base_md) = fs::symlink_metadata(&stage_base) else {
        return;
    };
    if base_md.file_type().is_symlink() || !base_md.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&stage_base) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        let is_stale = md
            .modified()
            .ok()
            .and_then(|mt| now.duration_since(mt).ok())
            .is_some_and(|age| age >= STALE_STAGE_AGE);
        if !is_stale {
            continue;
        }
        if md.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else if md.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
}

pub fn parse_model_ref(raw: &str) -> Option<(String, String, Option<String>)> {
    let (base, tag) = match raw.split_once('@') {
        Some((b, t)) if !t.is_empty() => (b, Some(t.to_owned())),
        _ => (raw, None),
    };
    let (ns, name) = base.split_once('/')?;
    if ns.is_empty() || name.is_empty() || name.contains('/') {
        return None;
    }
    Some((ns.to_owned(), name.to_owned(), tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{bep44_salt, Bep44Envelope, Bep44Pointer};
    use crate::pack::{pack_path, ArchiveSource, PackOptions};
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    #[tokio::test]
    async fn daemon_reconciles_signed_catalog_downloads_webseed_and_preserves_delisted() {
        let server = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..48 * 1024).map(|i| (i % 197) as u8).collect();
        fs::write(src.path().join("model.gguf"), &weights).unwrap();

        let mut packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "coder".into(),
                tag: "latest".into(),
                revision: Some("rev1234567890".into()),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", server.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let witness_key = SigningKey::from_bytes(&[17u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        packed
            .manifest
            .sign_witness("pipe-test", &witness_key)
            .unwrap();

        let ih2 = packed.manifest.infohash_v2.clone();
        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "coder".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed.manifest.revision.clone(),
            torrent_name: packed.manifest.torrent_name.clone(),
            infohash_v2: ih2.clone(),
            infohash_v1: packed.manifest.infohash_v1.clone(),
            total_bytes: packed.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 0,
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
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed.manifest))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed.torrent_bytes.clone()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .mount(&server)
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
            .mount(&server)
            .await;

        let data_dir = tempfile::tempdir().unwrap();
        let cfg = BtConfig {
            data_dir: data_dir.path().to_path_buf(),
            listen_port: 0,
            api_url: server.uri(),
            storage_budget_bytes: 10 * 1024 * 1024,
            min_free_space_bytes: 0,
            min_free_percent: 0.0,
            witness_keys: vec![witness_pk.clone()],
            ..BtConfig::default()
        };

        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: cfg,
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();

        let rec = daemon.reconcile_once().await.unwrap();
        assert_eq!(rec["adopted"], json!([ih2]));

        // Wait for WebSeed hydration inside the daemon to finish
        let sw = daemon.active_swarms.get(&ih2).unwrap().clone();
        tokio::time::timeout(Duration::from_secs(8), sw.wait_complete())
            .await
            .expect("daemon adoption download timed out");

        let status = daemon.status_json().await.unwrap();
        assert_eq!(status["swarms"][0]["live"]["complete"], true);

        // Now test serverless BEP-44 pull end-to-end against this seeder!
        let dht_boot_ch = crate::udp_mux::UdpMux::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let boot_dht = DhtNode::start(dht_boot_ch.mux.clone(), dht_boot_ch.dht_rx);
        daemon
            .dht()
            .unwrap()
            .bootstrap(&[boot_dht.local_addr()])
            .await;
        daemon
            .dht()
            .unwrap()
            .announce_peer(sw.wire_infohash(), daemon.node().unwrap().tcp_addr().port())
            .await;

        let ptr = Bep44Pointer::from_manifest(&packed.manifest).unwrap();
        let salt = bep44_salt("pipe:acme/coder:latest");
        let env =
            Bep44Envelope::sign(&witness_key, &salt, 1, &ptr.encode_bencode().unwrap()).unwrap();
        daemon.dht().unwrap().put_mutable(&env).await.unwrap();

        let pull_dir = tempfile::tempdir().unwrap();
        let mut pull_opts = PullOptions::new("acme/coder@latest", pull_dir.path().to_path_buf());
        pull_opts.dht_only = true;
        pull_opts.allow_webseed = false;
        pull_opts.witness_keys = vec![witness_pk];
        pull_opts.dht_bootstrap_override = Some(vec![boot_dht.local_addr()]);
        let report = pull_archive(pull_opts).await.unwrap();
        assert_eq!(report.resolved_via, "bep44_dht");
        assert!(report.witness_verified);
        assert_eq!(
            fs::read(pull_dir.path().join("model.gguf")).unwrap(),
            weights
        );

        // Delisted from the catalog (a takedown, or the model made private): the node stops
        // serving the archive at once and keeps its files.
        let weight_dir = daemon.resolve_weight_dir(&ih2, &packed.manifest.torrent_name);
        let mount_catalog = |items: Vec<SwarmCatalogEntry>| {
            let server = &server;
            let manifest = packed.manifest.clone();
            let torrent_bytes = packed.torrent_bytes.clone();
            let ih2 = ih2.clone();
            async move {
                server.reset().await;
                Mock::given(method("GET"))
                    .and(path("/v1/models/swarm"))
                    .respond_with(
                        ResponseTemplate::new(200).set_body_json(json!({ "items": items })),
                    )
                    .mount(server)
                    .await;
                Mock::given(method("GET"))
                    .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
                    .respond_with(ResponseTemplate::new(200).set_body_json(&manifest))
                    .mount(server)
                    .await;
                Mock::given(method("GET"))
                    .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(torrent_bytes))
                    .mount(server)
                    .await;
            }
        };
        mount_catalog(Vec::new()).await;
        let rec = daemon.reconcile_once().await.unwrap();
        assert_eq!(rec["marked_delisted"], json!([ih2]));
        assert!(!daemon.active_swarms.contains_key(&ih2));
        let status = daemon.status_json().await.unwrap();
        assert_eq!(status["swarms"][0]["delisted_remote"], true);
        assert_eq!(status["swarms"][0]["live"]["active"], false);
        assert_eq!(fs::read(weight_dir.join("model.gguf")).unwrap(), weights);

        // Listed again: served again from the same files, without fetching them again.
        mount_catalog(vec![entry.clone()]).await;
        daemon.reconcile_once().await.unwrap();
        let status = daemon.status_json().await.unwrap();
        assert_eq!(status["swarms"][0]["delisted_remote"], false);
        assert_eq!(status["swarms"][0]["live"]["complete"], true);
        assert_eq!(status["swarms"][0]["live"]["bytes_downloaded"], 0);

        boot_dht.shutdown().await;
        dht_boot_ch.mux.shutdown().await;
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn a_magnet_pull_asks_the_dht_again_when_the_first_lookup_finds_nobody() {
        use crate::udp_mux::UdpMux;
        // A bootstrap node that is not up yet: the first bootstrap and lookup find nobody.
        let boot_addr = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let client_ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let client = DhtNode::start(client_ch.mux.clone(), client_ch.dht_rx);
        let out = tempfile::tempdir().unwrap();
        let mut opts = PullOptions::new("magnet:?xt=urn:btmh:1220", out.path().to_path_buf());
        opts.dht_bootstrap_override = Some(vec![boot_addr]);
        let info_hash = [0x5au8; 20];
        bootstrap_dht_for_pull(&client, &opts).await;
        assert!(client.get_peers(info_hash).await.is_empty());

        // It comes up, and a seeder announces through it.
        let boot_ch = UdpMux::bind(boot_addr).await.unwrap();
        let boot = DhtNode::start(boot_ch.mux.clone(), boot_ch.dht_rx);
        let seeder_ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let seeder = DhtNode::start(seeder_ch.mux.clone(), seeder_ch.dht_rx);
        assert!(seeder.bootstrap(&[boot.local_addr()]).await >= 1);
        assert!(boot.bootstrap(&[seeder.local_addr()]).await >= 1);
        assert!(seeder.announce_peer(info_hash, 16999).await >= 1);

        let peers =
            dht_peers_on_retry(&client, &opts, info_hash, 2, Duration::from_millis(50)).await;
        assert!(
            peers.iter().any(|p| p.port() == 16999),
            "the retry finds the seeder: {peers:?}"
        );

        // With nothing to bootstrap from and an empty table, it does not wait to fail.
        let lone_ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let lone = DhtNode::start(lone_ch.mux.clone(), lone_ch.dht_rx);
        opts.dht_bootstrap_override = Some(vec![]);
        let started = std::time::Instant::now();
        assert!(
            dht_peers_on_retry(&lone, &opts, info_hash, 2, Duration::from_secs(5))
                .await
                .is_empty()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_pull_dials_its_peer_again_after_losing_it() {
        // The pull's only peer hangs up part-way (it restarted, or dropped the connection) and
        // no tracker or DHT will name it again: the pull keeps offering it and finishes once it
        // is back.
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                trackers: Vec::new(),
                webseeds: Vec::new(),
                override_piece_length: Some(256 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let work = tempfile::tempdir().unwrap();
        let torrent = work.path().join("model.torrent");
        fs::write(&torrent, &packed.torrent_bytes).unwrap();
        let cfg = SwarmConfig {
            allow_webseed: false,
            ..SwarmConfig::default()
        };
        // 1 MB/s: the download takes a few seconds.
        let first = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 1_000_000, 0)
            .await
            .unwrap()
            .node;
        let peer = first.tcp_addr();
        first
            .add_torrent(packed.meta.clone(), src.path(), &[], cfg.clone())
            .await
            .unwrap();

        let mut opts = PullOptions::new(torrent.to_str().unwrap(), work.path().join("out"));
        opts.data_dir = Some(work.path().join("data"));
        opts.extra_peers = vec![peer];
        opts.allow_webseed = false;
        opts.api_url = "http://127.0.0.1:9".into();
        opts.disable_default_mirrors = true;
        opts.dht_bootstrap_override = Some(vec![]);
        let pull = tokio::spawn(pull_archive(opts));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        first.shutdown().await;
        tokio::time::sleep(PULL_REDISCOVERY_INTERVAL * 2).await;
        assert!(!pull.is_finished(), "the seeder went away part-way");

        let back = SwarmNode::bind(peer, 0, 0).await.unwrap().node;
        back.add_torrent(packed.meta.clone(), src.path(), &[], cfg)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), pull)
            .await
            .expect("the pull never dialed its peer again")
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read(work.path().join("out/model.gguf")).unwrap(),
            weights
        );
        back.shutdown().await;
    }

    #[test]
    fn past_the_heartbeat_cap_archives_are_reported_in_turns() {
        let archives: Vec<String> = (0..1100).map(|i| format!("{i:064x}")).collect();
        let mut offset = 0;

        // Within the cap: all of them, and the turn does not move.
        let all = heartbeat_report_turn(archives[..512].iter(), 512, &mut offset);
        assert_eq!((all.len(), offset), (512, 0));

        // Past it: 512 at a time, in order, wrapping around, so three turns cover all 1100.
        let mut seen: HashMap<&String, u32> = HashMap::new();
        for _ in 0..3 {
            let turn = heartbeat_report_turn(archives.iter().rev(), 512, &mut offset);
            assert_eq!(turn.len(), 512);
            for ih in turn {
                *seen.entry(ih).or_default() += 1;
            }
        }
        assert_eq!(seen.len(), 1100);
        // 3 x 512 = 1536 reports: 436 archives reported twice, the rest once.
        assert_eq!(seen.values().filter(|n| **n == 2).count(), 436);
        // The next turn starts where the third left off.
        assert_eq!(offset % 1100, 436);
    }

    #[tokio::test]
    async fn a_refused_heartbeat_keeps_its_uploads_and_retry_after_paces_only_the_next_one() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
            .mount(&server)
            .await;
        // The first heartbeat is refused with a Retry-After; every later one is accepted.
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "30"))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .mount(&server)
            .await;

        // The node serves a local archive whose files are already in place.
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..1024 * 1024).map(|i| (i % 253) as u8).collect();
        fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                trackers: Vec::new(),
                webseeds: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();
        let data_dir = tempfile::tempdir().unwrap();
        let weight_dir =
            BtConfig::archive_weight_dir(data_dir.path(), &ih2, &packed.manifest.torrent_name);
        fs::create_dir_all(&weight_dir).unwrap();
        fs::write(weight_dir.join("model.gguf"), &weights).unwrap();
        let torrent_dir = tempfile::tempdir().unwrap();
        fs::write(
            torrent_dir.path().join("model.torrent"),
            &packed.torrent_bytes,
        )
        .unwrap();
        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: BtConfig {
                data_dir: data_dir.path().to_path_buf(),
                listen_port: 0,
                api_url: server.uri(),
                storage_budget_bytes: 10 * 1024 * 1024,
                min_free_space_bytes: 0,
                min_free_percent: 0.0,
                disable_default_mirrors: true,
                ..BtConfig::default()
            },
            torrent_dir: Some(torrent_dir.path().to_path_buf()),
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();
        let sw = daemon.active_swarms.get(&ih2).cloned().expect("serving");
        assert!(sw.stats().await.complete);

        // A client downloads it: the node uploads.
        let client = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dst = tempfile::tempdir().unwrap();
        let download = client
            .add_torrent(
                packed.meta.clone(),
                dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let peer_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            daemon.node().unwrap().tcp_addr().port(),
        );
        download.add_peers([peer_addr]).await;
        tokio::time::timeout(Duration::from_secs(10), download.wait_complete())
            .await
            .expect("download timed out");
        let uploaded = sw.stats().await.bytes_uploaded;
        assert!(uploaded >= weights.len() as u64);

        // Refused: the server's Retry-After paces the next attempt.
        let _ = daemon.reconcile_once().await;
        assert_eq!(daemon.heartbeat_spacing, Duration::from_secs(30));
        // That attempt is accepted: it reports the uploads the refused one carried, and the
        // spacing returns to normal.
        daemon.last_heartbeat_sent = Some(std::time::Instant::now() - Duration::from_secs(31));
        let _ = daemon.reconcile_once().await;
        assert_eq!(daemon.heartbeat_spacing, Duration::ZERO);
        // The next one reports only what is new since the accepted one: nothing.
        let _ = daemon.reconcile_once().await;

        fn delta_for(v: &Value, ih2: &str) -> Option<u64> {
            match v {
                Value::Object(m) if m.get("infohash_v2").and_then(Value::as_str) == Some(ih2) => {
                    m.get("bytes_uploaded_delta").and_then(Value::as_u64)
                }
                Value::Object(m) => m.values().find_map(|x| delta_for(x, ih2)),
                Value::Array(a) => a.iter().find_map(|x| delta_for(x, ih2)),
                _ => None,
            }
        }
        let deltas: Vec<Option<u64>> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/v1/models/swarm/heartbeat")
            .map(|r| delta_for(&serde_json::from_slice(&r.body).unwrap(), &ih2))
            .collect();
        assert_eq!(
            deltas,
            vec![Some(uploaded), Some(uploaded), Some(0)],
            "refused, then accepted with the same uploads, then nothing new"
        );
        client.shutdown().await;
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn daemon_answers_status_and_stop_while_the_control_plane_hangs() {
        use crate::ipc::{IncomingIpcCommand, IpcRequest, IpcResponse};
        use tokio::sync::oneshot;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items": []}))
                    .set_delay(Duration::from_secs(6)),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .mount(&server)
            .await;
        let data_dir = tempfile::tempdir().unwrap();
        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: BtConfig {
                data_dir: data_dir.path().to_path_buf(),
                listen_port: 0,
                api_url: server.uri(),
                storage_budget_bytes: 10 * 1024 * 1024,
                min_free_space_bytes: 0,
                min_free_percent: 0.0,
                disable_default_mirrors: true,
                ..BtConfig::default()
            },
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();
        let (tx, rx) = mpsc::channel(8);
        daemon.ipc_rx = Some(rx);
        let operator = tokio::spawn(async move {
            let ask = |request| {
                let (respond, reply) = oneshot::channel();
                tx.try_send(IncomingIpcCommand { request, respond })
                    .unwrap();
                reply
            };
            // Unanswered requests fail the test instead of hanging it.
            let within = |reply: oneshot::Receiver<IpcResponse>| async move {
                match tokio::time::timeout(Duration::from_secs(3), reply).await {
                    Ok(Ok(resp)) => Some(resp),
                    _ => None,
                }
            };
            tokio::time::sleep(Duration::from_millis(500)).await;
            let asked = std::time::Instant::now();
            let status = within(ask(IpcRequest::Status)).await;
            let status_took = asked.elapsed();
            let unpin = ask(IpcRequest::Unpin {
                id: "nothing".into(),
            });
            let stop = within(ask(IpcRequest::Stop)).await;
            (status, status_took, unpin, stop)
        });

        // The catalog request takes 6 s; the operator is answered meanwhile.
        let out = daemon.reconcile_once().await.unwrap();
        let (status, status_took, mut unpin, stop) = operator.await.unwrap();
        assert!(matches!(status, Some(IpcResponse::Ok { .. })), "{status:?}");
        assert!(
            status_took < Duration::from_secs(2),
            "status took {status_took:?}"
        );
        assert!(matches!(stop, Some(IpcResponse::Ok { .. })), "{stop:?}");
        // `stop` ends the reconciliation before its heartbeat; `unpin` waits for the main loop.
        assert_eq!(out["stopping"], true);
        assert!(daemon.stop_requested);
        assert!(unpin.try_recv().is_err());
        assert_eq!(daemon.deferred_ipc.len(), 1);
        let heartbeats = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/v1/models/swarm/heartbeat")
            .count();
        assert_eq!(heartbeats, 0);
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn daemon_scrub_finds_silent_damage_and_fetches_only_the_damaged_piece() {
        const PIECE: usize = 32 * 1024;
        let server = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..3 * PIECE).map(|i| (i % 197) as u8).collect();
        fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let mut packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "coder".into(),
                tag: "latest".into(),
                revision: Some("rev1234567890".into()),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", server.uri())],
                override_piece_length: Some(PIECE as u64),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let witness_key = SigningKey::from_bytes(&[17u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        packed
            .manifest
            .sign_witness("pipe-test", &witness_key)
            .unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();
        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "coder".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed.manifest.revision.clone(),
            torrent_name: packed.manifest.torrent_name.clone(),
            infohash_v2: ih2.clone(),
            infohash_v1: packed.manifest.infohash_v1.clone(),
            total_bytes: packed.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 0,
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
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed.manifest))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed.torrent_bytes.clone()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/models/swarm/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .mount(&server)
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
            .mount(&server)
            .await;

        let data_dir = tempfile::tempdir().unwrap();
        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: BtConfig {
                data_dir: data_dir.path().to_path_buf(),
                listen_port: 0,
                api_url: server.uri(),
                storage_budget_bytes: 10 * 1024 * 1024,
                min_free_space_bytes: 0,
                min_free_percent: 0.0,
                witness_keys: vec![witness_pk],
                ..BtConfig::default()
            },
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();
        assert_eq!(
            daemon.reconcile_once().await.unwrap()["adopted"],
            json!([ih2])
        );
        let sw = daemon.active_swarms.get(&ih2).unwrap().clone();
        tokio::time::timeout(Duration::from_secs(8), sw.wait_complete())
            .await
            .expect("adoption download timed out");
        // Just adopted (every piece was hashed as it arrived): no scrub is due.
        daemon.reconcile_once().await.unwrap();
        assert!(daemon.scrub.is_none());
        let status = daemon.status_json().await.unwrap();
        assert_eq!(status["scrub"]["interval_days"], 14);
        assert!(status["scrub"]["running"].is_null());

        async fn fetched_ranges(server: &MockServer) -> Vec<String> {
            let requests = server.received_requests().await.unwrap();
            requests
                .iter()
                .filter(|r| r.url.path() == "/blobs/model.gguf")
                .map(|r| r.headers.get("range").unwrap().to_str().unwrap().to_owned())
                .collect()
        }
        let fetched_before = fetched_ranges(&server).await.len();

        // Bit rot in the middle piece: size and mtime unchanged, so the fast-resume snapshot and
        // a restart cannot see it.
        let weight_dir = daemon.resolve_weight_dir(&ih2, &packed.manifest.torrent_name);
        let gguf = weight_dir.join("model.gguf");
        let mtime = fs::metadata(&gguf).unwrap().modified().unwrap();
        let mut rotten = weights.clone();
        rotten[PIECE + 100] ^= 0xff;
        fs::write(&gguf, &rotten).unwrap();
        fs::File::options()
            .write(true)
            .open(&gguf)
            .unwrap()
            .set_modified(mtime)
            .unwrap();

        // Held longer than the scrub interval: the next reconcile starts a scrub, which runs while
        // the swarm keeps serving.
        daemon.state.archives.get_mut(&ih2).unwrap().adopted_at =
            Utc::now() - chrono::Duration::days(15);
        daemon.reconcile_once().await.unwrap();
        assert_eq!(daemon.scrub.as_ref().map(|s| s.ih.as_str()), Some(&*ih2));
        tokio::time::timeout(Duration::from_secs(10), daemon.scrub_done.notified())
            .await
            .expect("scrub timed out");
        daemon.finish_scrub().await;
        assert!(daemon.scrub.is_none());
        let scrubbed_at = daemon.state.archives[&ih2]
            .scrubbed_at
            .expect("scrub recorded");
        assert_eq!(
            PersistedDaemonState::load(data_dir.path())
                .unwrap()
                .archives[&ih2]
                .scrubbed_at,
            Some(scrubbed_at),
            "kept across restarts"
        );

        // The damaged piece was fetched again, and only that piece.
        let sw = daemon.active_swarms.get(&ih2).unwrap().clone();
        tokio::time::timeout(Duration::from_secs(8), sw.wait_complete())
            .await
            .expect("repair download timed out");
        assert_eq!(fs::read(&gguf).unwrap(), weights);
        // Ask the server, not the swarm's own counter: on a slow disk the running swarm repairs the
        // piece before its restart, and the restarted one then has nothing left to download.
        let fetched = fetched_ranges(&server).await.split_off(fetched_before);
        let damaged = format!("bytes={PIECE}-{}", 2 * PIECE - 1);
        assert!(
            !fetched.is_empty() && fetched.iter().all(|range| *range == damaged),
            "{fetched:?}"
        );

        // Not due again for another interval.
        daemon.reconcile_once().await.unwrap();
        assert!(daemon.scrub.is_none());

        // An operator can ask for one at any time; nothing to repair this time.
        assert!(daemon.request_scrub(Some("acme/unknown")).await.is_err());
        let reply = daemon
            .request_scrub(Some("acme/coder@latest"))
            .await
            .unwrap();
        assert_eq!(reply["queued"], json!([ih2]));
        assert_eq!(reply["scrub"]["running"]["infohash_v2"], json!(ih2));
        assert_eq!(reply["scrub"]["running"]["total_pieces"], 3);
        tokio::time::timeout(Duration::from_secs(10), daemon.scrub_done.notified())
            .await
            .expect("requested scrub timed out");
        daemon.finish_scrub().await;
        assert!(daemon.state.archives[&ih2].scrubbed_at.unwrap() >= scrubbed_at);
        assert!(
            Arc::ptr_eq(&daemon.active_swarms[&ih2], &sw),
            "a clean scrub leaves the swarm running"
        );

        // The scrub thread signals a moment before its handle reports finished; the main loop
        // can wake in between. A scrub whose outcome is in is recorded then, not at the next
        // poll.
        let previous = daemon.state.archives[&ih2].scrubbed_at;
        daemon.request_scrub(None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), daemon.scrub_done.notified())
            .await
            .expect("requested scrub timed out");
        daemon.scrub.as_mut().unwrap().task =
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(500)));
        daemon.finish_scrub().await;
        assert!(daemon.scrub.is_none(), "recorded without waiting");
        assert!(daemon.state.archives[&ih2].scrubbed_at > previous);

        // A scrub whose swarm restarts meanwhile (here: slowed to 1 KiB/s) is dropped, not
        // recorded, and stays due.
        let before = daemon.state.archives[&ih2].scrubbed_at;
        daemon.cfg.scrub_max_read_bps = 1024;
        daemon.request_scrub(None).await.unwrap();
        assert!(daemon.scrub.is_some());
        daemon.restart_swarm(&ih2, false).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), daemon.scrub_done.notified())
            .await
            .expect("a revoked scrub must stop promptly");
        daemon.finish_scrub().await;
        assert!(daemon.scrub.is_none());
        assert_eq!(daemon.state.archives[&ih2].scrubbed_at, before);

        // A full re-hash on restart (what a failed storage challenge triggers) counts as a scrub.
        daemon.restart_swarm(&ih2, true).await.unwrap();
        assert!(daemon.state.archives[&ih2].scrubbed_at > before);

        daemon.shutdown().await;
    }

    #[test]
    fn rebalancing_evidence_survives_a_restart_and_needs_real_volume() {
        const MIB: u64 = 1024 * 1024;
        let data_dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let mut state = PersistedDaemonState {
            schema_version: 1,
            ..PersistedDaemonState::default()
        };
        for ih in ["served", "crawled"] {
            state.archives.insert(
                ih.into(),
                ManagedArchive {
                    infohash_v2: ih.into(),
                    infohash_v1: String::new(),
                    torrent_name: ih.into(),
                    namespace: "acme".into(),
                    name: ih.into(),
                    tag: "latest".into(),
                    total_bytes: 4 * 1024 * MIB,
                    pinned: false,
                    is_private: false,
                    delisted_remote: false,
                    adopted_at: now - chrono::Duration::days(10),
                    bep44_record: None,
                    slice_files: Vec::new(),
                    scrubbed_at: None,
                },
            );
        }
        // Seven hours of 5-minute samples: `crawled` hands out a 16 KiB block every time (it
        // used to count as "recently uploaded" on the strength of any byte), `served` really
        // served 64 MiB per sample during the last hour.
        let mut t = now - chrono::Duration::hours(7);
        while t <= now {
            state
                .upload_ledger
                .begin_sample(t, UPLOAD_SAMPLE_MAX_GAP_SECS);
            state.upload_ledger.record("crawled", 16 * 1024, t);
            if now - t < chrono::Duration::hours(1) {
                state.upload_ledger.record("served", 64 * MIB, t);
            }
            t += chrono::Duration::minutes(5);
        }
        state.note_rebalance_eviction("evicted", now - chrono::Duration::hours(2), 86_400);
        state.save(data_dir.path()).unwrap();

        // The evidence is read back after a restart (it used to live only in memory, so the
        // first reconcile after a restart saw none).
        let restarted = PersistedDaemonState::load(data_dir.path()).unwrap();
        let evidence = restarted.local_swarm_evidence(now);
        assert!(!evidence.upload_window_incomplete);
        assert_eq!(
            evidence.last_upload_at.keys().collect::<Vec<_>>(),
            vec!["served"]
        );
        assert!(evidence.rebalance_evicted_at.contains_key("evicted"));

        // A state file written before the evidence was persisted loads, and the node does not
        // read the missing evidence as "nobody uses these archives".
        fs::write(
            BtConfig::state_path(data_dir.path()),
            br#"{"schema_version":1,"archives":{}}"#,
        )
        .unwrap();
        let upgraded = PersistedDaemonState::load(data_dir.path()).unwrap();
        assert!(upgraded.local_swarm_evidence(now).upload_window_incomplete);
    }

    #[tokio::test]
    async fn pull_refuses_code_bearing_files_unless_the_user_selects_safe_ones_or_opts_in() {
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("model.safetensors"), vec![0x11u8; 40_000]).unwrap();
        fs::write(src.path().join("config.json"), b"{}").unwrap();
        fs::write(src.path().join("training_args.bin"), vec![0x80u8; 600]).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "mixed".into(),
                trackers: vec![],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let meta = crate::pack::parse_torrent(&packed.torrent_bytes).unwrap();
        assert_eq!(
            pull_selected_paths(&meta, &["*.safetensors".into(), "opt:config.json".into()]).len(),
            2
        );
        let torrent_dir = tempfile::tempdir().unwrap();
        let torrent = torrent_dir.path().join("mixed.torrent");
        fs::write(&torrent, &packed.torrent_bytes).unwrap();

        let pull = |include: Vec<String>, allow: bool| {
            let torrent = torrent.display().to_string();
            async move {
                let out = tempfile::tempdir().unwrap();
                let mut opts = PullOptions::new(torrent, out.path().to_path_buf());
                opts.include_globs = include;
                opts.allow_unsafe_formats = allow;
                opts.allow_webseed = false;
                opts.dht_bootstrap_override = Some(vec![]);
                // No peer holds the data, so a pull that gets past the format check never
                // finishes; only how it ends matters here.
                match tokio::time::timeout(Duration::from_millis(1500), pull_archive(opts)).await {
                    Ok(Err(e)) => Some(e.to_string()),
                    _ => None,
                }
            }
        };
        let refused = pull(vec![], false)
            .await
            .expect("the whole archive must be refused");
        assert!(
            refused.contains("refusing to download") && refused.contains("training_args.bin"),
            "{refused}"
        );
        assert!(!refused.contains("model.safetensors"), "{refused}");
        for (include, allow) in [(vec!["*.safetensors".to_owned()], false), (vec![], true)] {
            let outcome = pull(include.clone(), allow).await;
            assert!(
                outcome
                    .as_deref()
                    .is_none_or(|e| !e.contains("refusing to download")),
                "include {include:?} allow {allow}: {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn pull_archive_fails_closed_on_unsigned_catalog_manifest() {
        let server = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("model.gguf"), vec![0x33u8; 40_000]).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "unsigned".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", server.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();
        let entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "unsigned".into(),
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
            witnesses: Vec::new(),
        };
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [entry]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed.manifest))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed.torrent_bytes.clone()))
            .mount(&server)
            .await;

        let out_dir = tempfile::tempdir().unwrap();
        let mut opts = PullOptions::new("acme/unsigned@latest", out_dir.path().to_path_buf());
        opts.api_url = server.uri();
        opts.dht_bootstrap_override = Some(vec![]);
        opts.witness_keys = vec!["11".repeat(32)];
        let err = pull_archive(opts)
            .await
            .expect_err("unsigned catalog manifest must fail closed");
        assert!(
            matches!(err, BtError::Witness(_)),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn pull_archive_rejects_cross_model_manifest_substitution_and_untrusted_bep44() {
        let server = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("model.gguf"), vec![0x44u8; 40_000]).unwrap();

        // Witness legitimately signs Model B (`acme/model-b@latest`).
        let mut packed_b = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "model-b".into(),
                tag: "latest".into(),
                trackers: vec![],
                webseeds: vec![format!("{}/blobs/", server.uri())],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let witness_key = SigningKey::from_bytes(&[23u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        packed_b.manifest.sign_witness("w1", &witness_key).unwrap();
        let ih2_b = packed_b.manifest.infohash_v2.clone();

        // Compromised catalog answers lookup for `acme/model-a@latest` by pointing to Model B's
        // validly signed manifest & `.torrent`!
        let spoofed_entry = SwarmCatalogEntry {
            namespace: "acme".into(),
            name: "model-a".into(),
            tag: "latest".into(),
            tags: vec![],
            revision: packed_b.manifest.revision.clone(),
            torrent_name: packed_b.manifest.torrent_name.clone(),
            infohash_v2: ih2_b.clone(),
            infohash_v1: packed_b.manifest.infohash_v1.clone(),
            total_bytes: packed_b.manifest.total_bytes,
            priority_tier: 0,
            active_seeders: 1,
            formats: vec!["gguf".into()],
            safety: packed_b.manifest.safety.clone(),
            torrent_url: format!("/v1/models/swarm/{ih2_b}.torrent"),
            manifest_url: format!("/v1/models/swarm/{ih2_b}.manifest.json"),
            magnet_uri: packed_b.magnet_uri.clone(),
            webseeds: packed_b.manifest.webseeds.clone(),
            bep44_record: None,
            witnesses: packed_b.manifest.witnesses.clone(),
        };
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"items": [spoofed_entry]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2_b}.manifest.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packed_b.manifest))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/models/swarm/{ih2_b}.torrent")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(packed_b.torrent_bytes.clone()))
            .mount(&server)
            .await;

        let out_dir = tempfile::tempdir().unwrap();
        let mut opts = PullOptions::new("acme/model-a@latest", out_dir.path().to_path_buf());
        opts.api_url = server.uri();
        opts.dht_bootstrap_override = Some(vec![]);
        opts.witness_keys = vec![witness_pk.clone()];
        let err = pull_archive(opts)
            .await
            .expect_err("cross-model witness-signed substitution must be rejected");
        assert!(
            matches!(err, BtError::Integrity(_)),
            "expected Integrity error, got {err}"
        );

        // BEP-44 record validation: untrusted key or mismatched infohash must be dropped.
        let ptr = Bep44Pointer::from_manifest(&packed_b.manifest).unwrap();
        let salt = bep44_salt("pipe:acme/model-b:latest");
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let untrusted_env =
            Bep44Envelope::sign(&rogue_key, &salt, 1, &ptr.encode_bencode().unwrap()).unwrap();
        assert!(validate_trusted_bep44_for_manifest(
            &untrusted_env,
            &ih2_b,
            std::slice::from_ref(&witness_pk)
        )
        .is_none());
        let trusted_env =
            Bep44Envelope::sign(&witness_key, &salt, 1, &ptr.encode_bencode().unwrap()).unwrap();
        assert!(validate_trusted_bep44_for_manifest(
            &trusted_env,
            &"00".repeat(32),
            std::slice::from_ref(&witness_pk)
        )
        .is_none());
        assert!(validate_trusted_bep44_for_manifest(&trusted_env, &ih2_b, &[witness_pk]).is_some());
    }

    #[tokio::test]
    async fn import_cross_seed_preserves_metadata_bep44_and_rejects_bad_staging_paths() {
        let src = tempfile::tempdir().unwrap();
        let weights = vec![0x6Au8; 40_000];
        fs::write(src.path().join("model.gguf"), &weights).unwrap();

        let mut packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "coder".into(),
                tag: "v2".into(),
                trackers: Vec::new(),
                webseeds: Vec::new(),
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let witness_key = SigningKey::from_bytes(&[31u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        packed.manifest.sign_witness("w1", &witness_key).unwrap();
        let ih = packed.manifest.infohash_v2.clone();

        let ptr = Bep44Pointer::from_manifest(&packed.manifest).unwrap();
        let salt = bep44_salt("pipe:acme/coder:v2");
        let bep44_env =
            Bep44Envelope::sign(&witness_key, &salt, 3, &ptr.encode_bencode().unwrap()).unwrap();

        let data_dir = tempfile::tempdir().unwrap();
        let cfg = BtConfig {
            data_dir: data_dir.path().to_path_buf(),
            listen_port: 0,
            standalone: true,
            enable_p2p: true,
            min_free_space_bytes: 0,
            min_free_percent: 0.0,
            witness_keys: vec![witness_pk.clone()],
            ..BtConfig::default()
        };
        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: cfg,
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();

        // Pre-install archive with catalog metadata + BEP-44 record
        daemon
            .install_and_start_torrent(
                &ih,
                &packed.torrent_bytes,
                packed.meta.clone(),
                "acme",
                "coder",
                "v2",
                false,
                Some(bep44_env.clone()),
                Vec::new(),
                0,
            )
            .await
            .unwrap();

        // Stage via `run_cross_seed` in daemon_mode
        let manifests_dir = tempfile::tempdir().unwrap();
        fs::write(
            manifests_dir.path().join("coder.pipe.torrent"),
            &packed.torrent_bytes,
        )
        .unwrap();
        fs::write(
            manifests_dir.path().join("coder.pipe.manifest.json"),
            serde_json::to_vec(&packed.manifest).unwrap(),
        )
        .unwrap();
        let rep = crate::cross_seed::run_cross_seed(&crate::cross_seed::CrossSeedOptions {
            scan_roots: vec![src.path().to_path_buf()],
            data_dir: data_dir.path().to_path_buf(),
            api_url: None,
            local_manifests_dir: Some(manifests_dir.path().to_path_buf()),
            witness_keys: vec![witness_pk],
            allow_unverified: false,
            dry_run: false,
            allow_copy_fallback: true,
            daemon_mode: true,
        })
        .await
        .unwrap();
        assert_eq!(rep.matches.len(), 1);
        let m = &rep.matches[0];
        let stage_weights = m.staging_dir.as_ref().unwrap();
        let stage_torrent = m.staged_torrent.as_ref().unwrap();
        let stage_root = stage_weights.parent().unwrap().to_path_buf();
        assert!(
            stage_root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(&format!("{ih}-")),
            "daemon staging dir must use unique `<ih>-<unique>` subdir"
        );
        assert_eq!(m.namespace.as_deref(), Some("acme"));
        assert_eq!(m.name.as_deref(), Some("coder"));
        assert_eq!(m.tag.as_deref(), Some("v2"));

        // Reject staging_dir == stage_root (must require exact `weights` child)
        let bad = daemon
            .import_cross_seed(
                &ih,
                &stage_root.display().to_string(),
                &stage_torrent.display().to_string(),
                None,
                None,
                None,
            )
            .await;
        assert!(
            bad.is_err(),
            "passing stage_root instead of weights must fail"
        );

        // Import passing None metadata -> must preserve existing catalog metadata AND bep44_record!
        let res = daemon
            .import_cross_seed(
                &ih,
                &stage_weights.display().to_string(),
                &stage_torrent.display().to_string(),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(res["imported"], true);
        assert!(
            !stage_root.exists(),
            "staging dir must be cleaned up after swap"
        );

        let arch = daemon.state.archives.get(&ih).unwrap();
        assert!(arch.pinned);
        assert_eq!(arch.namespace, "acme");
        assert_eq!(arch.name, "coder");
        assert_eq!(arch.tag, "v2");
        assert_eq!(
            arch.bep44_record.as_ref().map(|e| e.seq),
            Some(bep44_env.seq),
            "import_cross_seed must preserve existing BEP-44 record"
        );
        let dest_wdir = BtConfig::archive_weight_dir(data_dir.path(), &ih, &packed.meta.name);
        assert_eq!(fs::read(dest_wdir.join("model.gguf")).unwrap(), weights);
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn pin_target_upgrades_partial_slice_archive_to_full_seeding() {
        let src = tempfile::tempdir().unwrap();
        let file_a = vec![0x11u8; 32 * 1024];
        let file_b = vec![0x22u8; 64 * 1024];
        fs::write(src.path().join("a.gguf"), &file_a).unwrap();
        fs::write(src.path().join("b.gguf"), &file_b).unwrap();

        let packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "sliced".into(),
                tag: "latest".into(),
                trackers: Vec::new(),
                webseeds: Vec::new(),
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let ih = packed.manifest.infohash_v2.clone();
        let full_bytes = packed.meta.total_bytes;

        let data_dir = tempfile::tempdir().unwrap();
        let cfg = BtConfig {
            data_dir: data_dir.path().to_path_buf(),
            listen_port: 0,
            standalone: true,
            enable_p2p: true,
            min_free_space_bytes: 0,
            min_free_percent: 0.0,
            ..BtConfig::default()
        };
        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: cfg,
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();

        // Install as a partial slice containing ONLY `a.gguf`
        daemon
            .install_and_start_torrent(
                &ih,
                &packed.torrent_bytes,
                packed.meta.clone(),
                "acme",
                "sliced",
                "latest",
                false,
                None,
                vec!["a.gguf".into()],
                0,
            )
            .await
            .unwrap();
        assert_eq!(daemon.state.archives[&ih].slice_files, vec!["a.gguf"]);
        assert_eq!(daemon.state.archives[&ih].total_bytes, file_a.len() as u64);

        // Pinning the already-managed partial slice by `namespace/name` must upgrade to FULL seeding!
        let pin_res = daemon.pin_target("acme/sliced").await.unwrap();
        assert_eq!(pin_res["pinned"], true);
        let upgraded = daemon.state.archives.get(&ih).unwrap();
        assert!(upgraded.pinned);
        assert!(
            upgraded.slice_files.is_empty(),
            "pin_target must upgrade partial-slice archive to full seeding"
        );
        assert_eq!(upgraded.total_bytes, full_bytes);
        assert_eq!(upgraded.namespace, "acme");
        assert_eq!(upgraded.name, "sliced");
        assert_eq!(upgraded.tag, "latest");

        // Also verify Path 2 (local `.torrent` path) upgrades a partial slice instead of early-returning
        daemon
            .install_and_start_torrent(
                &ih,
                &packed.torrent_bytes,
                packed.meta.clone(),
                "acme",
                "sliced",
                "latest",
                false,
                None,
                vec!["a.gguf".into()],
                0,
            )
            .await
            .unwrap();
        let tfile = data_dir.path().join("external.torrent");
        fs::write(&tfile, &packed.torrent_bytes).unwrap();
        daemon
            .pin_target(&tfile.display().to_string())
            .await
            .unwrap();
        let upgraded2 = daemon.state.archives.get(&ih).unwrap();
        assert!(upgraded2.pinned);
        assert!(upgraded2.slice_files.is_empty());
        assert_eq!(upgraded2.total_bytes, full_bytes);
        assert_eq!(upgraded2.namespace, "acme");

        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn pull_reuses_local_daemon_weights_zero_copy_and_hands_off_new_pulls_over_ipc() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..64 * 1024u32)
            .map(|i| ((i * 23 + 5) % 251) as u8)
            .collect();
        fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                source: ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "handoff-demo".into(),
                trackers: vec![],
                webseeds: vec![],
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let ih2 = packed.manifest.infohash_v2.clone();
        let torrent_file = src.path().join("handoff-demo.torrent");
        fs::write(&torrent_file, &packed.torrent_bytes).unwrap();

        // 1. Local daemon already holds verified weights -> `pull_archive` hydrates zero-copy
        //    with zero trackers/peers/WebSeeds!
        let data_dir_a = tempfile::tempdir().unwrap();
        let daemon_weight_dir =
            BtConfig::archive_weight_dir(data_dir_a.path(), &ih2, &packed.meta.name);
        fs::create_dir_all(&daemon_weight_dir).unwrap();
        fs::write(daemon_weight_dir.join("model.gguf"), &data).unwrap();

        let out_a = tempfile::tempdir().unwrap();
        let mut pull_local = PullOptions::new(
            torrent_file.display().to_string(),
            out_a.path().to_path_buf(),
        );
        pull_local.data_dir = Some(data_dir_a.path().to_path_buf());
        pull_local.allow_webseed = false;
        pull_local.dht_bootstrap_override = Some(vec![]);
        let rep_local = pull_archive(pull_local).await.unwrap();
        assert!(rep_local.reused_local_daemon);
        assert!(rep_local.resolved_via.ends_with("+local_daemon"));
        assert_eq!(fs::read(out_a.path().join("model.gguf")).unwrap(), data);

        // 2. Fresh pull from a seeder peer with `handoff_to_daemon = true` registers the archive
        //    into a live `SeederDaemon` over local IPC!
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _seed_sw = seeder
            .add_torrent(
                packed.meta.clone(),
                src.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let data_dir_b = tempfile::tempdir().unwrap();
        let cfg_b = BtConfig {
            data_dir: data_dir_b.path().to_path_buf(),
            listen_port: 0,
            standalone: true,
            enable_p2p: true,
            min_free_space_bytes: 0,
            min_free_percent: 0.0,
            ..BtConfig::default()
        };
        let daemon_b = SeederDaemon::start(SeederRunOptions {
            config: cfg_b,
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(16);
        let ipc_srv = crate::ipc::IpcServer::bind(data_dir_b.path(), cmd_tx)
            .await
            .unwrap();
        let daemon_b = Arc::new(tokio::sync::Mutex::new(daemon_b));
        let daemon_bg = daemon_b.clone();
        let ipc_task = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                let mut d = daemon_bg.lock().await;
                let resp = d.handle_ipc_request(cmd.request).await;
                let _ = cmd.respond.send(resp);
            }
        });

        let out_b = tempfile::tempdir().unwrap();
        let mut pull_handoff = PullOptions::new(
            torrent_file.display().to_string(),
            out_b.path().to_path_buf(),
        );
        pull_handoff.data_dir = Some(data_dir_b.path().to_path_buf());
        pull_handoff.allow_webseed = false;
        pull_handoff.dht_bootstrap_override = Some(vec![]);
        pull_handoff.extra_peers = vec![seeder.tcp_addr()];
        pull_handoff.handoff_to_daemon = true;

        let rep_handoff = pull_archive(pull_handoff).await.unwrap();
        assert!(rep_handoff.handed_off_to_daemon);
        assert!(!rep_handoff.reused_local_daemon);
        assert_eq!(fs::read(out_b.path().join("model.gguf")).unwrap(), data);

        // Verify daemon B is now actively seeding `ih2`!
        let daemon_guard = daemon_b.lock().await;
        assert!(
            daemon_guard.active_swarms.contains_key(&ih2),
            "daemon must actively seed handed-off archive"
        );
        drop(daemon_guard);

        ipc_task.abort();
        let _ = ipc_task.await;
        ipc_srv.shutdown();
        let d = Arc::try_unwrap(daemon_b).ok().unwrap().into_inner();
        d.shutdown().await;
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn private_bep27_team_swarm_magnet_pull_enforces_mutual_pq_tls_allowlist_and_read_only_seed(
    ) {
        use crate::pack::{pack_path, PackOptions};
        use crate::peer_tls::PeerEncryptionMode;

        // 1. Pack a local model with BEP-27 `--private` (no public trackers).
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..96_000usize)
            .map(|i| ((i * 53 + 7) % 251) as u8)
            .collect();
        fs::write(src.path().join("team-weights.gguf"), &data).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                namespace: "acme".into(),
                name: "private-llm".into(),
                trackers: Vec::new(),
                override_piece_length: Some(32 * 1024),
                private: true,
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert!(packed.meta.is_private);
        assert!(packed.meta.trackers.is_empty());

        // 2. Prepare persistent Ed25519 node keys for Alice (seeder), Bob (allowed), and Eve (unauthorized).
        let alice_data = tempfile::tempdir().unwrap();
        let bob_data = tempfile::tempdir().unwrap();
        let eve_data = tempfile::tempdir().unwrap();
        let alice_key = crate::config::load_or_create_node_key(alice_data.path()).unwrap();
        let bob_key = crate::config::load_or_create_node_key(bob_data.path()).unwrap();
        let _eve_key = crate::config::load_or_create_node_key(eve_data.path()).unwrap();
        let alice_pk_hex = hex::encode(alice_key.verifying_key().to_bytes());
        let bob_pk = bob_key.verifying_key().to_bytes();

        // 3. Alice seeds strictly read-only with PQ TLS 1.3 Require + Bob's Ed25519 pubkey allowlist.
        let alice = SwarmNode::bind(SocketAddr::from(([127, 0, 0, 1], 0)), 0, 0)
            .await
            .unwrap()
            .node;
        alice.set_identity_key(Arc::new(alice_key));
        let mut alice_allow = std::collections::HashSet::new();
        alice_allow.insert(bob_pk);
        let src_canon = fs::canonicalize(src.path()).unwrap();
        let alice_sw = alice
            .add_torrent(
                packed.meta.clone(),
                &src_canon,
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Require,
                    allowed_peer_pubkeys: alice_allow,
                    read_only_seed: true,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        assert!(alice_sw.stats().await.complete);

        // 4. Unauthorized peer Eve MUST fail to pull via magnet (both BEP-9 ut_metadata and blocks
        //    require mutual PQ TLS 1.3 identity in Alice's allowlist).
        let eve_out = tempfile::tempdir().unwrap();
        let mut eve_opts =
            PullOptions::new(packed.magnet_uri.clone(), eve_out.path().to_path_buf());
        eve_opts.data_dir = Some(eve_data.path().to_path_buf());
        eve_opts.allow_webseed = false;
        eve_opts.enable_lpd = false;
        eve_opts.dht_bootstrap_override = Some(vec![]);
        eve_opts.extra_peers = vec![alice.tcp_addr()];
        eve_opts.peer_encryption = PeerEncryptionMode::Require;
        eve_opts.allowed_peer_pubkeys = vec![alice_pk_hex.clone()];
        let eve_res = tokio::time::timeout(Duration::from_secs(6), pull_archive(eve_opts)).await;
        assert!(
            matches!(eve_res, Ok(Err(_)) | Err(_)),
            "unauthorized peer Eve must not pull from allowlisted private swarm"
        );
        assert!(
            !eve_out.path().join("team-weights.gguf").exists(),
            "Eve must not obtain private model weights"
        );

        // 5. Authorized peer Bob pulls over magnet + mutual PQ TLS 1.3 (BEP-9 ut_metadata + BEP-52
        //    piece layers + piece blocks) and verifies bit-for-bit integrity!
        let bob_out = tempfile::tempdir().unwrap();
        let mut bob_opts =
            PullOptions::new(packed.magnet_uri.clone(), bob_out.path().to_path_buf());
        bob_opts.data_dir = Some(bob_data.path().to_path_buf());
        bob_opts.allow_webseed = false;
        bob_opts.enable_lpd = false;
        bob_opts.dht_bootstrap_override = Some(vec![]);
        bob_opts.extra_peers = vec![alice.tcp_addr()];
        bob_opts.peer_encryption = PeerEncryptionMode::Require;
        bob_opts.allowed_peer_pubkeys = vec![alice_pk_hex];

        let rep = pull_archive(bob_opts).await.unwrap();
        assert_eq!(rep.infohash_v2, Some(packed.manifest.infohash_v2));
        assert_eq!(
            fs::read(bob_out.path().join("team-weights.gguf")).unwrap(),
            data
        );
        // Verify Alice's read-only source directory was NEVER modified (no .pipe-bt-resume.json).
        assert!(
            !src.path().join(".pipe-bt-resume.json").exists(),
            "read_only_seed must never write .pipe-bt-resume.json into user source directory"
        );

        alice.shutdown().await;
    }

    #[tokio::test]
    async fn public_daemon_refuses_to_pin_bep27_private_torrent() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("secret.gguf"), vec![0x5Au8; 64 * 1024]).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                private: true,
                ..PackOptions::default()
            },
        )
        .unwrap();
        let torrent_path = src.path().join("private.torrent");
        std::fs::write(&torrent_path, &packed.torrent_bytes).unwrap();

        let data_dir = tempfile::tempdir().unwrap();
        let cfg = BtConfig {
            data_dir: data_dir.path().to_path_buf(),
            bind_ip: Some("127.0.0.1".into()),
            listen_port: 0,
            enable_upnp: false,
            enable_lpd: false,
            standalone: false,
            api_url: "https://127.0.0.1:9".into(),
            ..BtConfig::default()
        };

        let mut daemon = SeederDaemon::start(SeederRunOptions {
            config: cfg,
            torrent_dir: None,
            dht_bootstrap_override: Some(vec![]),
            allow_insecure_loopback_webseed: true,
            verbose: false,
        })
        .await
        .unwrap();
        let err = daemon
            .pin_target(&torrent_path.display().to_string())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("BEP-27 private"),
            "public daemon must reject private torrent pin: {err}"
        );
        assert!(daemon.active_swarms.is_empty());
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn pull_archive_skips_lazy_lease_resolver_on_unmatched_glob_and_already_complete_dir() {
        let src = tempfile::tempdir().unwrap();
        let weights = vec![0x3Cu8; 64 * 1024];
        std::fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                webseeds: vec!["https://api.pipe.network/v1/models/swarm/blobs/demo/".into()],
                ..PackOptions::default()
            },
        )
        .unwrap();
        let torrent_path = src.path().join("demo.torrent");
        std::fs::write(&torrent_path, &packed.torrent_bytes).unwrap();

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let make_resolver = |counter: Arc<std::sync::atomic::AtomicUsize>| -> PullLeaseResolverFn {
            Arc::new(move |_| {
                let c = counter.clone();
                Box::pin(async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(None)
                })
            })
        };

        // 1. Unmatched required `--include` glob MUST fail before invoking `webseed_lease_resolver`.
        let out_miss = tempfile::tempdir().unwrap();
        let mut opts_miss = PullOptions::new(
            torrent_path.display().to_string(),
            out_miss.path().to_path_buf(),
        );
        opts_miss.include_globs = vec!["*NONEXISTENT*.gguf".into()];
        opts_miss.dht_bootstrap_override = Some(vec![]);
        opts_miss.webseed_lease_resolver = Some(make_resolver(calls.clone()));
        assert!(pull_archive(opts_miss).await.is_err());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "lease resolver must NOT run when include_globs match zero files"
        );

        // 2. Already-complete destination directory MUST finish without invoking `webseed_lease_resolver`.
        let out_done = tempfile::tempdir().unwrap();
        std::fs::write(out_done.path().join("model.gguf"), &weights).unwrap();
        let mut opts_done = PullOptions::new(
            torrent_path.display().to_string(),
            out_done.path().to_path_buf(),
        );
        opts_done.dht_bootstrap_override = Some(vec![]);
        opts_done.webseed_lease_resolver = Some(make_resolver(calls.clone()));
        let rep = pull_archive(opts_done).await.unwrap();
        assert_eq!(rep.bytes_verified, weights.len() as u64);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "lease resolver must NOT run when output directory already has all verified pieces"
        );
    }
}
