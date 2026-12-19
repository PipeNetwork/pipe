//! Multi-program WASM workload supervisor embedded inside `pipe bt seed`.
//!
//! Manages concurrent isolated Wasmtime instances, SHA-256 + Ed25519 + ML-DSA-65 verified
//! `.wasm` caching, instant revocation/re-assignment diffing, exponential crash backoff,
//! and live per-workload status & Solana metrics reporting.

use crate::cluster_store::{ClusterRegistry, OpenFdDiskTracker};
use crate::cpu_governor::NodeCpuGovernor;
pub use crate::cpu_governor::WorkloadCpuLimits;
use crate::error::{Result, WasmError};
use crate::manifest::{
    attach_node_auth_headers, build_api_http_client, fetch_verified_assignments_with_hint,
    is_loopback_api, is_valid_workload_slug, resolve_wasm_signing_keys_with_options, same_origin,
    AssignedWorkloadSpec, SignedWorkloadAssignmentBundle, WorkloadRuntimeStatus,
    MAX_CONCURRENT_WORKLOADS, MAX_WASM_BINARY_BYTES,
};
pub use crate::runtime::DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD;
use crate::runtime::{
    build_wasm_engine, run_wasm_instance, InstanceLaunchParams, LiveInstanceCounters,
};
use ed25519_dalek::SigningKey;
use pipe_bittorrent::catalog::CatalogClient;
use pipe_bittorrent::manifest::TrustedWitnessKeySet;
use pipe_bittorrent::rate_limit::RateLimiter;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};
use wasmtime::{Engine, Module};

const DEFAULT_NODE_MAX_RAM_PER_WORKLOAD: u64 = 512 * 1024 * 1024;
const DEFAULT_SHRED_STORE_BYTES_PER_CLUSTER: usize = 64 * 1024 * 1024;
const MAX_CACHED_COMPILED_MODULES: usize = 16;
/// Bound concurrent Cranelift JIT compilations so a multi-workload bundle update never
/// saturates the Tokio blocking pool or spikes host RSS across 8 simultaneous compiles.
const MAX_CONCURRENT_WASM_COMPILES: usize = 2;
/// Re-verify the active signed bundle against live/revoked signing keys at least once per
/// minute even when `workloads_etag` is unchanged, so compromised signing keys are torn down
/// promptly instead of waiting for bundle expiry.
const KEY_REVALIDATION_INTERVAL: Duration = Duration::from_secs(60);
/// Proactively renew an active signed workload bundle this many seconds before `expires_at_unix`
/// (well ahead of Lattice's 900s bundle TTL and > 120s signing bucket cadence) so unchanged
/// assignments seamlessly roll their signature expiry without triggering a teardown/cold-start.
const BUNDLE_RENEWAL_LEAD_SECS: i64 = 420;
/// Autonomous background check interval for proactive bundle renewal and signing-key
/// revalidation, decoupling workload continuity from BitTorrent heartbeat timing.
const AUTONOMOUS_SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// Configuration for running `WorkloadSupervisorHandle` inside `pipe bt seed` (or tests).
///
/// The operator's CPU limits are passed separately as [`WorkloadCpuLimits`] to
/// [`WorkloadSupervisorHandle::start_with_cpu_limits`]; [`WorkloadSupervisorHandle::start`]
/// applies the defaults.
#[derive(Clone)]
pub struct WorkloadSupervisorOptions {
    pub data_dir: PathBuf,
    pub api_url: String,
    pub witness_keys: Vec<String>,
    pub node_key: Arc<SigningKey>,
    pub upload_limiter: Arc<RateLimiter>,
    /// Hard local ceiling on disk across workloads (carved out of operator's `--budget`).
    pub max_disk_bytes: u64,
    /// Hard local ceiling on RAM per WASM instance (default 512 MiB).
    pub max_ram_per_workload_bytes: u64,
    /// Hard local ceiling on one workload's network egress in bytes/second (UDP and HTTP
    /// serving). An assignment's `max_egress_bps` can only lower it. 0 selects
    /// [`DEFAULT_NODE_MAX_EGRESS_BPS_PER_WORKLOAD`]; there is no "unlimited".
    pub max_egress_bps_per_workload: u64,
    /// Allow loopback HTTP API and UDP peers (tests / local dev only).
    pub allow_loopback_for_test: bool,
    pub verbose: bool,
}

struct RunningWorkload {
    spec: AssignedWorkloadSpec,
    stop_flag: Arc<AtomicBool>,
    state: Arc<Mutex<String>>,
    restarts: Arc<AtomicU32>,
    last_error: Arc<Mutex<Option<String>>>,
    counters: Arc<LiveInstanceCounters>,
    /// Single-permit semaphore held inside every `spawn_blocking` closure (`Module::new` or
    /// `run_wasm_instance`) so `stop_running_tasks_gracefully` never returns while a detached
    /// blocking thread is still mutating `scratch_dir` or compiling.
    blocking_gate: Arc<Semaphore>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct RunningWorkloadsState {
    shutting_down: bool,
    instances: HashMap<String, RunningWorkload>,
}

struct ActiveInstanceGuard(Arc<AtomicUsize>);

impl ActiveInstanceGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter.clone())
    }
}

impl Drop for ActiveInstanceGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Live handle supervising multiple concurrent WASM workloads on a Pipe node.
pub struct WorkloadSupervisorHandle {
    opts: WorkloadSupervisorOptions,
    engine: Arc<Engine>,
    clusters: Arc<ClusterRegistry>,
    node_open_fd_tracker: Arc<OpenFdDiskTracker>,
    /// Node-wide CPU budget shared by every instance this supervisor runs.
    cpu_governor: Arc<NodeCpuGovernor>,
    running: Arc<Mutex<RunningWorkloadsState>>,
    active_instances: Arc<AtomicUsize>,
    current_etag: Arc<Mutex<String>>,
    /// Expiry timestamp of the currently active signed assignment bundle; background watchdog
    /// stops all bundle-managed workloads once `now_unix >= expires_at_unix`.
    current_bundle_expires_at: Arc<Mutex<Option<i64>>>,
    /// Currently active non-empty signed assignment bundle, retained so background key
    /// revocation / rotation checks can immediately tear down workloads if its signer is revoked.
    current_bundle: Arc<Mutex<Option<SignedWorkloadAssignmentBundle>>>,
    /// Last wall-clock time the active bundle was re-verified against live signing keys.
    last_key_revalidation: Arc<Mutex<Instant>>,
    /// Highest `issued_at_unix` ever accepted for this supervisor (monotonic rollback guard),
    /// the active `workloads_etag` at that second (re-applicable across restarts!), and the
    /// bounded FIFO of previously superseded `workloads_etag`s at that exact second (blocks
    /// same-second rollback replays without locking out restarts!).
    last_issued_at_unix: Arc<Mutex<Option<i64>>>,
    active_etag_at_issued_sec: Arc<Mutex<Option<String>>>,
    active_etag_was_revocation: Arc<Mutex<bool>>,
    superseded_etags_at_issued_sec: Arc<Mutex<VecDeque<String>>>,
    /// Compiled `wasmtime::Module` cache keyed by 64-hex SHA-256 so crash restarts never
    /// repeatedly recompile untrusted WASM bytecode.
    module_cache: Arc<Mutex<HashMap<String, Arc<Module>>>>,
    /// Caps concurrent Cranelift JIT compilations across workloads.
    compile_sem: Arc<Semaphore>,
    sync_lock: Arc<tokio::sync::Mutex<()>>,
    shutdown_tx: watch::Sender<bool>,
}

impl WorkloadSupervisorHandle {
    /// Start a supervisor with the default CPU limits ([`WorkloadCpuLimits::default`]: 50% of
    /// one core per workload, min(200%, 50% per available core) across all workloads).
    pub fn start(opts: WorkloadSupervisorOptions) -> Result<Arc<Self>> {
        Self::start_with_cpu_limits(opts, WorkloadCpuLimits::default())
    }

    /// Start a supervisor with operator-chosen CPU limits. Out-of-range values are clamped
    /// (per workload 5..=100, total 5..=800 percent of one core); there is no "unlimited".
    pub fn start_with_cpu_limits(
        opts: WorkloadSupervisorOptions,
        cpu_limits: WorkloadCpuLimits,
    ) -> Result<Arc<Self>> {
        let engine = Arc::new(build_wasm_engine()?);
        let shred_cap = (opts.max_disk_bytes / 4)
            .min(DEFAULT_SHRED_STORE_BYTES_PER_CLUSTER as u64)
            .max(1024 * 1024) as usize;
        let clusters = Arc::new(ClusterRegistry::new(shred_cap));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Sweep any leftover `.tmp-*.wasm` / `.tmp-state-*.json` artifacts from prior crashes.
        sweep_stale_temp_files(&opts.data_dir);

        let running: Arc<Mutex<RunningWorkloadsState>> =
            Arc::new(Mutex::new(RunningWorkloadsState::default()));
        let active_instances = Arc::new(AtomicUsize::new(0));
        let node_open_fd_tracker = Arc::new(OpenFdDiskTracker::new());
        let cpu_governor = NodeCpuGovernor::new(cpu_limits);
        let scratch_root_init = opts.data_dir.join("workloads").join("scratch");
        // If prior scratch dirs exist on disk (e.g. from before a restart while revoked), start
        // with the empty dirty etag sentinel so the first heartbeat (even `"none"`) syncs and
        // sweeps any orphaned scratch dirs instead of short-circuiting.
        let initial_etag = if has_scratch_subdirs(&scratch_root_init) {
            String::new()
        } else {
            "none".into()
        };
        let current_etag: Arc<Mutex<String>> = Arc::new(Mutex::new(initial_etag));
        let current_bundle_expires_at: Arc<Mutex<Option<i64>>> = Arc::new(Mutex::new(None));
        let current_bundle: Arc<Mutex<Option<SignedWorkloadAssignmentBundle>>> =
            Arc::new(Mutex::new(None));
        let last_key_revalidation: Arc<Mutex<Instant>> = Arc::new(Mutex::new(Instant::now()));
        let compile_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_WASM_COMPILES));
        let sync_lock: Arc<tokio::sync::Mutex<()>> = Arc::new(tokio::sync::Mutex::new(()));

        // 100ms Wasmtime epoch ticker + 1s bundle-expiry & key-revocation watchdog serialized on
        // `sync_lock` so expired or signer-revoked bundles stop cleanly (awaiting `spawn_blocking`
        // teardown, cleaning scratch dirs, and resetting `current_etag = "none"` so heartbeats
        // cleanly re-sync upon reconnect).
        let eng_bg = engine.clone();
        let running_bg = running.clone();
        let active_bg = active_instances.clone();
        let etag_bg = current_etag.clone();
        let exp_bg = current_bundle_expires_at.clone();
        let bundle_bg = current_bundle.clone();
        let sync_bg = sync_lock.clone();
        let scratch_root_bg = opts.data_dir.join("workloads").join("scratch");
        let _epoch_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            let mut ticks_since_exp_check: u8 = 0;
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        eng_bg.increment_epoch();
                        ticks_since_exp_check = ticks_since_exp_check.wrapping_add(1);
                        if ticks_since_exp_check >= 10 {
                            ticks_since_exp_check = 0;
                            let maybe_expired = {
                                let exp_opt = *exp_bg.lock().unwrap_or_else(|e| e.into_inner());
                                exp_opt.is_some_and(|exp| chrono::Utc::now().timestamp() >= exp)
                            };
                            let maybe_revoked = {
                                bundle_bg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .as_ref()
                                    .is_some_and(is_bundle_signer_revoked)
                            };
                            if maybe_expired || maybe_revoked {
                                if let Ok(sync_guard) = sync_bg.clone().try_lock_owned() {
                                    let eng_exp = eng_bg.clone();
                                    let run_exp = running_bg.clone();
                                    let etag_exp = etag_bg.clone();
                                    let exp_exp = exp_bg.clone();
                                    let bundle_exp = bundle_bg.clone();
                                    let scratch_exp = scratch_root_bg.clone();
                                    tokio::spawn(async move {
                                        let _sync_guard = sync_guard;
                                        let still_expired = {
                                            let exp_opt = *exp_exp.lock().unwrap_or_else(|e| e.into_inner());
                                            exp_opt.is_some_and(|exp| chrono::Utc::now().timestamp() >= exp)
                                        };
                                        let still_revoked = {
                                            bundle_exp
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .as_ref()
                                                .is_some_and(is_bundle_signer_revoked)
                                        };
                                        if !still_expired && !still_revoked {
                                            return;
                                        }
                                        let (to_stop, expired_ids): (Vec<RunningWorkload>, Vec<String>) = {
                                            let mut guard = run_exp.lock().unwrap_or_else(|e| e.into_inner());
                                            let mut tasks = Vec::new();
                                            let mut ids = Vec::new();
                                            for (aid, r) in guard.instances.drain() {
                                                r.stop_flag.store(true, Ordering::SeqCst);
                                                ids.push(aid);
                                                tasks.push(r);
                                            }
                                            (tasks, ids)
                                        };
                                        stop_running_tasks_gracefully(&eng_exp, to_stop).await;
                                        // Wipe scratch immediately when a signing key was revoked;
                                        // preserve verified scratch (e.g. Solana snapshots) across
                                        // passive TTL expiry during temporary Lattice outages
                                        // (revoked workloads are swept when the next bundle applies).
                                        if still_revoked {
                                            cleanup_scratch_dirs(scratch_exp, expired_ids).await;
                                        }
                                        *bundle_exp.lock().unwrap_or_else(|e| e.into_inner()) = None;
                                        *exp_exp.lock().unwrap_or_else(|e| e.into_inner()) = None;
                                        // On passive TTL expiry we kept verified scratch dirs on
                                        // disk; use the empty dirty sentinel (NOT `"none"`) so the
                                        // next heartbeat — even `"none"` after an offline
                                        // revocation — ALWAYS syncs and sweeps orphaned scratch.
                                        *etag_exp.lock().unwrap_or_else(|e| e.into_inner()) =
                                            if still_revoked {
                                                "none".into()
                                            } else {
                                                String::new()
                                            };
                                    });
                                }
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        // Keep incrementing epochs for up to 5s until all in-flight
                        // `spawn_blocking` Wasmtime instances observe `stop_flag` and exit cleanly.
                        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        while active_bg.load(Ordering::Acquire) > 0
                            && tokio::time::Instant::now() < drain_deadline
                        {
                            eng_bg.increment_epoch();
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        eng_bg.increment_epoch();
                        break;
                    }
                }
            }
        });

        let (
            persisted_issued,
            persisted_active_etag,
            persisted_active_was_revocation,
            persisted_superseded_etags,
        ) = load_persisted_state(&opts.data_dir);
        let handle = Arc::new(Self {
            opts,
            engine,
            clusters,
            node_open_fd_tracker,
            cpu_governor,
            running,
            active_instances,
            current_etag,
            current_bundle_expires_at,
            current_bundle,
            last_key_revalidation,
            last_issued_at_unix: Arc::new(Mutex::new(persisted_issued)),
            active_etag_at_issued_sec: Arc::new(Mutex::new(persisted_active_etag)),
            active_etag_was_revocation: Arc::new(Mutex::new(persisted_active_was_revocation)),
            superseded_etags_at_issued_sec: Arc::new(Mutex::new(persisted_superseded_etags)),
            module_cache: Arc::new(Mutex::new(HashMap::new())),
            compile_sem,
            sync_lock,
            shutdown_tx,
        });

        // Autonomous background renewal & signing-key revalidation loop so active workloads never
        // expire merely because BitTorrent heartbeats were delayed or a single renewal call failed.
        if !handle.opts.api_url.is_empty() {
            let weak_sup = Arc::downgrade(&handle);
            let mut auto_shutdown_rx = handle.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let first_tick = tokio::time::Instant::now() + AUTONOMOUS_SYNC_INTERVAL;
                let mut tick = tokio::time::interval_at(first_tick, AUTONOMOUS_SYNC_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            let Some(sup) = weak_sup.upgrade() else {
                                break;
                            };
                            let has_bundle = sup
                                .current_bundle
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_some();
                            if !has_bundle {
                                continue;
                            }
                            let now_unix = chrono::Utc::now().timestamp();
                            let needs_reval = sup
                                .last_key_revalidation
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .elapsed()
                                >= KEY_REVALIDATION_INTERVAL;
                            if sup.needs_bundle_renewal(now_unix) || needs_reval {
                                let etag = sup.current_etag();
                                let res = if etag.is_empty() {
                                    // Dirty sentinel (e.g. partial revocation followed by sibling
                                    // binary download error): still sync so surviving workloads
                                    // get signing-key revalidation and proactive bundle renewal.
                                    sup.sync_workloads_inner(None).await
                                } else if etag != "none" {
                                    sup.sync_if_etag_changed(&etag).await
                                } else {
                                    Ok(false)
                                };
                                if let Err(err) = res {
                                    if sup.opts.verbose {
                                        eprintln!(
                                            "warning: autonomous WASM workload renewal/revalidation failed: {err}"
                                        );
                                    }
                                }
                            }
                        }
                        _ = auto_shutdown_rx.changed() => break,
                    }
                }
            });
        }

        Ok(handle)
    }

    pub fn current_etag(&self) -> String {
        self.current_etag
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns true when the active non-empty signed bundle is within `BUNDLE_RENEWAL_LEAD_SECS`
    /// of its `expires_at_unix` and should be proactively re-fetched even if `workloads_etag` is
    /// unchanged.
    pub fn needs_bundle_renewal(&self, now_unix: i64) -> bool {
        if self
            .current_bundle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            return false;
        }
        let exp_opt = *self
            .current_bundle_expires_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        exp_opt.is_some_and(|exp| now_unix >= exp.saturating_sub(BUNDLE_RENEWAL_LEAD_SECS))
    }

    pub fn cluster_registry(&self) -> Arc<ClusterRegistry> {
        self.clusters.clone()
    }

    /// CPU limits this supervisor enforces (after clamping).
    pub fn cpu_limits(&self) -> WorkloadCpuLimits {
        self.cpu_governor.limits()
    }

    /// Reconcile workloads whenever Lattice's heartbeat returns a changed `workloads_etag`,
    /// proactively renew the active signed bundle before `expires_at_unix`, OR periodically
    /// re-validate the active bundle against refreshed WASM signing keys so key rotations and
    /// revocations take effect promptly even when `workloads_etag` is unchanged.
    /// Serialized via `sync_lock` so overlapping heartbeats can never double-spawn or leak
    /// orphaned WASM instances.
    pub async fn sync_if_etag_changed(&self, remote_etag: &str) -> Result<bool> {
        let trimmed = remote_etag.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        self.sync_workloads_inner(Some(trimmed)).await
    }

    async fn sync_workloads_inner(&self, remote_etag: Option<&str>) -> Result<bool> {
        let now_unix = chrono::Utc::now().timestamp();
        let has_running = !self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .instances
            .is_empty();
        if let Some(trimmed) = remote_etag {
            let unchanged = trimmed == self.current_etag();
            let needs_key_reval = unchanged
                && trimmed != "none"
                && !self.needs_bundle_renewal(now_unix)
                && self
                    .current_bundle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                && self
                    .last_key_revalidation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    >= KEY_REVALIDATION_INTERVAL;
            if unchanged
                && ((trimmed == "none" && !has_running)
                    || (trimmed != "none"
                        && !self.needs_bundle_renewal(now_unix)
                        && !needs_key_reval))
            {
                return Ok(false);
            }
        }
        if self.opts.api_url.is_empty() {
            return Ok(false);
        }
        let _sync_guard = self.sync_lock.lock().await;
        let now_locked = chrono::Utc::now().timestamp();
        let has_running_locked = !self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .instances
            .is_empty();
        let renewal_locked = self.needs_bundle_renewal(now_locked);
        let key_reval_locked = if let Some(trimmed) = remote_etag {
            let unchanged_locked = trimmed == self.current_etag();
            let reval = unchanged_locked
                && trimmed != "none"
                && !renewal_locked
                && self
                    .current_bundle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                && self
                    .last_key_revalidation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    >= KEY_REVALIDATION_INTERVAL;
            if unchanged_locked
                && ((trimmed == "none" && !has_running_locked)
                    || (trimmed != "none" && !renewal_locked && !reval))
            {
                return Ok(false);
            }
            reval
        } else {
            false
        };
        let allow_loopback =
            self.opts.allow_loopback_for_test || is_loopback_api(&self.opts.api_url);
        let cat = CatalogClient::new(&self.opts.api_url)
            .map_err(|e| WasmError::Network(e.to_string()))?;
        let witness_ks = cat
            .resolve_trusted_witness_keys(&self.opts.witness_keys, Some(&self.opts.data_dir))
            .await;
        let wasm_ks = resolve_wasm_signing_keys_with_options(
            &self.opts.api_url,
            &self.opts.witness_keys,
            &witness_ks,
            Some(&self.opts.data_dir),
            allow_loopback,
        )
        .await;
        *self
            .last_key_revalidation
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Instant::now();

        let node_pk = hex::encode(self.opts.node_key.verifying_key().to_bytes());
        let active_bundle_invalid = self
            .current_bundle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|b| {
                b.verify(&node_pk, &wasm_ks, chrono::Utc::now().timestamp())
                    .err()
            });

        // Fast-path: periodic key revalidation when etag did not change and renewal is not yet due.
        if key_reval_locked && active_bundle_invalid.is_none() {
            return Ok(false);
        }

        let last_issued_hint = (*self
            .last_issued_at_unix
            .lock()
            .unwrap_or_else(|e| e.into_inner()))
        .filter(|&v| v > 0);
        let cur_etag_hint = self.current_etag();
        match fetch_verified_assignments_with_hint(
            &self.opts.api_url,
            &self.opts.node_key,
            &wasm_ks,
            allow_loopback,
            last_issued_hint,
            (!cur_etag_hint.is_empty()).then_some(cur_etag_hint.as_str()),
        )
        .await
        {
            Ok(bundle) => {
                if let Err(apply_err) = self.apply_verified_bundle_locked(bundle, &wasm_ks).await {
                    // Fail closed: if the previously active bundle's signer was revoked or
                    // rotated out and the replacement bundle failed to apply (e.g. anti-rollback
                    // skew or binary download error), tear down all untrusted workloads immediately.
                    if active_bundle_invalid.is_some() {
                        self.teardown_all_workloads_locked().await;
                    }
                    return Err(apply_err);
                }
                Ok(true)
            }
            Err(fetch_err) => {
                // If the currently active bundle is no longer trusted under the refreshed keyset
                // (revoked or rotated out) and no valid replacement bundle could be fetched,
                // fail closed and immediately tear down all running workloads.
                if let Some(verify_err) = active_bundle_invalid {
                    self.teardown_all_workloads_locked().await;
                    return Err(verify_err);
                }
                Err(fetch_err)
            }
        }
    }

    async fn teardown_all_workloads_locked(&self) {
        let (to_stop, stopped_ids): (Vec<RunningWorkload>, Vec<String>) = {
            let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            let mut tasks = Vec::new();
            let mut ids = Vec::new();
            for (aid, r) in guard.instances.drain() {
                r.stop_flag.store(true, Ordering::SeqCst);
                ids.push(aid);
                tasks.push(r);
            }
            (tasks, ids)
        };
        stop_running_tasks_gracefully(&self.engine, to_stop).await;
        cleanup_scratch_dirs(
            self.opts.data_dir.join("workloads").join("scratch"),
            stopped_ids,
        )
        .await;
        *self
            .current_bundle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .current_bundle_expires_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self.current_etag.lock().unwrap_or_else(|e| e.into_inner()) = "none".into();
    }

    /// Apply a cryptographically verified [`SignedWorkloadAssignmentBundle`], pre-fetching and
    /// SHA-256-verifying all new binaries before mutating running state so failed downloads never
    /// leave healthy workloads half-stopped.
    pub async fn apply_verified_bundle(
        &self,
        bundle: SignedWorkloadAssignmentBundle,
        trusted: &TrustedWitnessKeySet,
    ) -> Result<()> {
        let _sync_guard = self.sync_lock.lock().await;
        self.apply_verified_bundle_locked(bundle, trusted).await
    }

    async fn apply_verified_bundle_locked(
        &self,
        bundle: SignedWorkloadAssignmentBundle,
        trusted: &TrustedWitnessKeySet,
    ) -> Result<()> {
        if *self.shutdown_tx.borrow() {
            return Err(WasmError::Runtime(
                "workload supervisor is shutting down".into(),
            ));
        }
        let node_pk = hex::encode(self.opts.node_key.verifying_key().to_bytes());
        bundle.verify(&node_pk, trusted, chrono::Utc::now().timestamp())?;

        // Monotonic anti-rollback guard: refuse stale unexpired bundles (including same-second
        // replays of previously superseded bundles) while allowing the currently active bundle at
        // `last_issued_at_unix` to be re-applied cleanly after a daemon restart.
        let bundle_issued_at = bundle.document.issued_at_unix;
        let bundle_expires_at = bundle.document.expires_at_unix;
        let bundle_etag = bundle.document.workloads_etag.clone();
        let bundle_is_empty = bundle.document.assignments.is_empty();
        {
            let prev = *self
                .last_issued_at_unix
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(prev_issued) = prev {
                if bundle_issued_at < prev_issued {
                    return Err(WasmError::Verification(format!(
                        "refusing stale workload bundle rollback (issued_at {bundle_issued_at} < {prev_issued})"
                    )));
                }
                if bundle_issued_at == prev_issued {
                    let active_etag = self
                        .active_etag_at_issued_sec
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let active_was_revocation = *self
                        .active_etag_was_revocation
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let superseded = self
                        .superseded_etags_at_issued_sec
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if superseded.iter().any(|e| e == &bundle_etag) {
                        return Err(WasmError::Verification(format!(
                            "refusing same-second superseded workload bundle replay (etag {bundle_etag})"
                        )));
                    }
                    if (active_etag.as_deref() == Some("none")
                        && (bundle_etag != "none" || !bundle_is_empty))
                        || (active_was_revocation
                            && active_etag.as_deref() != Some(bundle_etag.as_str())
                            && !bundle_is_empty)
                    {
                        return Err(WasmError::Verification(format!(
                            "refusing same-second workload bundle after revocation (etag {bundle_etag})"
                        )));
                    }
                }
            }
        }

        let active_bundle_snapshot = if bundle_is_empty {
            None
        } else {
            Some(bundle.clone())
        };
        let mut desired: HashMap<String, AssignedWorkloadSpec> = HashMap::new();
        for spec in bundle
            .document
            .assignments
            .into_iter()
            .take(MAX_CONCURRENT_WORKLOADS)
        {
            desired.insert(spec.assignment_id.clone(), spec);
        }

        // 0. Enforce explicit revocations IMMEDIATELY — BEFORE downloading any new binaries — so
        //    a failing/slow download for an unrelated new workload can NEVER keep a revoked
        //    workload running. (In-place upgrades of still-assigned workloads remain deferred
        //    until Step 3 so healthy workloads are never half-stopped by a transient fetch error.)
        let (to_revoke, revoked_ids): (Vec<RunningWorkload>, Vec<String>) = {
            let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            let removed_keys: Vec<String> = guard
                .instances
                .keys()
                .filter(|aid| !desired.contains_key(*aid))
                .cloned()
                .collect();
            let mut tasks = Vec::with_capacity(removed_keys.len());
            let mut ids = Vec::with_capacity(removed_keys.len());
            for k in removed_keys {
                if let Some(r) = guard.instances.remove(&k) {
                    r.stop_flag.store(true, Ordering::SeqCst);
                    ids.push(k);
                    tasks.push(r);
                }
            }
            (tasks, ids)
        };
        let mut rollback_committed = false;
        if !to_revoke.is_empty() {
            stop_running_tasks_gracefully(&self.engine, to_revoke).await;
            cleanup_scratch_dirs(
                self.opts.data_dir.join("workloads").join("scratch"),
                revoked_ids.clone(),
            )
            .await;
            // Immediately commit & persist anti-rollback state BEFORE Step 2 binary downloads so
            // a transient download failure for an unrelated new workload can NEVER let an older
            // signed bundle resurrect revoked workloads (even across restarts).
            //
            // CRITICAL: NEVER mutate `current_bundle.document.assignments` in place — doing so
            // would invalidate its Ed25519 + ML-DSA-65 signatures and cause the next sync to
            // mistake a healthy signer for a revoked signer and tear down surviving workloads!
            // Likewise, when surviving workloads remain running, set `current_etag` to the empty
            // dirty sentinel `""` (NOT `"none"`), so both retrying `bundle_etag` AND a subsequent
            // full `"none"` revocation always trigger a sync.
            let any_remaining = !self
                .running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .instances
                .is_empty();
            if any_remaining {
                *self.current_etag.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
            } else {
                *self
                    .current_bundle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                *self
                    .current_bundle_expires_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                *self.current_etag.lock().unwrap_or_else(|e| e.into_inner()) = "none".into();
            }
            self.commit_anti_rollback_state(bundle_issued_at, &bundle_etag, bundle_is_empty)
                .await;
            rollback_committed = true;
        }

        // 1. Identify which desired assignments are new or updated (sha256, epoch, config, or caps)
        let mut specs_to_fetch = Vec::new();
        {
            let guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            for (aid, spec) in &desired {
                let needs_start = match guard.instances.get(aid) {
                    None => true,
                    Some(r) => {
                        spec.sha256 != r.spec.sha256
                            || spec.epoch != r.spec.epoch
                            || spec.config != r.spec.config
                            || spec.capabilities != r.spec.capabilities
                    }
                };
                if needs_start {
                    specs_to_fetch.push(spec.clone());
                }
            }
        }

        // 2. Pre-download & strictly SHA-256-verify ALL new binaries BEFORE stopping upgraded instances
        let batch_keep_hashes: HashSet<String> = desired
            .values()
            .map(|s| s.sha256.trim().to_ascii_lowercase())
            .collect();
        let mut verified_launches: Vec<(AssignedWorkloadSpec, Vec<u8>)> =
            Vec::with_capacity(specs_to_fetch.len());
        for spec in specs_to_fetch {
            let wasm_bytes = self
                .load_or_fetch_verified_wasm(&spec, &batch_keep_hashes)
                .await?;
            verified_launches.push((spec, wasm_bytes));
        }

        // 3. Stop any remaining running assignments that were updated in-place
        let mut to_stop = Vec::new();
        {
            let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            let stale_keys: Vec<String> = guard
                .instances
                .iter()
                .filter(|(aid, r)| match desired.get(*aid) {
                    None => true,
                    Some(d) => {
                        d.sha256 != r.spec.sha256
                            || d.epoch != r.spec.epoch
                            || d.config != r.spec.config
                            || d.capabilities != r.spec.capabilities
                    }
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in stale_keys {
                if let Some(r) = guard.instances.remove(&k) {
                    r.stop_flag.store(true, Ordering::SeqCst);
                    to_stop.push(r);
                }
            }
        }
        stop_running_tasks_gracefully(&self.engine, to_stop).await;
        // Sweep ALL orphaned scratch directories not present in `desired` (covering both newly
        // revoked assignments and workloads revoked while this node was offline) so retired
        // workloads cannot permanently consume the node's shared `max_disk_bytes` budget.
        let keep_scratch_ids: HashSet<String> =
            desired.keys().map(|k| k.to_ascii_lowercase()).collect();
        sweep_orphaned_scratch_dirs(
            self.opts.data_dir.join("workloads").join("scratch"),
            keep_scratch_ids,
        )
        .await;

        // 4. Re-check shutdown right before launching new instances so a concurrent `shutdown()`
        //    during binary download / old-task teardown can NEVER leak orphaned WASM tasks.
        if *self.shutdown_tx.borrow() {
            return Err(WasmError::Runtime(
                "workload supervisor shut down during bundle apply".into(),
            ));
        }
        // Update bundle expiry & active bundle snapshot BEFORE launching new instances so the
        // watchdog can never observe the old expired timestamp alongside freshly spawned workloads.
        *self
            .current_bundle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = active_bundle_snapshot;
        *self
            .current_bundle_expires_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(bundle_expires_at);
        *self
            .last_key_revalidation
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Instant::now();
        for (spec, wasm_bytes) in verified_launches {
            self.spawn_instance(spec, wasm_bytes, node_pk.clone());
        }

        *self.current_etag.lock().unwrap_or_else(|e| e.into_inner()) = bundle_etag.clone();
        if !rollback_committed {
            self.commit_anti_rollback_state(bundle_issued_at, &bundle_etag, bundle_is_empty)
                .await;
        }
        Ok(())
    }

    async fn commit_anti_rollback_state(
        &self,
        bundle_issued_at: i64,
        bundle_etag: &str,
        bundle_is_empty: bool,
    ) {
        let (active_snapshot, active_revocation_snapshot, superseded_snapshot): (
            Option<String>,
            bool,
            Vec<String>,
        ) = {
            let mut prev_issued_guard = self
                .last_issued_at_unix
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut active_guard = self
                .active_etag_at_issued_sec
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut active_rev_guard = self
                .active_etag_was_revocation
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut superseded_guard = self
                .superseded_etags_at_issued_sec
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *prev_issued_guard != Some(bundle_issued_at) {
                superseded_guard.clear();
                *active_guard = Some(bundle_etag.to_owned());
            } else if active_guard.as_deref() != Some(bundle_etag) {
                if let Some(old_active) = active_guard.replace(bundle_etag.to_owned()) {
                    if !superseded_guard.iter().any(|e| e == &old_active) {
                        if superseded_guard.len() >= 64 {
                            superseded_guard.pop_front();
                        }
                        superseded_guard.push_back(old_active);
                    }
                }
            }
            *active_rev_guard = bundle_is_empty;
            *prev_issued_guard = Some(bundle_issued_at);
            (
                active_guard.clone(),
                *active_rev_guard,
                superseded_guard.iter().cloned().collect(),
            )
        };
        let data_dir_bg = self.opts.data_dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = save_persisted_state(
                &data_dir_bg,
                bundle_issued_at,
                active_snapshot.as_deref(),
                active_revocation_snapshot,
                &superseded_snapshot,
            );
        })
        .await;
    }

    /// Directly start a local pre-verified WASM module (used by unit/E2E tests).
    pub fn spawn_local_verified_for_test(&self, spec: AssignedWorkloadSpec, wasm_bytes: Vec<u8>) {
        let node_pk = hex::encode(self.opts.node_key.verifying_key().to_bytes());
        self.spawn_instance(spec, wasm_bytes, node_pk);
    }

    fn spawn_instance(&self, spec: AssignedWorkloadSpec, wasm_bytes: Vec<u8>, node_pk: String) {
        if !is_valid_workload_slug(&spec.assignment_id) {
            return;
        }
        let mut running_guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if running_guard.shutting_down || *self.shutdown_tx.borrow() {
            return;
        }
        let stop_flag = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new("starting".to_owned()));
        let restarts = Arc::new(AtomicU32::new(0));
        let last_error = Arc::new(Mutex::new(None::<String>));
        let counters = Arc::new(LiveInstanceCounters::default());
        let blocking_gate = Arc::new(Semaphore::new(1));

        let cluster_name = spec
            .capabilities
            .cluster_namespace
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("isolated:{}", spec.assignment_id));
        let cluster = self.clusters.get_or_create(&cluster_name);

        let scratch_name = spec.assignment_id.to_ascii_lowercase();
        let scratch_root = self.opts.data_dir.join("workloads").join("scratch");
        let scratch_dir = scratch_root.join(&scratch_name);
        if scratch_dir.parent() != Some(scratch_root.as_path())
            || scratch_dir.file_name().and_then(|n| n.to_str()) != Some(scratch_name.as_str())
        {
            return;
        }

        let engine = self.engine.clone();
        let module_cache = self.module_cache.clone();
        let compile_sem = self.compile_sem.clone();
        let upload_limiter = self.opts.upload_limiter.clone();
        let node_open_fd_tracker = self.node_open_fd_tracker.clone();
        let cpu_governor = self.cpu_governor.clone();
        let active_instances = self.active_instances.clone();
        let api_url = self.opts.api_url.clone();
        let max_ram = if self.opts.max_ram_per_workload_bytes == 0 {
            DEFAULT_NODE_MAX_RAM_PER_WORKLOAD
        } else {
            self.opts.max_ram_per_workload_bytes
        };
        let max_disk = self.opts.max_disk_bytes;
        let max_egress = self.opts.max_egress_bps_per_workload;
        let allow_loopback = self.opts.allow_loopback_for_test;
        let verbose = self.opts.verbose;

        let spec_bg = spec.clone();
        let stop_bg = stop_flag.clone();
        let state_bg = state.clone();
        let restarts_bg = restarts.clone();
        let err_bg = last_error.clone();
        let counters_bg = counters.clone();
        let blocking_gate_bg = blocking_gate.clone();
        let rt_handle = tokio::runtime::Handle::current();

        let task = tokio::spawn(async move {
            let mut backoff_secs = 2u64;
            let sha_key = spec_bg.sha256.trim().to_ascii_lowercase();
            loop {
                if stop_bg.load(Ordering::Acquire) {
                    *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                    break;
                }
                *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "running".into();
                // Enter `active_instances` BEFORE Cranelift JIT compilation so `shutdown()`'s
                // drain window accounts for both in-flight compilation and guest execution.
                let active_guard = ActiveInstanceGuard::enter(&active_instances);
                let run_started = Instant::now();
                let compiled_res: Result<Arc<Module>> = {
                    let cached = module_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&sha_key)
                        .cloned();
                    match cached {
                        Some(m) => Ok(m),
                        None => {
                            let permit = loop {
                                if stop_bg.load(Ordering::Acquire) {
                                    break None;
                                }
                                match tokio::time::timeout(
                                    Duration::from_millis(50),
                                    compile_sem.clone().acquire_owned(),
                                )
                                .await
                                {
                                    Ok(Ok(p)) => break Some(p),
                                    Ok(Err(_)) => break None,
                                    Err(_) => continue,
                                }
                            };
                            let Some(compile_permit) = permit else {
                                drop(active_guard);
                                *state_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                                    "stopped".into();
                                break;
                            };
                            // Re-check cache after acquiring the compile permit so identical
                            // modules assigned to sibling slots never compile redundantly.
                            let cached_after = module_cache
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&sha_key)
                                .cloned();
                            match cached_after {
                                Some(m) => Ok(m),
                                None => {
                                    let eng_c = engine.clone();
                                    let bytes_c = wasm_bytes.clone();
                                    let Ok(blocking_permit) =
                                        blocking_gate_bg.clone().acquire_owned().await
                                    else {
                                        drop(active_guard);
                                        *state_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                                            "stopped".into();
                                        break;
                                    };
                                    match tokio::task::spawn_blocking(move || {
                                        let _compile_permit = compile_permit;
                                        let _blocking_permit = blocking_permit;
                                        Module::new(&eng_c, &bytes_c).map(Arc::new)
                                    })
                                    .await
                                    {
                                        Ok(Ok(m)) => {
                                            let mut guard = module_cache
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            if guard.len() >= MAX_CACHED_COMPILED_MODULES {
                                                guard.clear();
                                            }
                                            guard.insert(sha_key.clone(), Arc::clone(&m));
                                            Ok(m)
                                        }
                                        Ok(Err(e)) => Err(WasmError::Runtime(format!(
                                            "compile wasm module: {e}"
                                        ))),
                                        Err(e) => Err(WasmError::Runtime(format!(
                                            "compile join error: {e}"
                                        ))),
                                    }
                                }
                            }
                        }
                    }
                };
                if stop_bg.load(Ordering::Acquire) {
                    drop(active_guard);
                    *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                    break;
                }
                let res = match compiled_res {
                    Ok(compiled_module) => {
                        let params = InstanceLaunchParams {
                            spec: spec_bg.clone(),
                            wasm_bytes: wasm_bytes.clone(),
                            compiled_module: Some(compiled_module),
                            node_pubkey: node_pk.clone(),
                            api_url: api_url.clone(),
                            scratch_root: scratch_root.clone(),
                            scratch_dir: scratch_dir.clone(),
                            cluster: cluster.clone(),
                            upload_limiter: upload_limiter.clone(),
                            node_max_ram_bytes: max_ram,
                            node_max_disk_bytes: max_disk,
                            node_max_egress_bps: max_egress,
                            node_open_fd_tracker: node_open_fd_tracker.clone(),
                            cpu_governor: cpu_governor.clone(),
                            allow_loopback_for_test: allow_loopback,
                            verbose,
                            stop_flag: stop_bg.clone(),
                            counters: counters_bg.clone(),
                            rt_handle: rt_handle.clone(),
                        };
                        let eng_run = engine.clone();
                        let Ok(blocking_permit) = blocking_gate_bg.clone().acquire_owned().await
                        else {
                            drop(active_guard);
                            *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                            break;
                        };
                        if stop_bg.load(Ordering::Acquire) {
                            drop(blocking_permit);
                            drop(active_guard);
                            *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                            break;
                        }
                        tokio::task::spawn_blocking(move || {
                            let _blocking_permit = blocking_permit;
                            let _active_guard = active_guard;
                            run_wasm_instance(&eng_run, params)
                        })
                        .await
                        .unwrap_or_else(|e| Err(WasmError::Runtime(format!("join error: {e}"))))
                    }
                    Err(err) => {
                        // Propagate compile errors directly into backoff without falling through
                        // to `run_wasm_instance` and compiling the broken module a second time.
                        drop(active_guard);
                        Err(err)
                    }
                };

                if stop_bg.load(Ordering::Acquire) {
                    *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                    break;
                }
                match res {
                    Ok(0) => {
                        // Clean exit (e.g. one-shot or graceful completion)
                        *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                        break;
                    }
                    Ok(code) => {
                        *err_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(format!("exited with code {code}"));
                        *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "error".into();
                    }
                    Err(err) => {
                        *err_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(err.to_string());
                        *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "error".into();
                    }
                }
                if run_started.elapsed() >= Duration::from_secs(60) {
                    backoff_secs = 2;
                }
                restarts_bg.fetch_add(1, Ordering::Relaxed);
                let sleep_until = tokio::time::Instant::now() + Duration::from_secs(backoff_secs);
                while tokio::time::Instant::now() < sleep_until {
                    if stop_bg.load(Ordering::Acquire) {
                        *state_bg.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                backoff_secs = (backoff_secs * 2).min(60);
            }
        });

        running_guard.instances.insert(
            spec.assignment_id.clone(),
            RunningWorkload {
                spec,
                stop_flag,
                state,
                restarts,
                last_error,
                counters,
                blocking_gate,
                task,
            },
        );
    }

    async fn load_or_fetch_verified_wasm(
        &self,
        spec: &AssignedWorkloadSpec,
        batch_keep_hashes: &HashSet<String>,
    ) -> Result<Vec<u8>> {
        let expected_sha = spec.sha256.trim().to_ascii_lowercase();
        let cache_dir = self.opts.data_dir.join("workloads").join("cache");
        let cache_file = cache_dir.join(format!("{expected_sha}.wasm"));

        let cache_file_bg = cache_file.clone();
        let expected_bg = expected_sha.clone();
        let expected_size = spec.size_bytes;
        if let Ok(Some(cached)) = tokio::task::spawn_blocking(move || {
            let md = std::fs::symlink_metadata(&cache_file_bg).ok()?;
            if md.file_type().is_symlink()
                || !md.is_file()
                || md.len() > MAX_WASM_BINARY_BYTES as u64
                || (expected_size > 0 && md.len() != expected_size)
            {
                return None;
            }
            let bytes = std::fs::read(&cache_file_bg).ok()?;
            if (expected_size == 0 || bytes.len() as u64 == expected_size)
                && hex::encode(pipe_pq::sha256(&bytes)) == expected_bg
            {
                Some(bytes)
            } else {
                None
            }
        })
        .await
        {
            return Ok(cached);
        }

        let url = if spec.wasm_url.starts_with("http://") || spec.wasm_url.starts_with("https://") {
            spec.wasm_url.clone()
        } else {
            format!(
                "{}/{}",
                self.opts.api_url.trim_end_matches('/'),
                spec.wasm_url.trim_start_matches('/')
            )
        };
        let allow_loopback =
            self.opts.allow_loopback_for_test || is_loopback_api(&self.opts.api_url);
        let parsed = reqwest::Url::parse(&url)
            .map_err(|e| WasmError::Network(format!("invalid wasm_url '{url}': {e}")))?;
        crate::manifest::validate_workload_fetch_url(&parsed, allow_loopback)?;

        let client = build_api_http_client(allow_loopback)?;
        let send_node_auth = reqwest::Url::parse(&self.opts.api_url)
            .ok()
            .is_some_and(|api| same_origin(&parsed, &api));
        let mut rb = client.get(parsed);
        if send_node_auth {
            let cache_key = format!("{}/{}", spec.program_id, spec.version);
            rb = attach_node_auth_headers(rb, &self.opts.node_key, "workloads-program", &cache_key);
        }
        let mut resp = rb
            .send()
            .await
            .map_err(|e| WasmError::Network(format!("download wasm failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(WasmError::Network(format!(
                "wasm download returned HTTP {}",
                resp.status()
            )));
        }
        let max_download_bytes = if spec.size_bytes > 0 {
            (spec.size_bytes as usize).min(MAX_WASM_BINARY_BYTES)
        } else {
            MAX_WASM_BINARY_BYTES
        };
        let init_cap = resp
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.min(max_download_bytes).min(512 * 1024))
            .unwrap_or(0);
        let mut bytes = Vec::with_capacity(init_cap);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| WasmError::Network(e.to_string()))?
        {
            if bytes.len().saturating_add(chunk.len()) > max_download_bytes {
                return Err(WasmError::Policy(format!(
                    "downloaded wasm binary exceeds {max_download_bytes}-byte limit"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
            return Err(WasmError::Verification(
                "downloaded payload is not a valid WebAssembly binary".into(),
            ));
        }
        let actual_sha = hex::encode(pipe_pq::sha256(&bytes));
        if actual_sha != expected_sha {
            return Err(WasmError::Verification(format!(
                "WASM SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )));
        }
        if spec.size_bytes > 0 && bytes.len() as u64 != spec.size_bytes {
            return Err(WasmError::Verification(format!(
                "WASM size_bytes mismatch: expected {}, got {}",
                spec.size_bytes,
                bytes.len()
            )));
        }
        let bytes_for_cache = bytes.clone();
        // Respect operator `max_disk_bytes` without overriding small budgets with a 32 MiB floor.
        let max_cache_bytes = (self.opts.max_disk_bytes / 4)
            .min(256 * 1024 * 1024)
            .min(self.opts.max_disk_bytes);
        let active_hashes: HashSet<String> = {
            let mut set: HashSet<String> = self
                .running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .instances
                .values()
                .map(|r| r.spec.sha256.trim().to_ascii_lowercase())
                .collect();
            for h in batch_keep_hashes {
                set.insert(h.clone());
            }
            set.insert(expected_sha.clone());
            set
        };
        let _ = tokio::task::spawn_blocking(move || {
            write_cached_wasm(
                &cache_dir,
                &cache_file,
                &bytes_for_cache,
                max_cache_bytes,
                &active_hashes,
            )
        })
        .await;
        Ok(bytes)
    }

    /// Snapshot live status reports for all running workloads (attached to heartbeats).
    pub fn status_reports(&self) -> Vec<WorkloadRuntimeStatus> {
        let guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<WorkloadRuntimeStatus> = guard
            .instances
            .values()
            .map(|r| WorkloadRuntimeStatus {
                assignment_id: r.spec.assignment_id.clone(),
                program_id: r.spec.program_id.clone(),
                version: r.spec.version.clone(),
                state: r.state.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                restarts: r.restarts.load(Ordering::Relaxed),
                rss_bytes: r.counters.rss_bytes.load(Ordering::Relaxed),
                disk_used_bytes: r.counters.disk_used_bytes.load(Ordering::Relaxed),
                cpu_ms_total: r.counters.cpu_ms_total.load(Ordering::Relaxed),
                net_rx_bytes: r.counters.net_rx_bytes.load(Ordering::Relaxed),
                net_tx_bytes: r.counters.net_tx_bytes.load(Ordering::Relaxed),
                custom_metrics: r
                    .counters
                    .custom_metrics
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
                last_error: r
                    .last_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            })
            .collect();
        out.sort_by(|a, b| a.assignment_id.cmp(&b.assignment_id));
        out
    }

    /// Live JSON view exposed in `pipe bt status --output json`.
    pub fn status_json(&self) -> Value {
        let reports = self.status_reports();
        json!({
            "enabled": true,
            "workloads_etag": self.current_etag(),
            "active_count": reports.len(),
            "workloads": reports,
        })
    }

    /// Gracefully stop all running WASM instances and release sockets/memory.
    pub fn shutdown(&self) {
        {
            let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutting_down = true;
            for (_, r) in guard.instances.drain() {
                r.stop_flag.store(true, Ordering::SeqCst);
                // Do NOT abort before incrementing epochs so `spawn_blocking` traps out cleanly
                // and runs `HostContext::drop` to release UDP sockets & ClusterKv ownership.
            }
        }
        self.engine.increment_epoch();
        *self
            .current_bundle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        // Signal `epoch_task` to keep ticking epochs for up to 5s until all in-flight
        // `spawn_blocking` instances exit cleanly (do NOT abort `epoch_task` prematurely!).
        let _ = self.shutdown_tx.send(true);
    }

    /// Gracefully stop all running WASM instances and await clean drain (up to 5s) while
    /// pumping Wasmtime epochs so callers exiting `main()` never drop the Tokio runtime with
    /// an active `spawn_blocking` compute loop stuck without an epoch ticker.
    pub async fn shutdown_and_wait(&self) {
        self.shutdown();
        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.active_instances.load(Ordering::Acquire) > 0
            && tokio::time::Instant::now() < drain_deadline
        {
            self.engine.increment_epoch();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.engine.increment_epoch();
    }
}

fn is_bundle_signer_revoked(bundle: &SignedWorkloadAssignmentBundle) -> bool {
    let revoked = pipe_bittorrent::manifest::revoked_witness_keys();
    if revoked.is_empty() {
        return false;
    }
    let pk_norm = bundle.public_key_hex.trim().to_ascii_lowercase();
    if revoked.contains(&pk_norm) {
        return true;
    }
    if let Some(ref pq) = bundle.pq_signature {
        if pq
            .pubkey_sha256()
            .ok()
            .is_some_and(|fp| revoked.contains(&fp))
        {
            return true;
        }
    }
    false
}

/// Stop all revoked/updated WASM tasks concurrently under a single shared 5-second deadline
/// (instead of awaiting up to 8 tasks serially for 40 seconds). If any outer task has not exited
/// after 5s, abort the outer task (preventing further loop iterations) and drain any still-running
/// `spawn_blocking` thread via `blocking_gate` while pumping epochs so no detached instance can
/// touch `scratch_dir` or overlap with a replacement instance.
async fn stop_running_tasks_gracefully(engine: &Arc<Engine>, to_stop: Vec<RunningWorkload>) {
    if to_stop.is_empty() {
        return;
    }
    engine.increment_epoch();
    let mut pending: Vec<(tokio::task::JoinHandle<()>, Arc<Semaphore>)> = to_stop
        .into_iter()
        .map(|r| (r.task, r.blocking_gate))
        .collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut epoch_tick = tokio::time::interval(Duration::from_millis(100));
    epoch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !pending.is_empty() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            let mut gates_to_drain: Vec<Arc<Semaphore>> = Vec::new();
            for (h, _) in &pending {
                h.abort();
            }
            for (h, gate) in pending {
                let _ = h.await;
                if gate.available_permits() == 0 {
                    gates_to_drain.push(gate);
                }
            }
            // Wait for any live `spawn_blocking` thread (`Module::new` / `run_wasm_instance`)
            // to observe `stop_flag` + epoch interruption and drop its `_blocking_permit`.
            while !gates_to_drain.is_empty() {
                gates_to_drain.retain(|g| g.available_permits() == 0);
                if gates_to_drain.is_empty() {
                    break;
                }
                let gate = gates_to_drain.swap_remove(0);
                let acquire = gate.clone().acquire_owned();
                tokio::pin!(acquire);
                tokio::select! {
                    _ = &mut acquire => {}
                    _ = epoch_tick.tick() => {
                        engine.increment_epoch();
                        gates_to_drain.push(gate);
                    }
                }
            }
            break;
        }
        // Reap any already-finished tasks immediately.
        let mut still_running = Vec::with_capacity(pending.len());
        for (h, gate) in pending {
            if h.is_finished() {
                let _ = h.await;
            } else {
                still_running.push((h, gate));
            }
        }
        pending = still_running;
        if pending.is_empty() {
            break;
        }
        let (mut first, first_gate) = pending.swap_remove(0);
        tokio::select! {
            _ = &mut first => {}
            _ = epoch_tick.tick() => {
                engine.increment_epoch();
                pending.push((first, first_gate));
            }
            _ = tokio::time::sleep_until(deadline) => {
                pending.push((first, first_gate));
            }
        }
    }
}

fn has_scratch_subdirs(scratch_root: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(scratch_root) else {
        return false;
    };
    rd.flatten()
        .any(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
}

async fn cleanup_scratch_dirs(scratch_root: PathBuf, ids: Vec<String>) {
    if ids.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        for aid in ids {
            if !is_valid_workload_slug(&aid) {
                continue;
            }
            let dir = scratch_root.join(aid.to_ascii_lowercase());
            if dir.parent() == Some(scratch_root.as_path())
                && std::fs::symlink_metadata(&dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    })
    .await;
}

async fn sweep_orphaned_scratch_dirs(scratch_root: PathBuf, keep_ids: HashSet<String>) {
    let _ = tokio::task::spawn_blocking(move || {
        let Ok(entries) = std::fs::read_dir(&scratch_root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.parent() != Some(scratch_root.as_path()) {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if !is_valid_workload_slug(&name) || keep_ids.contains(&name) {
                continue;
            }
            if std::fs::symlink_metadata(&path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    })
    .await;
}

fn sweep_tmp_files_in_dir(dir: &Path, recursive: bool, depth: usize) {
    if depth > 16 {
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
            let is_tmp = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".tmp-"));
            if is_tmp {
                let _ = std::fs::remove_file(&p);
            }
        } else if recursive && md.is_dir() {
            sweep_tmp_files_in_dir(&p, true, depth + 1);
        }
    }
}

fn sweep_stale_temp_files(data_dir: &Path) {
    sweep_tmp_files_in_dir(&data_dir.join("workloads"), false, 0);
    sweep_tmp_files_in_dir(&data_dir.join("workloads").join("cache"), false, 0);
    sweep_tmp_files_in_dir(&data_dir.join("workloads").join("scratch"), true, 0);
}

impl Drop for WorkloadSupervisorHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_cached_wasm(
    cache_dir: &Path,
    cache_file: &Path,
    bytes: &[u8],
    max_cache_bytes: u64,
    keep_hashes: &HashSet<String>,
) -> Result<()> {
    std::fs::create_dir_all(cache_dir)?;
    if std::fs::symlink_metadata(cache_file).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(WasmError::Policy(
            "refusing symlinked WASM cache target".into(),
        ));
    }
    let tmp = cache_dir.join(format!(".tmp-{}.wasm", rand::random::<u64>()));
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, cache_file)?;

    // Bounded LRU eviction on `workloads/cache/` so rotating WASM versions never leak disk space.
    if let Ok(entries) = std::fs::read_dir(cache_dir) {
        let mut files: Vec<(PathBuf, String, u64, std::time::SystemTime)> = Vec::new();
        let mut total_bytes = 0u64;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() || !md.is_file() {
                continue;
            }
            let Some(stem) = p
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".wasm"))
            else {
                continue;
            };
            if stem.starts_with('.') {
                continue;
            }
            let stem_lower = stem.to_ascii_lowercase();
            let sz = md.len();
            total_bytes = total_bytes.saturating_add(sz);
            let mtime = md.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            files.push((p, stem_lower, sz, mtime));
        }
        if total_bytes > max_cache_bytes {
            files.sort_by_key(|(_, _, _, mtime)| *mtime);
            for (p, stem, sz, _) in files {
                if total_bytes <= max_cache_bytes {
                    break;
                }
                if keep_hashes.contains(&stem) {
                    continue;
                }
                if std::fs::remove_file(&p).is_ok() {
                    total_bytes = total_bytes.saturating_sub(sz);
                }
            }
        }
    }
    Ok(())
}

fn state_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("workloads").join("state.json")
}

fn load_persisted_state(data_dir: &Path) -> (Option<i64>, Option<String>, bool, VecDeque<String>) {
    let p = state_file_path(data_dir);
    let Ok(md) = std::fs::symlink_metadata(&p) else {
        return (None, None, false, VecDeque::new());
    };
    if md.file_type().is_symlink() || !md.is_file() || md.len() > 16 * 1024 {
        return (None, None, false, VecDeque::new());
    }
    let Ok(raw) = std::fs::read(&p) else {
        return (None, None, false, VecDeque::new());
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return (None, None, false, VecDeque::new());
    };
    let issued = v.get("last_issued_at_unix").and_then(Value::as_i64);
    let active_etag = v
        .get("active_etag_at_issued_sec")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let active_was_revocation = v
        .get("active_etag_was_revocation")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| active_etag.as_deref() == Some("none"));
    if let Some(sup_arr) = v
        .get("superseded_etags_at_issued_sec")
        .and_then(Value::as_array)
    {
        let superseded = sup_arr
            .iter()
            .filter_map(Value::as_str)
            .take(64)
            .map(ToOwned::to_owned)
            .collect();
        return (issued, active_etag, active_was_revocation, superseded);
    }
    // Backward-compatible migration from legacy `seen_etags_at_issued_sec`: if only a single
    // ETag was recorded, treat it as the active ETag so daemon restarts never self-lockout.
    let legacy_seen: Vec<String> = v
        .get("seen_etags_at_issued_sec")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(64)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if legacy_seen.len() == 1 {
        let active = legacy_seen.into_iter().next();
        let was_rev = active.as_deref() == Some("none");
        (issued, active, was_rev, VecDeque::new())
    } else {
        let mut q: VecDeque<String> = legacy_seen.into_iter().collect();
        let active = active_etag.or_else(|| q.pop_back());
        let was_rev = active_was_revocation || active.as_deref() == Some("none");
        (issued, active, was_rev, q)
    }
}

fn save_persisted_state(
    data_dir: &Path,
    issued_at_unix: i64,
    active_etag: Option<&str>,
    active_was_revocation: bool,
    superseded_etags: &[String],
) -> Result<()> {
    let dir = data_dir.join("workloads");
    std::fs::create_dir_all(&dir)?;
    let target = state_file_path(data_dir);
    if std::fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(WasmError::Policy(
            "refusing symlinked WASM supervisor state file".into(),
        ));
    }
    let tmp = dir.join(format!(".tmp-state-{:016x}.json", rand::random::<u64>()));
    let body = serde_json::to_vec(&json!({
        "last_issued_at_unix": issued_at_unix,
        "active_etag_at_issued_sec": active_etag,
        "active_etag_was_revocation": active_was_revocation,
        "superseded_etags_at_issued_sec": superseded_etags,
    }))?;
    std::fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::WorkloadAssignmentDocument;
    use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, BT_WITNESS_MLDSA_DOMAIN};

    #[tokio::test]
    async fn supervisor_restart_reaccepts_active_bundle_and_blocks_superseded_same_second_etag() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = SigningKey::from_bytes(&[71u8; 32]);
        let node_key = Arc::new(SigningKey::from_bytes(&[72u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let signer_pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![signer_pk], vec![pq_fp]);
        let now = chrono::Utc::now().timestamp();
        let mk_bundle = |etag: &str, issued: i64| {
            SignedWorkloadAssignmentBundle::sign(
                WorkloadAssignmentDocument {
                    schema_version: 1,
                    node_pubkey: node_pk.clone(),
                    workloads_etag: etag.into(),
                    issued_at_unix: issued,
                    expires_at_unix: issued + 600,
                    assignments: vec![],
                },
                "s1",
                &signer,
            )
            .unwrap()
        };

        let opts = WorkloadSupervisorOptions {
            data_dir: tmp.path().to_path_buf(),
            api_url: String::new(),
            witness_keys: vec![],
            node_key: node_key.clone(),
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        };

        // 1. Apply etag-a then supersede it at the exact same second with etag-b.
        let sup1 = WorkloadSupervisorHandle::start(opts.clone()).unwrap();
        sup1.apply_verified_bundle(mk_bundle("etag-a", now), &trusted)
            .await
            .unwrap();
        sup1.apply_verified_bundle(mk_bundle("etag-b", now), &trusted)
            .await
            .unwrap();
        // Same-second replay of superseded etag-a MUST fail.
        assert!(sup1
            .apply_verified_bundle(mk_bundle("etag-a", now), &trusted)
            .await
            .is_err());
        sup1.shutdown();

        // 2. Restart supervisor from the same data_dir: re-applying the active bundle `etag-b`
        //    at the exact same `issued_at_unix` MUST succeed (no restart self-lockout!), while
        //    replaying the superseded `etag-a` MUST STILL fail!
        let sup2 = WorkloadSupervisorHandle::start(opts).unwrap();
        sup2.apply_verified_bundle(mk_bundle("etag-b", now), &trusted)
            .await
            .expect("restarting supervisor must accept its currently active bundle etag");
        assert!(
            sup2.apply_verified_bundle(mk_bundle("etag-a", now), &trusted)
                .await
                .is_err(),
            "superseded same-second etag must remain blocked across restarts"
        );
        sup2.shutdown();
    }

    #[tokio::test]
    async fn apply_verified_bundle_accepts_none_revocation_and_sweeps_orphaned_scratch_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let scratch_root = tmp.path().join("workloads").join("scratch");
        let orphan_dir = scratch_root.join("offline-revoked-job");
        let keep_dir = scratch_root.join("active-job");
        let non_workload_file = scratch_root.join("README.txt");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::create_dir_all(&keep_dir).unwrap();
        std::fs::write(orphan_dir.join("snapshot.bin"), vec![7u8; 4096]).unwrap();
        std::fs::write(keep_dir.join("data.bin"), vec![9u8; 64]).unwrap();
        std::fs::write(&non_workload_file, b"keep-non-dir-file").unwrap();

        // Direct sweep preserves `keep_ids` and non-directory files while deleting orphans.
        let mut keep = HashSet::new();
        keep.insert("active-job".to_owned());
        sweep_orphaned_scratch_dirs(scratch_root.clone(), keep).await;
        assert!(
            !orphan_dir.exists(),
            "orphaned scratch dir not in desired set must be removed"
        );
        assert!(
            keep_dir.exists(),
            "scratch dir in desired set must be preserved"
        );
        assert!(
            non_workload_file.exists(),
            "non-directory files under scratch_root must be ignored"
        );

        // Recreate orphan dir and apply a signed empty revocation bundle with workloads_etag="none":
        // both `offline-revoked-job` and `active-job` must be swept cleanly.
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::write(orphan_dir.join("leftover.bin"), vec![1u8; 128]).unwrap();

        let signer = SigningKey::from_bytes(&[81u8; 32]);
        let node_key = Arc::new(SigningKey::from_bytes(&[82u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let signer_pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![signer_pk], vec![pq_fp]);
        let now = chrono::Utc::now().timestamp();
        let revoke_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk,
                workloads_etag: "none".into(),
                issued_at_unix: now,
                expires_at_unix: now + 600,
                assignments: vec![],
            },
            "s1",
            &signer,
        )
        .unwrap();

        let sup = WorkloadSupervisorHandle::start(WorkloadSupervisorOptions {
            data_dir: tmp.path().to_path_buf(),
            api_url: String::new(),
            witness_keys: vec![],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        })
        .unwrap();

        sup.apply_verified_bundle(revoke_bundle, &trusted)
            .await
            .expect("empty revocation bundle with workloads_etag='none' must apply cleanly");
        assert_eq!(sup.current_etag(), "none");
        assert!(
            !orphan_dir.exists(),
            "offline-revoked scratch dir must be swept on bundle apply"
        );
        assert!(
            !keep_dir.exists(),
            "all non-desired scratch dirs must be swept on empty revocation bundle"
        );
        assert!(
            non_workload_file.exists(),
            "non-directory files under scratch_root must remain untouched"
        );
        sup.shutdown();
    }

    #[tokio::test]
    async fn sync_if_etag_changed_proactively_renews_expiring_bundle_without_restarting_workload() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Minimal sleeping WASM module: imports pipe.pipe_sleep_ms + pipe.pipe_is_stopping,
        // loops sleeping 25ms until stopping, returns 0.
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section: type 0 = () -> i32, type 1 = (i32) -> i32 (10 payload bytes)
        wasm.extend_from_slice(&[
            0x01, 0x0a, 0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        ]);
        // Import section: func 0 = pipe.pipe_is_stopping (type 0), func 1 = pipe.pipe_sleep_ms (type 1)
        let mut imp = vec![0x02];
        for (name, ty) in [("pipe_is_stopping", 0u8), ("pipe_sleep_ms", 1u8)] {
            imp.push(4);
            imp.extend_from_slice(b"pipe");
            imp.push(name.len() as u8);
            imp.extend_from_slice(name.as_bytes());
            imp.push(0x00);
            imp.push(ty);
        }
        wasm.push(0x02);
        wasm.push(imp.len() as u8);
        wasm.extend_from_slice(&imp);
        // Function section: func 2 = type 0
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // Memory section: 1 page
        wasm.extend_from_slice(&[0x05, 0x03, 0x01, 0x00, 0x01]);
        // Export section: "memory" -> mem 0, "pipe_run" -> func 2
        wasm.extend_from_slice(&[
            0x07, 0x15, 0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p',
            b'i', b'p', b'e', b'_', b'r', b'u', b'n', 0x00, 0x02,
        ]);
        // Code: loop { if pipe_is_stopping() != 0 { break; } drop(pipe_sleep_ms(25)); br 0 } return 0
        let body = vec![
            0x00, // 0 locals
            0x02, 0x40, // block
            0x03, 0x40, // loop
            0x10, 0x00, // call pipe_is_stopping
            0x0d, 0x01, // br_if 1 (break block)
            0x41, 25, // i32.const 25
            0x10, 0x01, // call pipe_sleep_ms
            0x1a, // drop
            0x0c, 0x00, // br 0 (continue loop)
            0x0b, // end loop
            0x0b, // end block
            0x41, 0x00, // i32.const 0
            0x0b, // end func
        ];
        wasm.push(0x0a);
        wasm.push((2 + body.len()) as u8);
        wasm.push(0x01);
        wasm.push(body.len() as u8);
        wasm.extend_from_slice(&body);

        let wasm_sha = hex::encode(pipe_pq::sha256(&wasm));
        let signer = SigningKey::from_bytes(&[91u8; 32]);
        let node_key = Arc::new(SigningKey::from_bytes(&[92u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let signer_pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![signer_pk.clone()], vec![pq_fp.clone()]);

        let mock = MockServer::start().await;
        let jwks = serde_json::json!({
            "witnesses": [{
                "witness_id": "s1",
                "public_key_hex": signer_pk,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": pq_fp,
                "active": true
            }],
            "signers": [{
                "signer_id": "s1",
                "public_key_hex": signer_pk,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": pq_fp,
                "dedicated_key": false
            }]
        });
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/witness-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&jwks))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&jwks))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/models/swarm/workloads/programs/sleeper/0.1.0.wasm",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_raw(wasm.clone(), "application/wasm"))
            .mount(&mock)
            .await;

        let spec = AssignedWorkloadSpec {
            assignment_id: "renew-job".into(),
            program_id: "sleeper".into(),
            version: "0.1.0".into(),
            sha256: wasm_sha,
            size_bytes: wasm.len() as u64,
            wasm_url: "/v1/models/swarm/workloads/programs/sleeper/0.1.0.wasm".into(),
            capabilities: crate::manifest::WorkloadCapabilities {
                max_disk_bytes: 16 * 1024 * 1024,
                ..Default::default()
            },
            config: serde_json::json!({}),
            epoch: 1,
        };

        let now = chrono::Utc::now().timestamp();
        // Initial bundle expires in 120s (inside BUNDLE_RENEWAL_LEAD_SECS = 300s).
        let expiring_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "etag-stable".into(),
                issued_at_unix: now - 780,
                expires_at_unix: now + 120,
                assignments: vec![spec.clone()],
            },
            "s1",
            &signer,
        )
        .unwrap();
        // Renewed bundle served by mock has the SAME etag & assignment, but expires in +900s!
        let renewed_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk,
                workloads_etag: "etag-stable".into(),
                issued_at_unix: now,
                expires_at_unix: now + 900,
                assignments: vec![spec],
            },
            "s1",
            &signer,
        )
        .unwrap();
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/assigned"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&renewed_bundle))
            .expect(1)
            .mount(&mock)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let sup = WorkloadSupervisorHandle::start(WorkloadSupervisorOptions {
            data_dir: tmp.path().to_path_buf(),
            api_url: mock.uri(),
            witness_keys: vec![signer_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        })
        .unwrap();

        sup.apply_verified_bundle(expiring_bundle, &trusted)
            .await
            .expect("apply expiring bundle");
        assert!(sup.needs_bundle_renewal(now));
        let scratch_marker = tmp
            .path()
            .join("workloads")
            .join("scratch")
            .join("renew-job")
            .join("keep.txt");
        std::fs::create_dir_all(scratch_marker.parent().unwrap()).unwrap();
        std::fs::write(&scratch_marker, b"state").unwrap();

        // Heartbeat with the SAME etag MUST proactively fetch and apply the renewed bundle!
        let synced = sup
            .sync_if_etag_changed("etag-stable")
            .await
            .expect("proactive renewal sync");
        assert!(synced, "expiring bundle must trigger proactive renewal");
        assert!(
            !sup.needs_bundle_renewal(now),
            "renewed bundle expiry must be pushed out of the renewal window"
        );
        // Second heartbeat with same etag MUST be a no-op now that expiry is +900s away.
        let synced_again = sup
            .sync_if_etag_changed("etag-stable")
            .await
            .expect("second sync after renewal");
        assert!(!synced_again);

        let reports = sup.status_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].state, "running");
        assert_eq!(
            reports[0].restarts, 0,
            "proactive renewal must not restart running workload"
        );
        assert!(
            scratch_marker.exists(),
            "proactive renewal must preserve workload scratch files"
        );
        sup.shutdown();
    }

    #[tokio::test]
    async fn same_second_revocation_blocks_replay_of_unseen_active_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = SigningKey::from_bytes(&[87u8; 32]);
        let node_key = Arc::new(SigningKey::from_bytes(&[88u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let signer_pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![signer_pk], vec![pq_fp]);
        let now = chrono::Utc::now().timestamp();

        let revoke_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "none".into(),
                issued_at_unix: now,
                expires_at_unix: now + 600,
                assignments: vec![],
            },
            "s1",
            &signer,
        )
        .unwrap();
        let unseen_active = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk,
                workloads_etag: "etag-pre-revoke".into(),
                issued_at_unix: now,
                expires_at_unix: now + 600,
                assignments: vec![AssignedWorkloadSpec {
                    assignment_id: "job-revoked".into(),
                    program_id: "demo-worker".into(),
                    version: "0.1.0".into(),
                    sha256: "cc".repeat(32),
                    size_bytes: 1024,
                    wasm_url: "/v1/models/swarm/workloads/programs/p/0.1.0.wasm".into(),
                    capabilities: crate::manifest::WorkloadCapabilities::default(),
                    config: serde_json::json!({}),
                    epoch: 1,
                }],
            },
            "s1",
            &signer,
        )
        .unwrap();

        let sup = WorkloadSupervisorHandle::start(WorkloadSupervisorOptions {
            data_dir: tmp.path().to_path_buf(),
            api_url: String::new(),
            witness_keys: vec![],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        })
        .unwrap();
        sup.apply_verified_bundle(revoke_bundle, &trusted)
            .await
            .unwrap();
        let err = sup
            .apply_verified_bundle(unseen_active, &trusted)
            .await
            .expect_err("same-second pre-revocation bundle replay MUST be refused");
        assert!(err.to_string().contains("revocation"));
        sup.shutdown();
    }

    #[tokio::test]
    async fn partial_revocation_with_step2_failure_preserves_signature_and_allows_none_revocation()
    {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Minimal sleeping WASM module: imports pipe.pipe_sleep_ms + pipe.pipe_is_stopping,
        // loops sleeping 25ms until stopping, returns 0.
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        wasm.extend_from_slice(&[
            0x01, 0x0a, 0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        ]);
        let mut imp = vec![0x02];
        for (name, ty) in [("pipe_is_stopping", 0u8), ("pipe_sleep_ms", 1u8)] {
            imp.push(4);
            imp.extend_from_slice(b"pipe");
            imp.push(name.len() as u8);
            imp.extend_from_slice(name.as_bytes());
            imp.push(0x00);
            imp.push(ty);
        }
        wasm.push(0x02);
        wasm.push(imp.len() as u8);
        wasm.extend_from_slice(&imp);
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        wasm.extend_from_slice(&[0x05, 0x03, 0x01, 0x00, 0x01]);
        wasm.extend_from_slice(&[
            0x07, 0x15, 0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x08, b'p',
            b'i', b'p', b'e', b'_', b'r', b'u', b'n', 0x00, 0x02,
        ]);
        let body = vec![
            0x00, 0x02, 0x40, 0x03, 0x40, 0x10, 0x00, 0x0d, 0x01, 0x41, 25, 0x10, 0x01, 0x1a, 0x0c,
            0x00, 0x0b, 0x0b, 0x41, 0x00, 0x0b,
        ];
        wasm.push(0x0a);
        wasm.push((2 + body.len()) as u8);
        wasm.push(0x01);
        wasm.push(body.len() as u8);
        wasm.extend_from_slice(&body);
        let wasm_sha = hex::encode(pipe_pq::sha256(&wasm));
        let signer = SigningKey::from_bytes(&[95u8; 32]);
        let node_key = Arc::new(SigningKey::from_bytes(&[96u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let signer_pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![signer_pk.clone()], vec![pq_fp.clone()]);

        let mock = MockServer::start().await;
        let jwks = serde_json::json!({
            "witnesses": [{
                "witness_id": "s1",
                "public_key_hex": signer_pk,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": pq_fp,
                "active": true
            }],
            "signers": [{
                "signer_id": "s1",
                "public_key_hex": signer_pk,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": pq_fp,
                "dedicated_key": false
            }]
        });
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/witness-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&jwks))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&jwks))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/programs/ok/0.1.0.wasm"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(wasm.clone(), "application/wasm"))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/models/swarm/workloads/programs/broken/0.1.0.wasm",
            ))
            .respond_with(ResponseTemplate::new(503))
            .mount(&mock)
            .await;

        let make_spec = |aid: &str, prog: &str, sha: &str| AssignedWorkloadSpec {
            assignment_id: aid.into(),
            program_id: prog.into(),
            version: "0.1.0".into(),
            sha256: sha.into(),
            size_bytes: wasm.len() as u64,
            wasm_url: format!("/v1/models/swarm/workloads/programs/{prog}/0.1.0.wasm"),
            capabilities: crate::manifest::WorkloadCapabilities {
                max_disk_bytes: 16 * 1024 * 1024,
                ..Default::default()
            },
            config: serde_json::json!({}),
            epoch: 1,
        };
        let spec_a = make_spec("job-a", "ok", &wasm_sha);
        let spec_b = make_spec("job-b", "ok", &wasm_sha);
        let spec_c_broken = make_spec("job-c", "broken", &"ee".repeat(32));

        let now = chrono::Utc::now().timestamp();
        let initial_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "etag-initial".into(),
                issued_at_unix: now,
                expires_at_unix: now + 900,
                assignments: vec![spec_a, spec_b.clone()],
            },
            "s1",
            &signer,
        )
        .unwrap();
        let partial_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "etag-partial".into(),
                issued_at_unix: now + 1,
                expires_at_unix: now + 901,
                assignments: vec![spec_b, spec_c_broken],
            },
            "s1",
            &signer,
        )
        .unwrap();
        let full_revoke_bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk,
                workloads_etag: "none".into(),
                issued_at_unix: now + 2,
                expires_at_unix: now + 902,
                assignments: vec![],
            },
            "s1",
            &signer,
        )
        .unwrap();

        let step = Arc::new(AtomicUsize::new(0));
        let step_c = step.clone();
        let partial_json = serde_json::to_value(&partial_bundle).unwrap();
        let revoke_json = serde_json::to_value(&full_revoke_bundle).unwrap();
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/workloads/assigned"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = step_c.fetch_add(1, AtomicOrdering::SeqCst);
                if n == 0 {
                    // First retry still serves partial bundle (broken binary -> HTTP 503).
                    ResponseTemplate::new(200).set_body_json(&partial_json)
                } else {
                    // Second sync serves full revocation ("none").
                    ResponseTemplate::new(200).set_body_json(&revoke_json)
                }
            })
            .mount(&mock)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let sup = WorkloadSupervisorHandle::start(WorkloadSupervisorOptions {
            data_dir: tmp.path().to_path_buf(),
            api_url: mock.uri(),
            witness_keys: vec![signer_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        })
        .unwrap();

        sup.apply_verified_bundle(initial_bundle, &trusted)
            .await
            .expect("apply initial bundle");
        assert_eq!(sup.status_reports().len(), 2);

        // Partial revocation stops job-a immediately, then fails Step 2 downloading job-c.
        assert!(sup
            .apply_verified_bundle(partial_bundle, &trusted)
            .await
            .is_err());
        let after_partial = sup.status_reports();
        assert_eq!(after_partial.len(), 1);
        assert_eq!(after_partial[0].assignment_id, "job-b");
        assert_eq!(
            sup.current_etag(),
            "",
            "surviving workloads must leave dirty empty etag sentinel, not 'none'"
        );

        // Next heartbeat retrying etag-partial fails Step 2 again, but MUST NOT falsely
        // conclude that the active bundle's signature was corrupted and tear down job-b!
        assert!(sup.sync_if_etag_changed("etag-partial").await.is_err());
        let after_retry = sup.status_reports();
        assert_eq!(
            after_retry.len(),
            1,
            "surviving workload job-b must NOT be torn down on transient Step 2 failure"
        );
        assert_eq!(after_retry[0].assignment_id, "job-b");

        // Subsequent heartbeat with remote_etag="none" MUST NOT short-circuit and MUST revoke job-b!
        let revoked = sup
            .sync_if_etag_changed("none")
            .await
            .expect("full revocation after partial failure must succeed");
        assert!(revoked);
        assert!(sup.status_reports().is_empty());
        assert_eq!(sup.current_etag(), "none");
        sup.shutdown();
    }

    #[tokio::test]
    async fn workload_binary_download_signs_same_origin_and_omits_auth_on_third_party_origin() {
        use ed25519_dalek::{Signature, Verifier};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let api_server = MockServer::start().await;
        let other_server = MockServer::start().await;
        // Minimal valid WASM module: imports pipe_is_stopping + pipe_sleep_ms, exports pipe_run.
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend_from_slice(&[
            0x01, 0x0a, 0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        ]);
        wasm.extend_from_slice(&[0x02, 0x2e, 0x02]);
        wasm.extend_from_slice(b"\x04pipe\x10pipe_is_stopping\x00\x00");
        wasm.extend_from_slice(b"\x04pipe\x0dpipe_sleep_ms\x00\x01");
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        wasm.extend_from_slice(b"\x07\x0c\x01\x08pipe_run\x00\x02");
        wasm.extend_from_slice(&[
            0x0a, 0x17, 0x01, 0x15, 0x00, 0x02, 0x40, 0x03, 0x40, 0x10, 0x00, 0x0d, 0x01, 0x41,
            0x32, 0x10, 0x01, 0x1a, 0x0c, 0x00, 0x0b, 0x0b, 0x41, 0x00, 0x0b,
        ]);
        let sha = hex::encode(pipe_pq::sha256(&wasm));
        let signer = SigningKey::from_bytes(&[73u8; 32]);
        let signer_pk = hex::encode(signer.verifying_key().to_bytes());
        let pq_fp = pipe_pq::mldsa::mldsa65_pubkey_sha256(&pipe_pq::mldsa::derive_mldsa_seed(
            pipe_pq::mldsa::BT_WITNESS_MLDSA_DOMAIN,
            &signer.to_bytes(),
        ))
        .unwrap();
        let trusted = TrustedWitnessKeySet::new(vec![signer_pk.clone()], vec![pq_fp]);
        let node_key = Arc::new(SigningKey::from_bytes(&[74u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let expected_vk = node_key.verifying_key();

        let saw_valid_sig = Arc::new(AtomicBool::new(false));
        let saw_valid_sig_c = saw_valid_sig.clone();
        let expected_pk_c = node_pk.clone();
        let wasm_api = wasm.clone();
        Mock::given(method("GET"))
            .and(path(
                "/v1/models/swarm/workloads/programs/gated-prog/1.0.0.wasm",
            ))
            .respond_with(move |req: &wiremock::Request| {
                let hdr = |name: &str| {
                    req.headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                };
                if let (Some(pk), Some(ts), Some(sig_hex), Some(pq_pk), Some(pq_sig)) = (
                    hdr("x-pipe-node-pubkey"),
                    hdr("x-pipe-node-ts"),
                    hdr("x-pipe-node-sig"),
                    hdr("x-pipe-node-pq-pubkey"),
                    hdr("x-pipe-node-pq-sig"),
                ) {
                    let msg = format!(
                        "pipe-edge-origin-v1\n{pk}\n{ts}\nworkloads-program\ngated-prog/1.0.0"
                    );
                    let sig_ok = pk == expected_pk_c
                        && hex::decode(sig_hex)
                            .ok()
                            .and_then(|b| <[u8; 64]>::try_from(b).ok())
                            .is_some_and(|b| {
                                expected_vk
                                    .verify(msg.as_bytes(), &Signature::from_bytes(&b))
                                    .is_ok()
                            });
                    let pq_ok = pipe_pq::mldsa::PqDetachedSignature {
                        algorithm: pipe_pq::mldsa::ML_DSA_65_ALG.to_owned(),
                        pubkey_hex: pq_pk.to_owned(),
                        signature_hex: pq_sig.to_owned(),
                    }
                    .verify(msg.as_bytes())
                    .is_ok();
                    if sig_ok && pq_ok {
                        saw_valid_sig_c.store(true, Ordering::SeqCst);
                    }
                }
                ResponseTemplate::new(200).set_body_raw(wasm_api.clone(), "application/wasm")
            })
            .mount(&api_server)
            .await;

        let leaked_auth = Arc::new(AtomicBool::new(false));
        let leaked_auth_c = leaked_auth.clone();
        let wasm_other = wasm.clone();
        Mock::given(method("GET"))
            .and(path("/mirror/other-prog/1.0.0.wasm"))
            .respond_with(move |req: &wiremock::Request| {
                if req.headers.contains_key("x-pipe-node-pubkey")
                    || req.headers.contains_key("x-pipe-node-sig")
                    || req.headers.contains_key("x-pipe-node-pq-sig")
                {
                    leaked_auth_c.store(true, Ordering::SeqCst);
                }
                ResponseTemplate::new(200).set_body_raw(wasm_other.clone(), "application/wasm")
            })
            .mount(&other_server)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let sup = WorkloadSupervisorHandle::start(WorkloadSupervisorOptions {
            data_dir: tmp.path().to_path_buf(),
            api_url: api_server.uri(),
            witness_keys: vec![signer_pk],
            node_key: node_key.clone(),
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        })
        .unwrap();

        let now = chrono::Utc::now().timestamp();
        let bundle = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk.clone(),
                workloads_etag: "etag-auth-1".into(),
                issued_at_unix: now,
                expires_at_unix: now + 900,
                assignments: vec![AssignedWorkloadSpec {
                    assignment_id: "job-same-origin".into(),
                    program_id: "gated-prog".into(),
                    version: "1.0.0".into(),
                    sha256: sha.clone(),
                    size_bytes: wasm.len() as u64,
                    wasm_url: "/v1/models/swarm/workloads/programs/gated-prog/1.0.0.wasm".into(),
                    capabilities: crate::manifest::WorkloadCapabilities::default(),
                    config: serde_json::json!({}),
                    epoch: 1,
                }],
            },
            "signer-1",
            &signer,
        )
        .unwrap();
        sup.apply_verified_bundle(bundle, &trusted)
            .await
            .expect("same-origin signed download must succeed");
        assert!(
            saw_valid_sig.load(Ordering::SeqCst),
            "same-origin program download must carry valid Ed25519 + ML-DSA-65 node auth headers"
        );

        // Fresh temp dir (empty binary cache) fetching from a different origin (different port)
        // must NOT attach node auth headers.
        let tmp2 = tempfile::tempdir().unwrap();
        let sup2 = WorkloadSupervisorHandle::start(WorkloadSupervisorOptions {
            data_dir: tmp2.path().to_path_buf(),
            api_url: api_server.uri(),
            witness_keys: vec![],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            max_disk_bytes: 32 * 1024 * 1024,
            max_ram_per_workload_bytes: 64 * 1024 * 1024,
            max_egress_bps_per_workload: 0,
            allow_loopback_for_test: true,
            verbose: false,
        })
        .unwrap();
        let bundle2 = SignedWorkloadAssignmentBundle::sign(
            WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk,
                workloads_etag: "etag-other-origin".into(),
                issued_at_unix: now + 1,
                expires_at_unix: now + 901,
                assignments: vec![AssignedWorkloadSpec {
                    assignment_id: "job-other-origin".into(),
                    program_id: "other-prog".into(),
                    version: "1.0.0".into(),
                    sha256: sha,
                    size_bytes: wasm.len() as u64,
                    wasm_url: format!("{}/mirror/other-prog/1.0.0.wasm", other_server.uri()),
                    capabilities: crate::manifest::WorkloadCapabilities::default(),
                    config: serde_json::json!({}),
                    epoch: 1,
                }],
            },
            "signer-1",
            &signer,
        )
        .unwrap();
        sup2.apply_verified_bundle(bundle2, &trusted)
            .await
            .expect("other-origin loopback download must succeed");
        assert!(
            !leaked_auth.load(Ordering::SeqCst),
            "cross-origin program download must never send x-pipe-node-* auth headers"
        );

        sup.shutdown();
        sup2.shutdown();
    }
}
