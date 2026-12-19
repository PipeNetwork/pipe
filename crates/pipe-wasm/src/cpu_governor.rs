//! Real CPU-time governor for WASM workload instances.
//!
//! Every workload instance runs its guest (and every host call the guest makes) on exactly one
//! OS thread, so that thread's CPU clock is an exact measure of what the workload costs the
//! operator's machine: guest code, host-side SHA-256 / Ed25519 / Reed-Solomon, memory copies.
//! Time spent blocked in a host call (sleeping, waiting for UDP or HTTP) is not CPU time and is
//! never counted.
//!
//! Two limits are enforced, both as non-trapping token buckets that are settled by sleeping the
//! guest thread:
//! - a per-instance share of ONE core ([`WorkloadCpuLimits::max_cpu_percent_per_workload`]);
//! - a node-wide ceiling across all instances of one supervisor
//!   ([`WorkloadCpuLimits::max_total_cpu_percent`]), shared through [`NodeCpuGovernor`].
//!
//! Debt is never forgiven: a slice that overshoots (the guest is only observed at Wasmtime epoch
//! deadlines and at host-call entry) is slept off in full before the guest continues, so the
//! long-run average respects the budget no matter how the guest behaves.
//!
//! Where the platform has no per-thread CPU clock the governor falls back to the Wasmtime fuel
//! counter plus the per-hostcall fuel charges as its CPU estimate; the buckets and the pacing are
//! identical.

use crate::manifest::MAX_CONCURRENT_WORKLOADS;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default share of one core a single workload instance may use.
pub const DEFAULT_MAX_CPU_PERCENT_PER_WORKLOAD: u32 = 50;
/// Upper bound of the default ceiling across all workload instances (200 = two cores).
pub const DEFAULT_MAX_TOTAL_CPU_PERCENT: u32 = 200;
/// The default ceiling across all workload instances never exceeds this share of each core the
/// process may run on, so a small machine keeps most of its CPU for the node itself.
pub const DEFAULT_TOTAL_CPU_PERCENT_PER_CORE: u32 = 50;
/// Lowest accepted value for either limit.
pub const MIN_CPU_PERCENT: u32 = 5;
/// One instance runs on one thread, so it can never use more than one core.
pub const MAX_CPU_PERCENT_PER_WORKLOAD: u32 = 100;
/// Every instance at a full core each.
pub const MAX_TOTAL_CPU_PERCENT: u32 = 100 * MAX_CONCURRENT_WORKLOADS as u32;

/// Fuel the fallback accounting equates with 100 ms of one core.
pub(crate) const TARGET_FUEL_PER_100MS: u64 = 500_000_000;

/// Unused budget is banked for at most this long, so the cap holds over windows of about a
/// second rather than only in the long run.
const BURST_WINDOW_NS: i64 = 200_000_000;
/// An instance that used more than its guaranteed share stops being treated as "over its share"
/// after at most this much CPU debt has been repaid.
const FAIR_DEBT_FLOOR_NS: i64 = 1_000_000_000;
/// Debts shorter than this are carried to the next check instead of slept off.
const MIN_PACE_SLEEP: Duration = Duration::from_millis(1);
/// Debt is slept off in steps of at most this length so `stop_flag` stays responsive.
const PACE_SLEEP_STEP: Duration = Duration::from_millis(10);
/// Host calls settle the buckets at most this often (the epoch deadline settles them as well).
const HOST_SETTLE_INTERVAL: Duration = Duration::from_millis(20);
/// Longest wall-clock gap credited in one step; the buckets are capped far below this anyway.
const MAX_ACCOUNTED_GAP_NS: i64 = 3_600_000_000_000;

/// Operator CPU limits for WASM workloads, in percent of one core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadCpuLimits {
    /// Share of ONE core a single workload instance may use (clamped to 5..=100, default 50).
    pub max_cpu_percent_per_workload: u32,
    /// Ceiling across all workload instances together (clamped to 5..=800, default
    /// [`default_max_total_cpu_percent`]).
    pub max_total_cpu_percent: u32,
}

impl Default for WorkloadCpuLimits {
    fn default() -> Self {
        Self {
            max_cpu_percent_per_workload: DEFAULT_MAX_CPU_PERCENT_PER_WORKLOAD,
            max_total_cpu_percent: default_max_total_cpu_percent(),
        }
    }
}

/// Default node-wide ceiling for this machine: min(200, 50 x available cores) percent of one
/// core. `available_parallelism` honours CPU affinity and (on Linux) cgroup CPU quotas; when it
/// cannot be determined the machine is assumed to have a single core.
pub fn default_max_total_cpu_percent() -> u32 {
    default_max_total_cpu_percent_for(std::thread::available_parallelism().map_or(1, |n| n.get()))
}

fn default_max_total_cpu_percent_for(cores: usize) -> u32 {
    u32::try_from(cores.max(1))
        .unwrap_or(u32::MAX)
        .saturating_mul(DEFAULT_TOTAL_CPU_PERCENT_PER_CORE)
        .min(DEFAULT_MAX_TOTAL_CPU_PERCENT)
}

impl WorkloadCpuLimits {
    /// The limits actually enforced: out-of-range values are clamped, never treated as
    /// "unlimited".
    pub fn clamped(self) -> Self {
        Self {
            max_cpu_percent_per_workload: self
                .max_cpu_percent_per_workload
                .clamp(MIN_CPU_PERCENT, MAX_CPU_PERCENT_PER_WORKLOAD),
            max_total_cpu_percent: self
                .max_total_cpu_percent
                .clamp(MIN_CPU_PERCENT, MAX_TOTAL_CPU_PERCENT),
        }
    }
}

/// CPU time consumed so far by the calling thread, or `None` where the platform has no
/// per-thread CPU clock.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
pub(crate) fn thread_cpu_time_ns() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, exclusively borrowed `timespec` for the duration of the call and
    // `CLOCK_THREAD_CPUTIME_ID` is a clock id defined by this platform.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return None;
    }
    Some(
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64),
    )
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
pub(crate) fn thread_cpu_time_ns() -> Option<u64> {
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CpuSource {
    /// The guest thread's CPU clock.
    ThreadClock,
    /// Wasmtime fuel plus per-hostcall charges (platforms without a per-thread CPU clock).
    Fuel,
}

struct NodeBucket {
    tokens_ns: i64,
    last_refill: Instant,
}

/// Node-wide CPU budget shared by every workload instance of one supervisor.
pub struct NodeCpuGovernor {
    per_workload_ppm: u64,
    total_ppm: u64,
    source: CpuSource,
    active_instances: AtomicUsize,
    bucket: Mutex<NodeBucket>,
}

impl NodeCpuGovernor {
    pub fn new(limits: WorkloadCpuLimits) -> Arc<Self> {
        let source = if thread_cpu_time_ns().is_some() {
            CpuSource::ThreadClock
        } else {
            CpuSource::Fuel
        };
        Self::with_source(limits, source)
    }

    /// Force the fuel-based fallback even where a thread CPU clock exists.
    #[cfg(test)]
    pub(crate) fn new_fuel_accounted_for_test(limits: WorkloadCpuLimits) -> Arc<Self> {
        Self::with_source(limits, CpuSource::Fuel)
    }

    fn with_source(limits: WorkloadCpuLimits, source: CpuSource) -> Arc<Self> {
        let limits = limits.clamped();
        let total_ppm = u64::from(limits.max_total_cpu_percent) * 10_000;
        Arc::new(Self {
            per_workload_ppm: u64::from(limits.max_cpu_percent_per_workload) * 10_000,
            total_ppm,
            source,
            active_instances: AtomicUsize::new(0),
            bucket: Mutex::new(NodeBucket {
                tokens_ns: burst_ns(total_ppm),
                last_refill: Instant::now(),
            }),
        })
    }

    /// The limits being enforced (after clamping).
    pub fn limits(&self) -> WorkloadCpuLimits {
        WorkloadCpuLimits {
            max_cpu_percent_per_workload: (self.per_workload_ppm / 10_000) as u32,
            max_total_cpu_percent: (self.total_ppm / 10_000) as u32,
        }
    }

    /// Share every running instance is guaranteed regardless of what the others do. The shares
    /// of all running instances never add up to more than the node-wide ceiling.
    fn fair_ppm(&self) -> u64 {
        let n = self.active_instances.load(Ordering::Relaxed).max(1) as u64;
        (self.total_ppm / n).clamp(1, self.per_workload_ppm)
    }

    /// Charge `cpu_ns` of consumed CPU against the node-wide bucket and return its balance.
    fn charge(&self, now: Instant, cpu_ns: i64) -> i64 {
        let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let wall_ns = duration_ns(now.saturating_duration_since(bucket.last_refill));
        if now > bucket.last_refill {
            bucket.last_refill = now;
        }
        bucket.tokens_ns = settle_bucket(bucket.tokens_ns, wall_ns, self.total_ppm, cpu_ns);
        bucket.tokens_ns
    }
}

/// Per-instance CPU accounting. Must be created, used and dropped on the thread that executes
/// the guest, because it reads that thread's CPU clock.
pub struct InstanceCpuGovernor {
    node: Arc<NodeCpuGovernor>,
    last_wall: Instant,
    last_cpu_ns: u64,
    /// Budget at the per-workload rate; negative = debt that must be slept off.
    own_tokens_ns: i64,
    /// Budget at the guaranteed fair-share rate; while it is non-negative this instance is not
    /// made to wait for node-wide debt run up by other instances.
    fair_tokens_ns: i64,
    /// Estimated host-call cost since the last settlement (fuel units, fallback accounting).
    host_fuel_used: u64,
    /// Virtual CPU clock advanced from fuel (fallback accounting only).
    fuel_cpu_ns: u64,
}

impl InstanceCpuGovernor {
    pub fn new(node: Arc<NodeCpuGovernor>) -> Self {
        let cpu_now_ns = match node.source {
            CpuSource::ThreadClock => thread_cpu_time_ns().unwrap_or(0),
            CpuSource::Fuel => 0,
        };
        Self::new_at(node, Instant::now(), cpu_now_ns)
    }

    fn new_at(node: Arc<NodeCpuGovernor>, now: Instant, cpu_now_ns: u64) -> Self {
        node.active_instances.fetch_add(1, Ordering::Relaxed);
        let own_tokens_ns = burst_ns(node.per_workload_ppm);
        let fair_tokens_ns = burst_ns(node.fair_ppm());
        Self {
            node,
            last_wall: now,
            last_cpu_ns: cpu_now_ns,
            own_tokens_ns,
            fair_tokens_ns,
            host_fuel_used: 0,
            fuel_cpu_ns: 0,
        }
    }

    /// Record the estimated cost of a host call without settling.
    pub(crate) fn add_host_fuel(&mut self, cost: u64) {
        self.host_fuel_used = self.host_fuel_used.saturating_add(cost);
    }

    /// Record the estimated cost of a host call; returns `true` when enough wall time has passed
    /// since the last settlement that the caller should run [`Self::settle_and_pace`] now.
    pub(crate) fn charge_host(&mut self, cost: u64) -> bool {
        self.add_host_fuel(cost);
        Instant::now().saturating_duration_since(self.last_wall) >= HOST_SETTLE_INTERVAL
    }

    /// Account the CPU consumed since the last settlement and sleep off any debt against the
    /// per-workload and node-wide budgets, in short steps so `stop` is honoured promptly.
    /// `wasm_fuel_used` is the guest fuel burned since the caller last refilled the Wasmtime
    /// fuel reservoir (used by the fallback accounting only). Returns `false` if `stop` was
    /// observed.
    pub(crate) fn settle_and_pace(&mut self, wasm_fuel_used: u64, stop: &AtomicBool) -> bool {
        let fuel = wasm_fuel_used.saturating_add(std::mem::take(&mut self.host_fuel_used));
        let mut now = Instant::now();
        if self.node.source == CpuSource::Fuel {
            // One thread cannot have used more CPU than the wall time that passed, however
            // generous the fuel estimate for a trivial loop is.
            let wall_ns = duration_ns(now.saturating_duration_since(self.last_wall)) as u64;
            self.fuel_cpu_ns = self
                .fuel_cpu_ns
                .saturating_add(fuel_to_cpu_ns(fuel).min(wall_ns));
        }
        loop {
            let cpu_now_ns = match self.node.source {
                CpuSource::ThreadClock => thread_cpu_time_ns().unwrap_or(self.last_cpu_ns),
                CpuSource::Fuel => self.fuel_cpu_ns,
            };
            let wait = self.account(now, cpu_now_ns);
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            if wait < MIN_PACE_SLEEP {
                return true;
            }
            std::thread::sleep(wait.min(PACE_SLEEP_STEP));
            now = Instant::now();
        }
    }

    /// Pure bucket arithmetic: credit the wall time since the previous call, debit the CPU
    /// consumed since then, and return how long this instance must stay off the CPU.
    fn account(&mut self, now: Instant, cpu_now_ns: u64) -> Duration {
        let wall_ns = duration_ns(now.saturating_duration_since(self.last_wall));
        let cpu_ns = cpu_now_ns
            .saturating_sub(self.last_cpu_ns)
            .min(i64::MAX as u64) as i64;
        if now > self.last_wall {
            self.last_wall = now;
        }
        self.last_cpu_ns = self.last_cpu_ns.max(cpu_now_ns);

        let own_ppm = self.node.per_workload_ppm;
        let fair_ppm = self.node.fair_ppm();
        let node_tokens_ns = self.node.charge(now, cpu_ns);
        self.own_tokens_ns = settle_bucket(self.own_tokens_ns, wall_ns, own_ppm, cpu_ns);
        self.fair_tokens_ns =
            settle_bucket(self.fair_tokens_ns, wall_ns, fair_ppm, cpu_ns).max(-FAIR_DEBT_FLOOR_NS);

        // Per-workload cap: always enforced.
        let own_wait = wait_for_debt(self.own_tokens_ns, own_ppm);
        // Node-wide ceiling: only instances that used more than their guaranteed share wait for
        // it, and only until either the node bucket or their own fair share has recovered. A
        // light workload is therefore never stalled by a neighbour that spins.
        let node_wait = if node_tokens_ns < 0 && self.fair_tokens_ns < 0 {
            wait_for_debt(node_tokens_ns, self.node.total_ppm)
                .min(wait_for_debt(self.fair_tokens_ns, fair_ppm))
        } else {
            Duration::ZERO
        };
        own_wait.max(node_wait)
    }
}

impl Drop for InstanceCpuGovernor {
    fn drop(&mut self) {
        self.node.active_instances.fetch_sub(1, Ordering::Relaxed);
    }
}

fn duration_ns(d: Duration) -> i64 {
    d.as_nanos().min(MAX_ACCOUNTED_GAP_NS as u128) as i64
}

fn burst_ns(rate_ppm: u64) -> i64 {
    (i128::from(BURST_WINDOW_NS) * i128::from(rate_ppm) / 1_000_000) as i64
}

/// `tokens + wall_ns * rate - spent_ns`, capped at the burst allowance for `rate_ppm`.
fn settle_bucket(tokens_ns: i64, wall_ns: i64, rate_ppm: u64, spent_ns: i64) -> i64 {
    let earned = i128::from(wall_ns) * i128::from(rate_ppm) / 1_000_000;
    let next = i128::from(tokens_ns) + earned - i128::from(spent_ns);
    next.clamp(i128::from(i64::MIN), i128::from(burst_ns(rate_ppm))) as i64
}

/// Wall time until a bucket refilling at `rate_ppm` has repaid its debt.
fn wait_for_debt(tokens_ns: i64, rate_ppm: u64) -> Duration {
    if tokens_ns >= 0 {
        return Duration::ZERO;
    }
    let debt_ns = -i128::from(tokens_ns);
    let wait_ns = debt_ns * 1_000_000 / i128::from(rate_ppm.max(1));
    Duration::from_nanos(wait_ns.min(i128::from(u64::MAX)) as u64)
}

fn fuel_to_cpu_ns(fuel: u64) -> u64 {
    (u128::from(fuel) * 100_000_000 / u128::from(TARGET_FUEL_PER_100MS)).min(u128::from(u64::MAX))
        as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const SEC: u64 = 1_000 * MS;

    fn limits(per_workload: u32, total: u32) -> WorkloadCpuLimits {
        WorkloadCpuLimits {
            max_cpu_percent_per_workload: per_workload,
            max_total_cpu_percent: total,
        }
    }

    #[test]
    fn default_node_ceiling_scales_with_the_core_count() {
        // The old default granted 200% (two full cores) to workloads even on a one- or
        // two-core machine.
        assert_eq!(default_max_total_cpu_percent_for(1), 50);
        assert_eq!(default_max_total_cpu_percent_for(2), 100);
        assert_eq!(default_max_total_cpu_percent_for(3), 150);
        assert_eq!(default_max_total_cpu_percent_for(4), 200);
        assert_eq!(default_max_total_cpu_percent_for(128), 200);
        assert_eq!(default_max_total_cpu_percent_for(usize::MAX), 200);
        // Unknown core count: assume one.
        assert_eq!(default_max_total_cpu_percent_for(0), 50);
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let default = WorkloadCpuLimits::default().max_total_cpu_percent;
        assert_eq!(default, default_max_total_cpu_percent_for(cores));
        assert!(default as usize <= 50 * cores && default <= 200);
        // The operator override still wins.
        assert_eq!(
            NodeCpuGovernor::new(limits(50, 400))
                .limits()
                .max_total_cpu_percent,
            400
        );
    }

    #[test]
    fn limits_are_clamped_and_never_unlimited() {
        assert_eq!(
            WorkloadCpuLimits::default(),
            limits(50, default_max_total_cpu_percent())
        );
        assert_eq!(limits(0, 0).clamped(), limits(5, 5));
        assert_eq!(limits(1000, 100_000).clamped(), limits(100, 800));
        assert_eq!(limits(25, 60).clamped(), limits(25, 60));
        assert_eq!(
            NodeCpuGovernor::new(limits(0, u32::MAX)).limits(),
            limits(5, 800)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn thread_cpu_clock_counts_work_but_not_sleep() {
        let start = thread_cpu_time_ns().expect("thread CPU clock");
        std::thread::sleep(Duration::from_millis(60));
        let after_sleep = thread_cpu_time_ns().unwrap();
        assert!(
            after_sleep - start < 30 * MS,
            "sleeping must not count as CPU time"
        );
        // Spin until the clock has advanced (generous wall deadline for a starved CI machine).
        let give_up = Instant::now() + Duration::from_secs(10);
        let mut x = 0u64;
        while thread_cpu_time_ns().unwrap() - after_sleep < 20 * MS {
            assert!(Instant::now() < give_up, "spinning must count as CPU time");
            for _ in 0..10_000 {
                x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
        }
    }

    /// One simulated workload in virtual time.
    struct SimInstance {
        gov: InstanceCpuGovernor,
        cpu_ns: u64,
        /// Virtual time of this instance's next event.
        at_ns: u64,
        /// CPU burned per uninterrupted slice and the blocked time that follows it.
        slice_ns: u64,
        idle_ns: u64,
        /// The slice ending at `at_ns` has not been accounted yet.
        slice_pending: bool,
        max_wait: Duration,
    }

    /// Run `specs` = `(slice_ns, idle_ns)` workloads for `duration_ns` of virtual time. Each one
    /// burns `slice_ns` of CPU, reports to its governor, sleeps for as long as it is told to (in
    /// the same 10 ms steps the real pacing loop uses), blocks for `idle_ns`, and repeats.
    fn simulate(
        node: &Arc<NodeCpuGovernor>,
        specs: &[(u64, u64)],
        duration_ns: u64,
    ) -> Vec<SimInstance> {
        let base = Instant::now();
        let mut sims: Vec<SimInstance> = specs
            .iter()
            .map(|&(slice_ns, idle_ns)| SimInstance {
                gov: InstanceCpuGovernor::new_at(node.clone(), base, 0),
                cpu_ns: 0,
                at_ns: slice_ns,
                slice_ns,
                idle_ns,
                slice_pending: true,
                max_wait: Duration::ZERO,
            })
            .collect();
        loop {
            let (idx, at_ns) = sims
                .iter()
                .enumerate()
                .map(|(i, s)| (i, s.at_ns))
                .min_by_key(|&(_, at)| at)
                .unwrap();
            if at_ns > duration_ns {
                return sims;
            }
            let sim = &mut sims[idx];
            if sim.slice_pending {
                sim.cpu_ns += sim.slice_ns;
                sim.slice_pending = false;
            }
            let wait = sim
                .gov
                .account(base + Duration::from_nanos(at_ns), sim.cpu_ns);
            sim.max_wait = sim.max_wait.max(wait);
            if wait >= MIN_PACE_SLEEP {
                sim.at_ns += wait.min(PACE_SLEEP_STEP).as_nanos() as u64;
            } else {
                sim.at_ns += sim.idle_ns + sim.slice_ns;
                sim.slice_pending = true;
            }
        }
    }

    #[test]
    fn single_spinner_is_held_to_its_per_workload_share() {
        for percent in [5u32, 25, 50, 100] {
            let node = NodeCpuGovernor::new(limits(percent, 800));
            let sims = simulate(&node, &[(100 * MS, 0)], 20 * SEC);
            let used = sims[0].cpu_ns;
            let budget = 20 * SEC * u64::from(percent) / 100;
            // Never more than the budget plus the banked burst and one overshooting slice ...
            let burst = 200 * MS * u64::from(percent) / 100;
            assert!(
                used <= budget + burst + 100 * MS,
                "{percent}%: used {used} ns of a {budget} ns budget"
            );
            // ... and the budget is actually usable.
            assert!(
                used >= budget - 250 * MS,
                "{percent}%: used only {used} ns of a {budget} ns budget"
            );
        }
    }

    #[test]
    fn cap_holds_over_one_second_windows_after_idling() {
        // A workload that was idle for a long time may not bank that time and then run flat out.
        let node = NodeCpuGovernor::new(limits(25, 800));
        let base = Instant::now();
        let mut gov = InstanceCpuGovernor::new_at(node, base, 0);
        let idle_ns = 60 * SEC;
        assert_eq!(
            gov.account(base + Duration::from_nanos(idle_ns), 0),
            Duration::ZERO
        );
        // Spin in 10 ms slices for one second of wall time.
        let (mut at_ns, mut cpu_ns) = (idle_ns, 0u64);
        while at_ns < idle_ns + SEC {
            at_ns += 10 * MS;
            cpu_ns += 10 * MS;
            loop {
                let wait = gov.account(base + Duration::from_nanos(at_ns), cpu_ns);
                if wait < MIN_PACE_SLEEP {
                    break;
                }
                at_ns += wait.min(PACE_SLEEP_STEP).as_nanos() as u64;
            }
        }
        // One second of budget, the banked burst, and the final slice that straddles the window.
        assert!(
            cpu_ns <= 250 * MS + 50 * MS + 20 * MS,
            "used {cpu_ns} ns in a one second window under a 25% cap"
        );
    }

    #[test]
    fn spinning_workloads_together_cannot_exceed_the_node_ceiling() {
        for (n, per_workload, total) in [(8usize, 50u32, 200u32), (3, 100, 100), (8, 100, 5)] {
            let node = NodeCpuGovernor::new(limits(per_workload, total));
            let specs = vec![(100 * MS, 0); n];
            let sims = simulate(&node, &specs, 30 * SEC);
            let used: u64 = sims.iter().map(|s| s.cpu_ns).sum();
            let budget = 30 * SEC * u64::from(total) / 100;
            // Banked burst plus one overshooting slice per instance.
            let slack = (200 * MS * u64::from(total) / 100) + n as u64 * 100 * MS;
            assert!(
                used <= budget + slack,
                "{n} spinners used {used} ns of a {budget} ns node budget"
            );
            assert!(
                used >= budget * 8 / 10,
                "{n} spinners used only {used} ns of a {budget} ns node budget"
            );
            // The ceiling is shared evenly between identical workloads.
            let fair = budget / n as u64;
            for s in &sims {
                assert!(
                    s.cpu_ns >= fair / 2 && s.cpu_ns <= fair * 2,
                    "uneven split: {} ns vs fair share {fair} ns",
                    s.cpu_ns
                );
            }
        }
    }

    #[test]
    fn node_ceiling_is_inactive_while_the_sum_of_caps_fits() {
        // Three workloads capped at 50% each fit under a 200% ceiling: each gets its full 50%.
        let node = NodeCpuGovernor::new(limits(50, 200));
        let sims = simulate(&node, &[(100 * MS, 0); 3], 20 * SEC);
        for s in &sims {
            assert!(
                s.cpu_ns >= 10 * SEC - 250 * MS && s.cpu_ns <= 10 * SEC + 200 * MS,
                "expected ~50% of a core, used {} ns in 20 s",
                s.cpu_ns
            );
        }
    }

    #[test]
    fn light_workload_is_not_stalled_by_spinning_neighbours() {
        // Seven spinners and one workload that uses 5% of a core (5 ms of work, 95 ms blocked)
        // under a 200% ceiling: the light one is inside its guaranteed share (25%) and must never
        // be told to wait, while the node-wide ceiling still holds.
        let node = NodeCpuGovernor::new(limits(50, 200));
        let mut specs = vec![(100 * MS, 0); 7];
        specs.push((5 * MS, 95 * MS));
        let sims = simulate(&node, &specs, 30 * SEC);
        let light = &sims[7];
        assert_eq!(
            light.max_wait,
            Duration::ZERO,
            "light workload was paced because of its neighbours"
        );
        assert!(
            light.cpu_ns >= 30 * SEC / 20 - 10 * MS,
            "light workload was starved"
        );
        let used: u64 = sims.iter().map(|s| s.cpu_ns).sum();
        let budget = 30 * SEC * 2;
        assert!(
            used <= budget + 400 * MS + 8 * 100 * MS,
            "used {used} ns of a {budget} ns node budget"
        );
    }

    #[test]
    fn finished_instances_return_their_guaranteed_share() {
        let node = NodeCpuGovernor::new(limits(100, 100));
        let base = Instant::now();
        let a = InstanceCpuGovernor::new_at(node.clone(), base, 0);
        assert_eq!(node.fair_ppm(), 1_000_000);
        let b = InstanceCpuGovernor::new_at(node.clone(), base, 0);
        let c = InstanceCpuGovernor::new_at(node.clone(), base, 0);
        let d = InstanceCpuGovernor::new_at(node.clone(), base, 0);
        assert_eq!(node.fair_ppm(), 250_000);
        drop((b, c, d));
        assert_eq!(node.fair_ppm(), 1_000_000);
        drop(a);
        assert_eq!(node.active_instances.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn fuel_fallback_converts_fuel_to_cpu_time_and_clamps_to_wall_time() {
        assert_eq!(fuel_to_cpu_ns(TARGET_FUEL_PER_100MS), 100 * MS);
        assert_eq!(fuel_to_cpu_ns(0), 0);
        assert_eq!(fuel_to_cpu_ns(u64::MAX), u64::MAX / 5);

        let node = NodeCpuGovernor::new_fuel_accounted_for_test(limits(50, 800));
        let stop = AtomicBool::new(false);
        let mut gov = InstanceCpuGovernor::new(node);
        // Burn the burst allowance, then report far more fuel than one thread can have burned.
        std::thread::sleep(Duration::from_millis(30));
        let started = Instant::now();
        assert!(gov.settle_and_pace(u64::MAX / 4, &stop));
        // Clamped to ~30 ms of CPU: at 50% that is a debt of at most a few tens of ms, not hours.
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(gov.fuel_cpu_ns >= 25 * MS && gov.fuel_cpu_ns < SEC);

        // The sleep is proportional to the overshoot, however large (the old pacing slept at
        // most 80 ms per epoch): ~100 ms of estimated CPU under a 5% cap takes well over a
        // second to pay off.
        let node = NodeCpuGovernor::new_fuel_accounted_for_test(limits(5, 800));
        let mut gov = InstanceCpuGovernor::new(node);
        std::thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        assert!(gov.settle_and_pace(TARGET_FUEL_PER_100MS, &stop));
        let paced = started.elapsed();
        assert!(
            paced >= Duration::from_millis(1_200) && paced < Duration::from_secs(10),
            "paced for {paced:?}"
        );

        // A stop request ends pacing immediately.
        gov.own_tokens_ns = -(3_600 * SEC as i64);
        stop.store(true, Ordering::Relaxed);
        let started = Instant::now();
        assert!(!gov.settle_and_pace(0, &stop));
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
