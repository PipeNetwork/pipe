//! Lightweight, zero-dependency cross-platform Pipe node hardware, OS, disk, RAM,
//! networking, BitTorrent, and Edge CDN runtime telemetry collector.
//!
//! All values collected here are self-reported advisory metrics sent inside signed
//! `POST /v1/models/swarm/heartbeat` payloads and surfaced in `pipe bt status --output json`.
//! Lattice strictly separates these advisory metrics from server-measured proofs
//! (BEP-52 storage RTT, active Edge probe RTT, and regional gateway p50/p95 latency).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Instant;

const MAX_STR_LEN: usize = 128;

/// Self-reported host, hardware, networking, BitTorrent, and Edge CDN telemetry snapshot.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeTelemetry {
    /// Pipe CLI / node package version (`CARGO_PKG_VERSION`).
    #[serde(default)]
    pub pipe_version: String,
    /// Target OS (`linux`, `macos`, `windows`, ...).
    #[serde(default)]
    pub os: String,
    /// CPU architecture (`x86_64`, `aarch64`, ...).
    #[serde(default)]
    pub arch: String,
    /// Logical CPU core count reported by the OS.
    #[serde(default)]
    pub cpu_cores: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_model: Option<String>,
    /// System CPU utilization percentage (`0.0..=100.0`) over the last sample window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_avg_1m: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_avg_5m: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    /// Daemon process uptime in seconds.
    #[serde(default)]
    pub uptime_secs: u64,

    // Memory (RAM)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,

    // Host filesystem hosting `data_dir`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_available_bytes: Option<u64>,
    /// `"nvme"`, `"ssd"`, `"hdd"`, or `"unknown"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_kind: Option<String>,

    // Networking & BitTorrent runtime
    #[serde(default)]
    pub ipv6_capable: bool,
    #[serde(default)]
    pub nat_mapped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_protocol: Option<String>,
    #[serde(default)]
    pub bt_active_swarms: u32,
    #[serde(default)]
    pub bt_complete_swarms: u32,
    #[serde(default)]
    pub bt_connected_peers: u32,
    #[serde(default)]
    pub bt_dht_nodes: u32,
    /// Observed Pipe upload throughput (BitTorrent + Edge bytes served) in bytes/sec.
    #[serde(default)]
    pub observed_upload_bps: u64,
    /// Observed Pipe BitTorrent download throughput in bytes/sec.
    #[serde(default)]
    pub observed_download_bps: u64,
    /// Host non-loopback RX throughput in bytes/sec (Linux `/proc/net/dev`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_net_rx_bps: Option<u64>,
    /// Host non-loopback TX throughput in bytes/sec (Linux `/proc/net/dev`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_net_tx_bps: Option<u64>,

    // Companion Pipe Edge CDN runtime
    #[serde(default)]
    pub edge_enabled: bool,
    #[serde(default)]
    pub edge_tls_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_policy_version: Option<u64>,
    #[serde(default)]
    pub edge_cache_hits: u64,
    #[serde(default)]
    pub edge_cache_misses: u64,
    #[serde(default)]
    pub edge_ram_used_bytes: u64,
    #[serde(default)]
    pub edge_disk_used_bytes: u64,
    #[serde(default)]
    pub edge_bytes_served: u64,
    #[serde(default)]
    pub edge_grpc_feeds: u32,
    #[serde(default)]
    pub edge_grpc_subscribers: u32,
}

/// Live in-process runtime counters passed from [`crate::daemon::SeederDaemon`] into
/// [`TelemetryCollector::collect`].
#[derive(Clone, Debug, Default)]
pub struct RuntimeTelemetryInput {
    pub ipv6_capable: bool,
    pub nat_mapped: bool,
    pub nat_protocol: Option<String>,
    pub bt_active_swarms: u32,
    pub bt_complete_swarms: u32,
    pub bt_connected_peers: u32,
    pub bt_dht_nodes: u32,
    pub bt_total_uploaded_bytes: u64,
    pub bt_total_downloaded_bytes: u64,
    pub edge_status: Option<Value>,
}

/// Stateful per-daemon telemetry collector that caches static hardware properties once and
/// computes per-window CPU and throughput rates cleanly without blocking or extra crates.
pub struct TelemetryCollector {
    started_at: Instant,
    cpu_cores: u32,
    cpu_model: Option<String>,
    gpu_model: Option<String>,
    ram_total_bytes: Option<u64>,
    disk_kind: Option<String>,
    last_sample_at: Option<Instant>,
    last_up_bytes: u64,
    last_down_bytes: u64,
    last_cpu_totals: Option<(u64, u64)>,
    last_net_totals: Option<(u64, u64)>,
}

impl Default for TelemetryCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get().min(u32::MAX as usize) as u32)
            .unwrap_or(1);
        let static_info = detect_static_host_info();
        Self {
            started_at: Instant::now(),
            cpu_cores,
            cpu_model: static_info.cpu_model,
            gpu_model: static_info.gpu_model,
            ram_total_bytes: static_info.ram_total_bytes,
            disk_kind: static_info.disk_kind,
            last_sample_at: None,
            last_up_bytes: 0,
            last_down_bytes: 0,
            last_cpu_totals: read_current_cpu_jiffies(),
            last_net_totals: read_current_host_net_bytes(),
        }
    }

    /// Collect a complete [`NodeTelemetry`] sample (updating window deltas when `advance_window`
    /// is true; pass `false` for read-only `pipe bt status` inspections so heartbeat deltas stay
    /// accurate).
    pub fn collect(
        &mut self,
        data_dir: &Path,
        runtime: &RuntimeTelemetryInput,
        advance_window: bool,
    ) -> NodeTelemetry {
        let now = Instant::now();
        let disk_total_bytes = fs2::total_space(data_dir).ok();
        let disk_available_bytes = fs2::available_space(data_dir).ok();

        let dyn_info = sample_dynamic_host_info();
        let cur_cpu = read_current_cpu_jiffies();
        let cur_net = read_current_host_net_bytes();

        let (
            edge_enabled,
            edge_tls_enabled,
            edge_policy_version,
            edge_cache_hits,
            edge_cache_misses,
            edge_ram_used_bytes,
            edge_disk_used_bytes,
            edge_bytes_served,
            edge_grpc_feeds,
            edge_grpc_subscribers,
        ) = parse_edge_status(runtime.edge_status.as_ref());

        let total_up = runtime
            .bt_total_uploaded_bytes
            .saturating_add(edge_bytes_served);
        let total_down = runtime.bt_total_downloaded_bytes;

        let mut observed_upload_bps = 0u64;
        let mut observed_download_bps = 0u64;
        let mut host_net_rx_bps = None;
        let mut host_net_tx_bps = None;

        if let Some(prev_at) = self.last_sample_at {
            let dt = now.saturating_duration_since(prev_at).as_secs_f64();
            if dt >= 0.5 {
                let du = total_up.saturating_sub(self.last_up_bytes);
                let dd = total_down.saturating_sub(self.last_down_bytes);
                observed_upload_bps = ((du as f64) / dt).round().max(0.0) as u64;
                observed_download_bps = ((dd as f64) / dt).round().max(0.0) as u64;
                if let (Some((prx, ptx)), Some((crx, ctx))) = (self.last_net_totals, cur_net) {
                    host_net_rx_bps =
                        Some(((crx.saturating_sub(prx) as f64) / dt).round().max(0.0) as u64);
                    host_net_tx_bps =
                        Some(((ctx.saturating_sub(ptx) as f64) / dt).round().max(0.0) as u64);
                }
            }
        }

        let cpu_usage_pct = match (self.last_cpu_totals, cur_cpu) {
            (Some((p_busy, p_total)), Some((c_busy, c_total))) => {
                let d_total = c_total.saturating_sub(p_total);
                let d_busy = c_busy.saturating_sub(p_busy);
                if d_total > 0 {
                    Some((((d_busy as f64) * 100.0) / (d_total as f64)).clamp(0.0, 100.0) as f32)
                } else {
                    None
                }
            }
            _ => None,
        };

        if advance_window {
            self.last_sample_at = Some(now);
            self.last_up_bytes = total_up;
            self.last_down_bytes = total_down;
            if cur_cpu.is_some() {
                self.last_cpu_totals = cur_cpu;
            }
            if cur_net.is_some() {
                self.last_net_totals = cur_net;
            }
        }

        NodeTelemetry {
            pipe_version: env!("CARGO_PKG_VERSION").to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            cpu_cores: self.cpu_cores,
            cpu_model: self.cpu_model.clone(),
            cpu_usage_pct,
            load_avg_1m: dyn_info.load_avg_1m,
            load_avg_5m: dyn_info.load_avg_5m,
            gpu_model: self.gpu_model.clone(),
            uptime_secs: now.saturating_duration_since(self.started_at).as_secs(),
            ram_total_bytes: self.ram_total_bytes.or(dyn_info.ram_total_bytes),
            ram_available_bytes: dyn_info.ram_available_bytes,
            process_rss_bytes: dyn_info.process_rss_bytes,
            disk_total_bytes,
            disk_available_bytes,
            disk_kind: self.disk_kind.clone(),
            ipv6_capable: runtime.ipv6_capable,
            nat_mapped: runtime.nat_mapped,
            nat_protocol: runtime.nat_protocol.clone(),
            bt_active_swarms: runtime.bt_active_swarms,
            bt_complete_swarms: runtime.bt_complete_swarms,
            bt_connected_peers: runtime.bt_connected_peers,
            bt_dht_nodes: runtime.bt_dht_nodes,
            observed_upload_bps,
            observed_download_bps,
            host_net_rx_bps,
            host_net_tx_bps,
            edge_enabled,
            edge_tls_enabled,
            edge_policy_version,
            edge_cache_hits,
            edge_cache_misses,
            edge_ram_used_bytes,
            edge_disk_used_bytes,
            edge_bytes_served,
            edge_grpc_feeds,
            edge_grpc_subscribers,
        }
    }
}

fn sanitize_label(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_STR_LEN)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[allow(clippy::type_complexity)]
fn parse_edge_status(
    val: Option<&Value>,
) -> (bool, bool, Option<u64>, u64, u64, u64, u64, u64, u32, u32) {
    let Some(v) = val else {
        return (false, false, None, 0, 0, 0, 0, 0, 0, 0);
    };
    let running = v["running"].as_bool().unwrap_or(false);
    let tls_enabled = v["tls_enabled"].as_bool().unwrap_or(false);
    let policy_version = v["policy_version"].as_u64();
    let hits = v["cache"]["hits"].as_u64().unwrap_or(0);
    let misses = v["cache"]["misses"].as_u64().unwrap_or(0);
    let ram_used = v["cache"]["ram_used_bytes"].as_u64().unwrap_or(0);
    let disk_used = v["cache"]["disk_used_bytes"].as_u64().unwrap_or(0);
    let bytes_served = v["cache"]["bytes_served"].as_u64().unwrap_or(0);
    let grpc_feeds = v["grpc"]["active_feeds"]
        .as_u64()
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let grpc_subs = v["grpc"]["active_subscribers"]
        .as_u64()
        .or_else(|| v["grpc"]["subscribers"].as_u64())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    (
        running,
        tls_enabled,
        policy_version,
        hits,
        misses,
        ram_used,
        disk_used,
        bytes_served,
        grpc_feeds,
        grpc_subs,
    )
}

#[derive(Default)]
struct StaticHostInfo {
    cpu_model: Option<String>,
    gpu_model: Option<String>,
    ram_total_bytes: Option<u64>,
    disk_kind: Option<String>,
}

#[derive(Default)]
struct DynamicHostInfo {
    ram_total_bytes: Option<u64>,
    ram_available_bytes: Option<u64>,
    process_rss_bytes: Option<u64>,
    load_avg_1m: Option<f32>,
    load_avg_5m: Option<f32>,
}

// ---------------------------------------------------------------------------
// Pure cross-platform OS text parsers (always compiled + unit-tested on every OS)
// ---------------------------------------------------------------------------

/// Parse Linux `/proc/meminfo` -> `(MemTotal bytes, MemAvailable bytes)`.
pub fn parse_linux_meminfo(raw: &str) -> (Option<u64>, Option<u64>) {
    let mut total_kib = None;
    let mut avail_kib = None;
    let mut free_kib = None;
    let mut buffers_kib = None;
    let mut cached_kib = None;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total_kib = Some(val),
            "MemAvailable:" => avail_kib = Some(val),
            "MemFree:" => free_kib = Some(val),
            "Buffers:" => buffers_kib = Some(val),
            "Cached:" => cached_kib = Some(val),
            _ => {}
        }
    }
    let avail = avail_kib.or_else(|| {
        free_kib.map(|f| {
            f.saturating_add(buffers_kib.unwrap_or(0))
                .saturating_add(cached_kib.unwrap_or(0))
        })
    });
    (
        total_kib.map(|k| k.saturating_mul(1024)),
        avail.map(|k| k.saturating_mul(1024)),
    )
}

/// Parse Linux `/proc/loadavg` -> `(load_1m, load_5m)`.
pub fn parse_linux_loadavg(raw: &str) -> (Option<f32>, Option<f32>) {
    let mut parts = raw.split_whitespace();
    let l1 = parts
        .next()
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let l5 = parts
        .next()
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    (l1, l5)
}

/// Parse Linux `/proc/stat` aggregate `cpu ` line -> `(busy_jiffies, total_jiffies)`.
pub fn parse_linux_proc_stat(raw: &str) -> Option<(u64, u64)> {
    let line = raw.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
    let total = nums.iter().copied().fold(0u64, u64::saturating_add);
    Some((total.saturating_sub(idle), total))
}

/// Parse Linux `/proc/self/status` `VmRSS:` -> bytes.
pub fn parse_linux_vm_rss(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return Some(kib.saturating_mul(1024));
            }
        }
    }
    None
}

/// Parse Linux `/proc/cpuinfo` CPU model string.
pub fn parse_linux_cpu_model(raw: &str) -> Option<String> {
    for prefix in ["model name", "Hardware", "Processor"] {
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(prefix) {
                    if let Some(label) = sanitize_label(v) {
                        return Some(label);
                    }
                }
            }
        }
    }
    None
}

/// Parse Linux `/proc/net/dev` non-loopback aggregate `(rx_bytes, tx_bytes)`.
pub fn parse_linux_net_dev(raw: &str) -> Option<(u64, u64)> {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut found = false;
    for line in raw.lines().skip(2) {
        let Some((iface, stats)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let cols: Vec<u64> = stats
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
            found = true;
        }
    }
    found.then_some((rx_total, tx_total))
}

/// Parse macOS `sysctl -n vm.loadavg` output (`{ 1.23 1.45 1.67 }`).
pub fn parse_macos_loadavg(raw: &str) -> (Option<f32>, Option<f32>) {
    let trimmed = raw.trim().trim_matches(|c| c == '{' || c == '}');
    parse_linux_loadavg(trimmed)
}

/// Parse macOS `vm_stat` output -> estimated available RAM bytes (free + inactive + speculative).
pub fn parse_macos_vm_stat(raw: &str) -> Option<u64> {
    let mut page_size = 4096u64;
    if let Some(first) = raw.lines().next() {
        if let Some(pos) = first.find("page size of ") {
            let tail = &first[pos + "page size of ".len()..];
            if let Some(ps) = tail
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                if (4096..=65536).contains(&ps) {
                    page_size = ps;
                }
            }
        }
    }
    let mut avail_pages = 0u64;
    let mut matched = false;
    for line in raw.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        if matches!(
            k,
            "Pages free" | "Pages inactive" | "Pages speculative" | "Pages purgeable"
        ) {
            let num_str = v.trim().trim_end_matches('.');
            if let Ok(pages) = num_str.parse::<u64>() {
                avail_pages = avail_pages.saturating_add(pages);
                matched = true;
            }
        }
    }
    matched.then_some(avail_pages.saturating_mul(page_size))
}

// ---------------------------------------------------------------------------
// Platform-specific sampling implementations
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn detect_static_host_info() -> StaticHostInfo {
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| parse_linux_cpu_model(&s));
    let ram_total_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_linux_meminfo(&s).0);
    let disk_kind = detect_linux_disk_kind();
    let gpu_model = detect_linux_gpu_model();
    StaticHostInfo {
        cpu_model,
        gpu_model,
        ram_total_bytes,
        disk_kind,
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_disk_kind() -> Option<String> {
    let entries = std::fs::read_dir("/sys/block").ok()?;
    let mut saw_ssd = false;
    let mut saw_hdd = false;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
            continue;
        }
        if name.starts_with("nvme") {
            return Some("nvme".into());
        }
        let rot_path = entry.path().join("queue/rotational");
        if let Ok(rot) = std::fs::read_to_string(rot_path) {
            match rot.trim() {
                "0" => saw_ssd = true,
                "1" => saw_hdd = true,
                _ => {}
            }
        }
    }
    if saw_ssd {
        Some("ssd".into())
    } else if saw_hdd {
        Some("hdd".into())
    } else {
        Some("unknown".into())
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_gpu_model() -> Option<String> {
    let dir = std::fs::read_dir("/proc/driver/nvidia/gpus").ok()?;
    for entry in dir.flatten() {
        let info = std::fs::read_to_string(entry.path().join("information")).ok()?;
        for line in info.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Model") {
                    if let Some(label) = sanitize_label(v) {
                        return Some(label);
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn sample_dynamic_host_info() -> DynamicHostInfo {
    let (ram_total_bytes, ram_available_bytes) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|s| parse_linux_meminfo(&s))
        .unwrap_or((None, None));
    let process_rss_bytes = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_linux_vm_rss(&s));
    let (load_avg_1m, load_avg_5m) = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| parse_linux_loadavg(&s))
        .unwrap_or((None, None));
    DynamicHostInfo {
        ram_total_bytes,
        ram_available_bytes,
        process_rss_bytes,
        load_avg_1m,
        load_avg_5m,
    }
}

#[cfg(target_os = "linux")]
fn read_current_cpu_jiffies() -> Option<(u64, u64)> {
    std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_linux_proc_stat(&s))
}

#[cfg(target_os = "linux")]
fn read_current_host_net_bytes() -> Option<(u64, u64)> {
    std::fs::read_to_string("/proc/net/dev")
        .ok()
        .and_then(|s| parse_linux_net_dev(&s))
}

#[cfg(target_os = "macos")]
fn run_short_cmd(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

#[cfg(target_os = "macos")]
fn detect_static_host_info() -> StaticHostInfo {
    let cpu_model = run_short_cmd("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"])
        .and_then(|s| sanitize_label(&s));
    let ram_total_bytes = run_short_cmd("/usr/sbin/sysctl", &["-n", "hw.memsize"])
        .and_then(|s| s.trim().parse::<u64>().ok());
    let disk_kind = Some(if std::env::consts::ARCH == "aarch64" {
        "nvme".into()
    } else {
        "ssd".into()
    });
    StaticHostInfo {
        cpu_model,
        gpu_model: None,
        ram_total_bytes,
        disk_kind,
    }
}

#[cfg(target_os = "macos")]
fn sample_dynamic_host_info() -> DynamicHostInfo {
    let (load_avg_1m, load_avg_5m) = run_short_cmd("/usr/sbin/sysctl", &["-n", "vm.loadavg"])
        .map(|s| parse_macos_loadavg(&s))
        .unwrap_or((None, None));
    let ram_available_bytes =
        run_short_cmd("/usr/bin/vm_stat", &[]).and_then(|s| parse_macos_vm_stat(&s));
    let pid = std::process::id().to_string();
    let process_rss_bytes = run_short_cmd("/bin/ps", &["-o", "rss=", "-p", &pid])
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|kib| kib.saturating_mul(1024));
    DynamicHostInfo {
        ram_total_bytes: None,
        ram_available_bytes,
        process_rss_bytes,
        load_avg_1m,
        load_avg_5m,
    }
}

#[cfg(target_os = "macos")]
fn read_current_cpu_jiffies() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "macos")]
fn read_current_host_net_bytes() -> Option<(u64, u64)> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_static_host_info() -> StaticHostInfo {
    StaticHostInfo {
        disk_kind: Some("unknown".into()),
        ..StaticHostInfo::default()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn sample_dynamic_host_info() -> DynamicHostInfo {
    DynamicHostInfo::default()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_current_cpu_jiffies() -> Option<(u64, u64)> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_current_host_net_bytes() -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_linux_proc_files_accurately() {
        let meminfo = "MemTotal:       65536000 kB\nMemFree:        10000000 kB\nMemAvailable:   48000000 kB\n";
        let (tot, avail) = parse_linux_meminfo(meminfo);
        assert_eq!(tot, Some(65_536_000 * 1024));
        assert_eq!(avail, Some(48_000_000 * 1024));

        assert_eq!(
            parse_linux_loadavg("1.25 0.90 0.50 2/412 12345"),
            (Some(1.25), Some(0.90))
        );
        assert_eq!(
            parse_linux_proc_stat("cpu  1000 50 300 8000 200 10 40 0 0 0\ncpu0 500 25 150 4000\n"),
            Some((1400, 9600))
        );
        assert_eq!(
            parse_linux_vm_rss("Name:\tpipe\nVmSize:\t512000 kB\nVmRSS:\t98304 kB\n"),
            Some(98_304 * 1024)
        );
        assert_eq!(
            parse_linux_cpu_model(
                "processor\t: 0\nmodel name\t: AMD EPYC 9654 96-Core Processor\n"
            ),
            Some("AMD EPYC 9654 96-Core Processor".into())
        );
        let net_dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999999  100 0 0 0 0 0 0 999999 100 0 0 0 0 0 0
  eth0: 1234567 100 0 0 0 0 0 0 7654321 100 0 0 0 0 0 0
  eth1: 1000    10  0 0 0 0 0 0 2000    10  0 0 0 0 0 0
";
        assert_eq!(parse_linux_net_dev(net_dev), Some((1_235_567, 7_656_321)));
    }

    #[test]
    fn parses_macos_sysctl_and_vm_stat() {
        assert_eq!(
            parse_macos_loadavg("{ 2.15 1.80 1.40 }\n"),
            (Some(2.15), Some(1.80))
        );
        let vm = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                             50000.
Pages inactive:                           20000.
Pages speculative:                         1000.
Pages purgeable:                           4000.
";
        assert_eq!(parse_macos_vm_stat(vm), Some(35_000 * 16384));
    }

    #[test]
    fn telemetry_collector_populates_host_disk_and_edge_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let mut collector = TelemetryCollector::new();
        let input = RuntimeTelemetryInput {
            ipv6_capable: true,
            nat_mapped: true,
            nat_protocol: Some("upnp".into()),
            bt_active_swarms: 3,
            bt_complete_swarms: 2,
            bt_connected_peers: 11,
            bt_dht_nodes: 48,
            bt_total_uploaded_bytes: 1_000_000,
            bt_total_downloaded_bytes: 2_000_000,
            edge_status: Some(json!({
                "running": true,
                "tls_enabled": true,
                "policy_version": 7,
                "cache": {
                    "hits": 400,
                    "misses": 100,
                    "ram_used_bytes": 16_384,
                    "disk_used_bytes": 65_536,
                    "bytes_served": 5_000_000
                },
                "grpc": {
                    "active_feeds": 2,
                    "active_subscribers": 9
                }
            })),
        };
        let snap = collector.collect(tmp.path(), &input, true);
        assert_eq!(snap.os, std::env::consts::OS);
        assert_eq!(snap.arch, std::env::consts::ARCH);
        assert!(!snap.pipe_version.is_empty());
        assert!(snap.cpu_cores >= 1);
        assert!(snap.disk_total_bytes.unwrap_or(0) > 0);
        assert!(snap.disk_available_bytes.unwrap_or(0) <= snap.disk_total_bytes.unwrap_or(0));
        assert!(snap.edge_enabled);
        assert!(snap.edge_tls_enabled);
        assert_eq!(snap.edge_policy_version, Some(7));
        assert_eq!(snap.edge_cache_hits, 400);
        assert_eq!(snap.edge_cache_misses, 100);
        assert_eq!(snap.edge_bytes_served, 5_000_000);
        assert_eq!(snap.edge_grpc_feeds, 2);
        assert_eq!(snap.edge_grpc_subscribers, 9);
    }
}
