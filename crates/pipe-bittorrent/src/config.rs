//! Isolated BitTorrent configuration (`bt-config.json`), persistent anonymous Ed25519
//! node identity (`node-key.ed25519`), and human-friendly byte-size parsing.

use crate::error::{BtError, Result};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_PIPE_API_URL: &str = "https://api.pipedev.network/control-api";
pub const DEFAULT_LISTEN_PORT: u16 = 6881;
pub const DEFAULT_EDGE_PORT: u16 = 6882;
pub const DEFAULT_STORAGE_BUDGET_BYTES: u64 = 100 * 1_000_000_000; // 100 GB
pub const DEFAULT_MIN_FREE_SPACE_BYTES: u64 = 25 * 1024 * 1024 * 1024; // 25 GiB
pub const DEFAULT_MIN_FREE_PERCENT: f64 = 15.0;
pub const DEFAULT_DAEMON_UPLOAD_BPS: u64 = 10 * 1_000_000; // 10 MB/s
pub const DEFAULT_PULL_SEED_UPLOAD_BPS: u64 = 5 * 1_000_000; // 5 MB/s
pub const DEFAULT_DAEMON_DOWNLOAD_BPS: u64 = 50 * 1_000_000; // 50 MB/s

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AdoptionStrategy {
    #[default]
    EndangeredFirst,
    Popular,
    PinnedOnly,
}

impl std::str::FromStr for AdoptionStrategy {
    type Err = BtError;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "endangered-first" | "endangered" => Ok(Self::EndangeredFirst),
            "popular" => Ok(Self::Popular),
            "pinned-only" | "pinned" => Ok(Self::PinnedOnly),
            other => Err(BtError::Other(format!(
                "unknown strategy '{other}': expected endangered-first, popular, or pinned-only"
            ))),
        }
    }
}

/// Persistent operator configuration saved at `<data_dir>/bt-config.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtConfig {
    pub schema_version: u32,
    pub data_dir: PathBuf,
    pub storage_budget_bytes: u64,
    pub min_free_space_bytes: u64,
    pub min_free_percent: f64,
    pub max_upload_bps: u64,
    pub max_download_bps: u64,
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ip: Option<String>,
    pub strategy: AdoptionStrategy,
    pub standalone: bool,
    pub rebalance: bool,
    pub allow_unsafe_formats: bool,
    pub sync_delistings: bool,
    pub region: String,
    pub api_url: String,
    #[serde(default)]
    pub witness_keys: Vec<String>,
    #[serde(default)]
    pub catalog_mirrors: Vec<String>,
    #[serde(default)]
    pub disable_default_mirrors: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub format_filter: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_priority_tier: Option<u8>,
    #[serde(default)]
    pub linked_account: Option<String>,
    pub over_replicated_threshold: u32,
    pub endangered_threshold: u32,
    pub min_hold_secs: u64,
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub enable_upnp: bool,
    /// Enable BEP-14 Local Peer Discovery (LAN multicast `239.192.152.143:6771`) for public swarms.
    #[serde(default = "default_true")]
    pub enable_lpd: bool,
    /// Peer wire encryption policy (`prefer` PQ TLS 1.3 with plaintext fallback, `plaintext`, or `require`).
    #[serde(default)]
    pub peer_encryption: crate::peer_tls::PeerEncryptionMode,
    #[serde(default = "default_true")]
    pub enable_p2p: bool,
    #[serde(default = "default_true")]
    pub enable_slices: bool,
    /// Enable the zero-config Pipe Edge CDN plane (REST + Solana RPC + gRPC cache/fan-out).
    /// Automatically disabled when `standalone == true`.
    #[serde(default = "default_true")]
    pub enable_edge: bool,
    /// Companion HTTP/1.1 + HTTP/2 (`h2c`) listen port for Pipe Edge caching (default 6882).
    #[serde(default = "default_edge_port")]
    pub edge_port: u16,
    /// Optional explicit disk cap for the LRU edge cache (defaults to min(20% of storage_budget, 50 GiB)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_cache_max_bytes: Option<u64>,
    /// Optional PEM certificate chain for PQ TLS 1.3 (`X25519MLKEM768` + 256-bit ciphers) on the Edge CDN port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_tls_cert: Option<PathBuf>,
    /// Optional PEM private key paired with `edge_tls_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_tls_key: Option<PathBuf>,
    /// Enable selective signed WASM workloads dispatched from Lattice (disabled in `--standalone` or `--no-workloads`).
    #[serde(default = "default_true")]
    pub enable_workloads: bool,
    /// Enable browser-to-node WebRTC DataChannel seeding (`pipe-bt-v1`) via Lattice SDP signaling
    /// (disabled in `--standalone` or `--no-webrtc`).
    #[serde(default = "default_true")]
    pub enable_webrtc: bool,
    /// Optional hard local RAM ceiling per WASM workload instance (defaults to 512 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_max_ram_bytes: Option<u64>,
    /// Optional hard local CPU ceiling per WASM workload instance, in percent of one core
    /// (clamped to 5..=100, defaults to 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_max_cpu_percent: Option<u32>,
    /// Optional hard local CPU ceiling across all WASM workloads together, in percent of one
    /// core (clamped to 5..=800, defaults to min(200, 50 x available cores)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_max_total_cpu_percent: Option<u32>,
    /// Optional hard local disk ceiling across WASM workloads (defaults to min(25% of storage budget, 200 GiB)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_max_disk_bytes: Option<u64>,
    /// Optional hard local ceiling on one WASM workload's network egress in bytes/second (UDP and
    /// HTTP serving). An assignment can only ask for less. Defaults to 8 MiB/s; 0 also selects
    /// the default (never unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_max_egress_bps: Option<u64>,
    /// Domains, beyond Pipe Network's own and the control-plane API host, that edge routes and
    /// WASM workloads may reach. `any` allows any public host. Empty means Pipe Network only.
    /// See `pipe_bittorrent::origin_trust`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_origin_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_dir: Option<PathBuf>,
    /// Re-hash every archive on disk this often, to find and repair damage (bit rot, a failing
    /// disk, files changed by hand) that storage challenges only sample. 0 turns it off.
    #[serde(default = "default_scrub_interval_days")]
    pub scrub_interval_days: u32,
    /// Most bytes per second such a re-hash reads from disk (0: no limit).
    #[serde(default = "default_scrub_max_read_bps")]
    pub scrub_max_read_bps: u64,
}

pub const DEFAULT_SCRUB_INTERVAL_DAYS: u32 = 14;
pub const DEFAULT_SCRUB_MAX_READ_BPS: u64 = 50_000_000;

fn default_true() -> bool {
    true
}

fn default_scrub_interval_days() -> u32 {
    DEFAULT_SCRUB_INTERVAL_DAYS
}

fn default_scrub_max_read_bps() -> u64 {
    DEFAULT_SCRUB_MAX_READ_BPS
}

fn default_edge_port() -> u16 {
    DEFAULT_EDGE_PORT
}

impl Default for BtConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            data_dir: default_data_dir(),
            storage_budget_bytes: DEFAULT_STORAGE_BUDGET_BYTES,
            min_free_space_bytes: DEFAULT_MIN_FREE_SPACE_BYTES,
            min_free_percent: DEFAULT_MIN_FREE_PERCENT,
            max_upload_bps: DEFAULT_DAEMON_UPLOAD_BPS,
            max_download_bps: DEFAULT_DAEMON_DOWNLOAD_BPS,
            listen_port: DEFAULT_LISTEN_PORT,
            bind_ip: None,
            strategy: AdoptionStrategy::EndangeredFirst,
            standalone: false,
            rebalance: true,
            allow_unsafe_formats: false,
            sync_delistings: false,
            region: "global".into(),
            api_url: DEFAULT_PIPE_API_URL.into(),
            witness_keys: Vec::new(),
            catalog_mirrors: Vec::new(),
            disable_default_mirrors: false,
            format_filter: Vec::new(),
            max_priority_tier: None,
            linked_account: None,
            over_replicated_threshold: 25,
            endangered_threshold: 3,
            min_hold_secs: 3600,
            poll_interval_secs: 300,
            enable_upnp: true,
            enable_lpd: true,
            peer_encryption: crate::peer_tls::PeerEncryptionMode::Prefer,
            enable_p2p: true,
            enable_slices: true,
            enable_edge: true,
            edge_port: DEFAULT_EDGE_PORT,
            edge_cache_max_bytes: None,
            edge_tls_cert: None,
            edge_tls_key: None,
            enable_workloads: true,
            enable_webrtc: true,
            workload_max_ram_bytes: None,
            workload_max_cpu_percent: None,
            workload_max_total_cpu_percent: None,
            workload_max_disk_bytes: None,
            workload_max_egress_bps: None,
            trusted_origin_domains: Vec::new(),
            watch_dir: None,
            scrub_interval_days: DEFAULT_SCRUB_INTERVAL_DAYS,
            scrub_max_read_bps: DEFAULT_SCRUB_MAX_READ_BPS,
        }
    }
}

impl BtConfig {
    /// The origin hosts this node's edge proxy and workloads may contact.
    pub fn origin_trust(&self) -> std::result::Result<crate::origin_trust::OriginTrust, String> {
        crate::origin_trust::OriginTrust::for_node(&self.api_url, &self.trusted_origin_domains)
    }

    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join("bt-config.json")
    }

    pub fn state_path(data_dir: &Path) -> PathBuf {
        data_dir.join("state.json")
    }

    pub fn lease_path(data_dir: &Path) -> PathBuf {
        data_dir.join("lease.json")
    }

    pub fn torrents_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("torrents")
    }

    pub fn weights_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("data")
    }

    /// Collision-proof weight directory keyed by `(infohash_prefix, sanitized_torrent_name)` so
    /// two pinned/cross-seeded torrents sharing `info.name` never clobber each other's files.
    pub fn archive_weight_dir(data_dir: &Path, infohash_key: &str, torrent_name: &str) -> PathBuf {
        let ih_prefix: String = infohash_key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(16)
            .collect();
        let safe_name: String = torrent_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@') {
                    c
                } else {
                    '_'
                }
            })
            .take(96)
            .collect();
        let safe_name = safe_name.trim_matches('.').trim_matches('_');
        let dir_name = if ih_prefix.is_empty() {
            if safe_name.is_empty() {
                "archive".to_string()
            } else {
                safe_name.to_string()
            }
        } else if safe_name.is_empty() {
            format!("{ih_prefix}--archive")
        } else {
            format!("{ih_prefix}--{safe_name}")
        };
        Self::weights_dir(data_dir).join(dir_name)
    }

    /// Pre-scoping weight directory `data/<info.name>`, used only to keep serving archives that
    /// were laid out before [`BtConfig::archive_weight_dir`] existed.
    ///
    /// Returns `None` for a name that is not a plain torrent name or that has the shape of a
    /// scoped directory (`<16 alphanumerics>--…`). `info.name` is attacker-chosen: without this
    /// a torrent named after another archive's scoped directory would resolve to that directory
    /// and overwrite, truncate or delete its files (and, through cross-seed hardlinks, files in
    /// the operator's local model caches).
    pub fn legacy_weight_dir(data_dir: &Path, torrent_name: &str) -> Option<PathBuf> {
        if !crate::pack::valid_torrent_name(torrent_name)
            || looks_like_scoped_weight_dir_name(torrent_name)
        {
            return None;
        }
        Some(Self::weights_dir(data_dir).join(torrent_name))
    }

    /// True when another managed archive (same `info.name`, compared case-insensitively because
    /// macOS and Windows volumes usually are) may still be living in the legacy directory.
    pub fn legacy_weight_dir_claimed_by_other<'a>(
        data_dir: &Path,
        others: impl IntoIterator<Item = (&'a str, &'a str)>,
        infohash_key: &str,
        torrent_name: &str,
    ) -> bool {
        others.into_iter().any(|(other_ih, other_name)| {
            if other_ih == infohash_key || !other_name.eq_ignore_ascii_case(torrent_name) {
                return false;
            }
            let other_scoped = Self::archive_weight_dir(data_dir, other_ih, other_name);
            !std::fs::symlink_metadata(&other_scoped).is_ok_and(|md| md.is_dir())
        })
    }

    pub fn node_key_path(data_dir: &Path) -> PathBuf {
        data_dir.join("node-key.ed25519")
    }

    pub fn edge_cache_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("edge-cache")
    }

    /// Disk budget reserved for the LRU edge cache when `enable_edge && !standalone`.
    pub fn effective_edge_cache_bytes(&self) -> u64 {
        if !self.enable_edge || self.standalone {
            return 0;
        }
        const MAX_AUTO_EDGE_BYTES: u64 = 50 * 1024 * 1024 * 1024;
        if let Some(explicit) = self.edge_cache_max_bytes {
            return explicit.min(self.storage_budget_bytes);
        }
        ((self.storage_budget_bytes as u128 * 20) / 100).min(MAX_AUTO_EDGE_BYTES as u128) as u64
    }

    /// Hard local disk ceiling across WASM workloads when `enable_workloads && !standalone`,
    /// clamped so Edge CDN + WASM workloads never exceed `storage_budget_bytes`.
    pub fn effective_workload_disk_bytes(&self) -> u64 {
        if !self.enable_workloads || self.standalone {
            return 0;
        }
        const MAX_AUTO_WORKLOAD_BYTES: u64 = 200 * 1024 * 1024 * 1024;
        let remaining_after_edge = self
            .storage_budget_bytes
            .saturating_sub(self.effective_edge_cache_bytes());
        if let Some(explicit) = self.workload_max_disk_bytes {
            return explicit.min(remaining_after_edge);
        }
        let auto = ((self.storage_budget_bytes as u128 * 25) / 100)
            .min(MAX_AUTO_WORKLOAD_BYTES as u128) as u64;
        auto.min(remaining_after_edge)
    }

    /// Resolve configured `bind_ip` (defaulting to `0.0.0.0`; pass `"::"` or `"[::]"` for dual-stack/IPv6).
    pub fn effective_bind_ip(&self) -> Result<std::net::IpAddr> {
        let Some(raw) = self
            .bind_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        };
        let unwrapped = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw);
        unwrapped.parse::<std::net::IpAddr>().map_err(|e| {
            BtError::Other(format!(
                "invalid bind_ip '{raw}': expected an IPv4 or IPv6 address ({e})"
            ))
        })
    }

    pub fn load(data_dir: &Path) -> Result<Option<Self>> {
        let path = Self::config_path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        let cfg: Self = serde_json::from_str(&raw)?;
        Ok(Some(cfg))
    }

    pub fn save(&self) -> Result<PathBuf> {
        create_private_dir_all(&self.data_dir)?;
        let path = Self::config_path(&self.data_dir);
        write_private_file(&path, &serde_json::to_vec_pretty(self)?)?;
        Ok(path)
    }
}

/// Default isolated BitTorrent data directory (strictly separate from Pipe credential store).
pub fn default_data_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("PIPE_BT_DATA_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("pipe")
        .join("bt")
}

/// Create a directory tree and enforce owner-only `0o700` permissions on the leaf directory
/// on Unix, refusing to follow a leaf symlink.
pub fn create_private_dir_all(path: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlinked private directory {}",
                path.display()
            )));
        }
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Load or create the persistent anonymous Ed25519 node keypair at `<data_dir>/node-key.ed25519`.
fn looks_like_scoped_weight_dir_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (bytes.len() == 16 && bytes.iter().all(u8::is_ascii_hexdigit))
        || (bytes.len() > 18
            && bytes[..16].iter().all(u8::is_ascii_alphanumeric)
            && &bytes[16..18] == b"--")
}

pub fn load_or_create_node_key(data_dir: &Path) -> Result<SigningKey> {
    create_private_dir_all(data_dir)?;
    let path = BtConfig::node_key_path(data_dir);
    let _lock = lock_sidecar_file(&path)?;
    if fs::symlink_metadata(&path).is_ok() {
        let raw = read_file_bounded_nofollow(&path, 1024).ok_or_else(|| {
            BtError::InvalidPath(format!(
                "refusing symlinked, non-regular, or oversized node key file {}",
                path.display()
            ))
        })?;
        let text = std::str::from_utf8(&raw)
            .map_err(|e| BtError::Other(format!("corrupted node key file: {e}")))?;
        let bytes = hex::decode(text.trim())
            .map_err(|e| BtError::Other(format!("corrupted node key file: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| BtError::Other("node key must be 32 bytes".into()))?;
        return Ok(SigningKey::from_bytes(&arr));
    }
    let secret: [u8; 32] = rand::random();
    let key = SigningKey::from_bytes(&secret);
    write_private_file(&path, hex::encode(secret).as_bytes())?;
    Ok(key)
}

/// Acquire an exclusive non-blocking advisory lock on `<data_dir>/.daemon.lock` so two
/// `pipe bt seed` daemons or an offline `pipe bt prune`/`cross-seed` cannot concurrently mutate
/// `state.json` and weight directories.
pub fn acquire_data_dir_lock(data_dir: &Path) -> Result<fs::File> {
    use fs2::FileExt;
    create_private_dir_all(data_dir)?;
    let lock_path = data_dir.join(".daemon.lock");
    if let Ok(md) = fs::symlink_metadata(&lock_path) {
        if md.file_type().is_symlink() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlinked daemon lockfile {}",
                lock_path.display()
            )));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(&lock_path)?;
    f.try_lock_exclusive().map_err(|_| {
        BtError::Other(format!(
            "another pipe bt process already holds lock on {} (stop the running daemon first)",
            data_dir.display()
        ))
    })?;
    Ok(f)
}

pub(crate) fn lock_sidecar_file(path: &Path) -> Result<fs::File> {
    use fs2::FileExt;
    let Some(parent) = path.parent() else {
        return Err(BtError::InvalidPath(format!(
            "cannot lock sidecar for path without parent {}",
            path.display()
        )));
    };
    let Some(file_name) = path.file_name() else {
        return Err(BtError::InvalidPath(format!(
            "cannot lock sidecar for path without filename {}",
            path.display()
        )));
    };
    create_private_dir_all(parent)?;
    let lock_path = parent.join(format!(".{}.lock", file_name.to_string_lossy()));
    if let Ok(md) = fs::symlink_metadata(&lock_path) {
        if md.file_type().is_symlink() {
            return Err(BtError::InvalidPath(format!(
                "refusing symlinked sidecar lockfile {}",
                lock_path.display()
            )));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    crate::storage::apply_nofollow(&mut opts);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(&lock_path)?;
    f.lock_exclusive()?;
    Ok(f)
}

pub fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    write_private_file_slices(path, &[content])
}

/// Atomically persist multiple byte slices directly to a `0o600` symlink-safe file without
/// concatenating multi-MiB payloads into an intermediate heap buffer.
pub fn write_private_file_slices(path: &Path, slices: &[&[u8]]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            return Err(BtError::InvalidPath(format!(
                "refusing to overwrite symlink {}",
                path.display()
            )));
        }
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pipe-bt");
    let pid = std::process::id();
    let mut tmp = PathBuf::new();
    let mut file_opt = None;
    for _ in 0..8 {
        let nonce: u64 = rand::random();
        let candidate = path.with_file_name(format!(".{fname}.{pid}.{nonce:016x}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp = candidate;
                file_opt = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let mut f = file_opt.ok_or_else(|| {
        BtError::Other(format!(
            "failed to create unique temp file for {}",
            path.display()
        ))
    })?;
    let write_res = (|| -> std::io::Result<()> {
        for slice in slices {
            f.write_all(slice)?;
        }
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Read a regular (non-symlink) file up to `max_bytes`, opening with `O_NOFOLLOW` on Unix and
/// rejecting symlinks or files exceeding `max_bytes` without loading unbounded data into RAM.
pub fn read_file_bounded_nofollow(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let md = file.metadata().ok()?;
    if !md.is_file() || md.len() > max_bytes {
        return None;
    }
    let cap = usize::try_from(md.len()).ok()?;
    let mut raw = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .ok()?;
    if (raw.len() as u64) > max_bytes {
        return None;
    }
    Some(raw)
}

/// Parse human-friendly sizes like `"250GB"`, `"2TiB"`, `"10MB/s"`, `"500MiB"`, or `"0"`.
pub fn parse_byte_size(raw: &str) -> Result<u64> {
    let cleaned = raw
        .trim()
        .trim_end_matches("/s")
        .trim_end_matches("/sec")
        .trim()
        .to_ascii_uppercase();
    if cleaned.is_empty() {
        return Err(BtError::Other("empty byte size".into()));
    }
    if cleaned == "0" || cleaned == "UNLIMITED" {
        return Ok(0);
    }
    let units: &[(&str, f64)] = &[
        ("TIB", (1u64 << 40) as f64),
        ("TB", 1_000_000_000_000.0),
        ("GIB", (1u64 << 30) as f64),
        ("GB", 1_000_000_000.0),
        ("MIB", (1u64 << 20) as f64),
        ("MB", 1_000_000.0),
        ("KIB", (1u64 << 10) as f64),
        ("KB", 1_000.0),
        ("B", 1.0),
    ];
    for &(suffix, mult) in units {
        if let Some(num_str) = cleaned.strip_suffix(suffix) {
            let val: f64 = num_str
                .trim()
                .parse()
                .map_err(|_| BtError::Other(format!("invalid byte size '{raw}'")))?;
            if !val.is_finite() || val < 0.0 {
                return Err(BtError::Other(format!("invalid byte size '{raw}'")));
            }
            return Ok((val * mult).round() as u64);
        }
    }
    cleaned
        .parse::<u64>()
        .map_err(|_| BtError::Other(format!("invalid byte size '{raw}'")))
}

/// Persisted local WebSeed throughput lease (`<data_dir>/lease.json`, `0600` permissions).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSwarmLease {
    pub lease_id: String,
    pub lease_token: String,
    pub tier: String,
    pub api_url: String,
    #[serde(default)]
    pub payer_wallet: String,
    #[serde(default)]
    pub granted_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub remaining_bytes: u64,
    #[serde(default)]
    pub price_atoms: u64,
    #[serde(default)]
    pub pipe_discount_applied: bool,
    pub max_concurrency: u32,
    pub expires_at_unix: i64,
}

impl StoredSwarmLease {
    pub fn is_valid_now(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        self.expires_at_unix > now + 15
            && !self.lease_token.trim().is_empty()
            && (self.granted_bytes == 0 || self.remaining_bytes > 0)
    }

    fn save_unlocked(&self, path: &Path) -> Result<PathBuf> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_private_file(path, &bytes)?;
        Ok(path.to_path_buf())
    }

    fn clear_unlocked(path: &Path) -> Result<bool> {
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<PathBuf> {
        let path = BtConfig::lease_path(data_dir);
        let _lock = lock_sidecar_file(&path)?;
        self.save_unlocked(&path)
    }

    pub fn load(data_dir: &Path) -> Result<Option<Self>> {
        let path = BtConfig::lease_path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        let lease: Self = serde_json::from_str(&raw)?;
        Ok(Some(lease))
    }

    pub fn clear(data_dir: &Path) -> Result<bool> {
        let path = BtConfig::lease_path(data_dir);
        if !data_dir.exists() && !path.exists() {
            return Ok(false);
        }
        let _lock = lock_sidecar_file(&path)?;
        Self::clear_unlocked(&path)
    }

    /// Persist observed WebSeed lease outcomes (remaining bytes, HTTP 402 exhaustion, or
    /// HTTP 401 expiration/revocation) back into `<data_dir>/lease.json` when the saved token
    /// matches, so subsequent `--turbo` / `pipe_boost` runs refresh instead of reusing dead tokens.
    pub fn sync_observed_outcome(
        data_dir: &Path,
        outcome: &crate::webseed::WebSeedLeaseOutcome,
    ) -> Result<bool> {
        let path = BtConfig::lease_path(data_dir);
        if !path.exists() {
            return Ok(false);
        }
        let _lock = lock_sidecar_file(&path)?;
        let Some(mut stored) = Self::load(data_dir)? else {
            return Ok(false);
        };
        if stored.lease_token.trim() != outcome.token.trim() {
            return Ok(false);
        }
        if outcome.expired {
            return Self::clear_unlocked(&path);
        }
        if outcome.exhausted {
            if stored.granted_bytes == 0 {
                stored.granted_bytes = 1;
            }
            stored.remaining_bytes = 0;
            stored.used_bytes = stored.granted_bytes;
            stored.save_unlocked(&path)?;
            return Ok(true);
        }
        if let Some(rem) = outcome.remaining_bytes {
            if stored.granted_bytes > 0 {
                if stored.remaining_bytes == 0 {
                    return Ok(false);
                }
                let next_rem = stored.remaining_bytes.min(rem);
                if next_rem == stored.remaining_bytes {
                    return Ok(false);
                }
                stored.remaining_bytes = next_rem;
                if stored.granted_bytes >= next_rem {
                    stored.used_bytes = stored.granted_bytes - next_rem;
                }
            } else {
                stored.remaining_bytes = rem;
            }
            stored.save_unlocked(&path)?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Format bytes cleanly for human display.
pub fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = (1u64 << 30) as f64;
    const MIB: f64 = (1u64 << 20) as f64;
    const KIB: f64 = (1u64 << 10) as f64;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_byte_sizes_and_rates() {
        assert_eq!(parse_byte_size("250GB").unwrap(), 250_000_000_000);
        assert_eq!(parse_byte_size("10MB/s").unwrap(), 10_000_000);
        assert_eq!(parse_byte_size("2GiB").unwrap(), 2 * (1 << 30));
        assert_eq!(parse_byte_size("unlimited").unwrap(), 0);
        assert!(parse_byte_size("-5GB").is_err());
    }

    #[test]
    fn stored_swarm_lease_syncs_remaining_exhausted_and_expired_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let future_exp = chrono::Utc::now().timestamp() + 3600;
        let lease = StoredSwarmLease {
            lease_id: "11111111-1111-4111-8111-111111111111".into(),
            lease_token: "pbt_lease_v2_abc.def".into(),
            tier: "paid_turbo".into(),
            api_url: "https://api.pipedev.network/control-api".into(),
            payer_wallet: "aa".repeat(32),
            granted_bytes: 25_000_000_000,
            used_bytes: 0,
            remaining_bytes: 25_000_000_000,
            price_atoms: 500_000,
            pipe_discount_applied: false,
            max_concurrency: 32,
            expires_at_unix: future_exp,
        };
        lease.save(dir.path()).unwrap();
        assert!(StoredSwarmLease::load(dir.path())
            .unwrap()
            .unwrap()
            .is_valid_now());

        // Non-matching token must not mutate saved lease.json
        assert!(!StoredSwarmLease::sync_observed_outcome(
            dir.path(),
            &crate::webseed::WebSeedLeaseOutcome {
                token: "pbt_lease_v2_other".into(),
                exhausted: true,
                expired: false,
                remaining_bytes: Some(0),
            },
        )
        .unwrap());
        assert_eq!(
            StoredSwarmLease::load(dir.path())
                .unwrap()
                .unwrap()
                .remaining_bytes,
            25_000_000_000
        );

        // Partial remaining update syncs remaining_bytes and used_bytes
        assert!(StoredSwarmLease::sync_observed_outcome(
            dir.path(),
            &crate::webseed::WebSeedLeaseOutcome {
                token: lease.lease_token.clone(),
                exhausted: false,
                expired: false,
                remaining_bytes: Some(5_000_000_000),
            },
        )
        .unwrap());
        let updated = StoredSwarmLease::load(dir.path()).unwrap().unwrap();
        assert_eq!(updated.remaining_bytes, 5_000_000_000);
        assert_eq!(updated.used_bytes, 20_000_000_000);
        assert!(updated.is_valid_now());

        // Stale higher remaining_bytes from a slower concurrent worker must NOT overwrite lower persisted value
        assert!(!StoredSwarmLease::sync_observed_outcome(
            dir.path(),
            &crate::webseed::WebSeedLeaseOutcome {
                token: lease.lease_token.clone(),
                exhausted: false,
                expired: false,
                remaining_bytes: Some(12_000_000_000),
            },
        )
        .unwrap());
        assert_eq!(
            StoredSwarmLease::load(dir.path())
                .unwrap()
                .unwrap()
                .remaining_bytes,
            5_000_000_000
        );

        // Exhaustion marks remaining_bytes = 0 so is_valid_now() flips false for next --turbo pull
        assert!(StoredSwarmLease::sync_observed_outcome(
            dir.path(),
            &crate::webseed::WebSeedLeaseOutcome {
                token: lease.lease_token.clone(),
                exhausted: true,
                expired: false,
                remaining_bytes: Some(0),
            },
        )
        .unwrap());
        let exhausted = StoredSwarmLease::load(dir.path()).unwrap().unwrap();
        assert_eq!(exhausted.remaining_bytes, 0);
        assert!(!exhausted.is_valid_now());

        // Stale positive remaining_bytes must NOT resurrect an exhausted lease
        assert!(!StoredSwarmLease::sync_observed_outcome(
            dir.path(),
            &crate::webseed::WebSeedLeaseOutcome {
                token: lease.lease_token.clone(),
                exhausted: false,
                expired: false,
                remaining_bytes: Some(1_000_000),
            },
        )
        .unwrap());
        assert_eq!(
            StoredSwarmLease::load(dir.path())
                .unwrap()
                .unwrap()
                .remaining_bytes,
            0
        );

        // Expiration removes stale lease.json cleanly
        assert!(StoredSwarmLease::sync_observed_outcome(
            dir.path(),
            &crate::webseed::WebSeedLeaseOutcome {
                token: lease.lease_token.clone(),
                exhausted: false,
                expired: true,
                remaining_bytes: None,
            },
        )
        .unwrap());
        assert!(StoredSwarmLease::load(dir.path()).unwrap().is_none());
    }

    #[test]
    fn torrent_named_like_a_scoped_directory_never_resolves_to_a_legacy_dir() {
        let dir = tempfile::tempdir().unwrap();
        let ih_a = "ab".repeat(32);
        let scoped_a = BtConfig::archive_weight_dir(dir.path(), &ih_a, "model@rev1");
        let alias = scoped_a.file_name().unwrap().to_str().unwrap().to_owned();
        // The scoped directory name is itself a syntactically valid `info.name`...
        assert!(crate::pack::valid_torrent_name(&alias));
        // ...but it must never be handed back as another torrent's legacy directory.
        assert_eq!(BtConfig::legacy_weight_dir(dir.path(), &alias), None);
        assert_eq!(
            BtConfig::legacy_weight_dir(dir.path(), &alias.to_ascii_uppercase()),
            None
        );
        assert_eq!(BtConfig::legacy_weight_dir(dir.path(), "../escape"), None);
        assert_eq!(
            BtConfig::legacy_weight_dir(dir.path(), "model@rev1"),
            Some(BtConfig::weights_dir(dir.path()).join("model@rev1"))
        );

        // An archive with the same name (in any case) that has no scoped directory may still be
        // using the legacy one, so it counts as claimed.
        let ih_b = "cd".repeat(32);
        let others = [(ih_a.as_str(), "Model@Rev1")];
        assert!(BtConfig::legacy_weight_dir_claimed_by_other(
            dir.path(),
            others,
            &ih_b,
            "model@rev1"
        ));
        std::fs::create_dir_all(BtConfig::archive_weight_dir(
            dir.path(),
            &ih_a,
            "Model@Rev1",
        ))
        .unwrap();
        assert!(!BtConfig::legacy_weight_dir_claimed_by_other(
            dir.path(),
            others,
            &ih_b,
            "model@rev1"
        ));
    }

    #[test]
    fn node_key_and_config_persist_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let k1 = load_or_create_node_key(dir.path()).unwrap();
        let k2 = load_or_create_node_key(dir.path()).unwrap();
        assert_eq!(k1.verifying_key().to_bytes(), k2.verifying_key().to_bytes());

        let cfg = BtConfig {
            data_dir: dir.path().to_path_buf(),
            storage_budget_bytes: 50_000_000_000,
            ..BtConfig::default()
        };
        cfg.save().unwrap();
        let loaded = BtConfig::load(dir.path()).unwrap().unwrap();
        assert_eq!(loaded.storage_budget_bytes, 50_000_000_000);
    }
}
