//! BEP-19 HTTP/HTTPS WebSeed range fetcher with SSRF guards and piece-level verification.

use crate::error::{BtError, Result};
use crate::pack::{PieceInfo, TorrentMeta};
use crate::rate_limit::RateLimiter;
use reqwest::{redirect::Policy, Client};
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use url::Url;

const MAX_WEBSEED_REDIRECTS: usize = 5;
const MAX_WEBSEED_200_FALLBACK_BYTES: usize = 64 * 1024 * 1024;
const WEBSEED_MIN_NET_BPS: u64 = 16 * 1024;
const WEBSEED_THROUGHPUT_GRACE: Duration = Duration::from_secs(15);
const WEBSEED_CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
const WEBSEED_NET_DEADLINE_PER_PIECE_SECS: u64 = 60;
const WEBSEED_NET_DEADLINE_MAX_SECS: u64 = 180;

/// Tracks net network transfer speed and wall-clock deadline for a WebSeed range response,
/// excluding local rate-limiter sleeps and piece verification/disk writes so tight `--max-download`
/// caps or slow storage never falsely trip network-stall protection while trickle Slowloris
/// servers (e.g. 1 byte every 14s) are aborted promptly.
struct WebSeedTransferGuard {
    started: Instant,
    non_net_wait: Duration,
    bytes_received: u64,
    max_net_duration: Duration,
}

impl WebSeedTransferGuard {
    fn new(piece_count: usize) -> Self {
        let secs = WEBSEED_NET_DEADLINE_PER_PIECE_SECS
            .saturating_mul(piece_count.max(1) as u64)
            .min(WEBSEED_NET_DEADLINE_MAX_SECS);
        Self {
            started: Instant::now(),
            non_net_wait: Duration::ZERO,
            bytes_received: 0,
            max_net_duration: Duration::from_secs(secs),
        }
    }

    fn net_elapsed(&self) -> Duration {
        self.started.elapsed().saturating_sub(self.non_net_wait)
    }

    fn remaining_budget(&self, target_url: &Url) -> Result<Duration> {
        let elapsed = self.net_elapsed();
        let Some(rem) = self.max_net_duration.checked_sub(elapsed) else {
            return Err(BtError::WebSeed(format!(
                "stalled: WebSeed {target_url} exceeded net transfer deadline ({}s)",
                self.max_net_duration.as_secs()
            )));
        };
        if rem.is_zero() {
            return Err(BtError::WebSeed(format!(
                "stalled: WebSeed {target_url} exceeded net transfer deadline ({}s)",
                self.max_net_duration.as_secs()
            )));
        }
        Ok(rem)
    }

    fn next_chunk_timeout(&self, target_url: &Url) -> Result<Duration> {
        Ok(self
            .remaining_budget(target_url)?
            .min(WEBSEED_CHUNK_TIMEOUT))
    }

    fn record_non_net(&mut self, dur: Duration) {
        self.non_net_wait = self.non_net_wait.saturating_add(dur);
    }

    fn record_bytes_and_check(&mut self, n: usize, target_url: &Url) -> Result<()> {
        self.bytes_received = self.bytes_received.saturating_add(n as u64);
        let elapsed = self.net_elapsed();
        if elapsed > self.max_net_duration {
            return Err(BtError::WebSeed(format!(
                "stalled: WebSeed {target_url} exceeded net transfer deadline ({}s)",
                self.max_net_duration.as_secs()
            )));
        }
        if elapsed >= WEBSEED_THROUGHPUT_GRACE {
            let min_bytes = (elapsed.as_secs_f64() * WEBSEED_MIN_NET_BPS as f64) as u64;
            if self.bytes_received < min_bytes {
                return Err(BtError::WebSeed(format!(
                    "stalled: WebSeed {target_url} throughput fell below {} KiB/s",
                    WEBSEED_MIN_NET_BPS / 1024
                )));
            }
        }
        Ok(())
    }
}
const SWARM_WEBSEED_PATH_PREFIX: &str = "/v1/models/swarm/blobs/";
pub const SWARM_LEASE_HEADER: &str = "x-pipe-swarm-lease";
pub const SWARM_REMAINING_BYTES_HEADER: &str = "x-pipe-swarm-remaining-bytes";

/// Observed runtime lease state reported by the Pipe WebSeed origin during a download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSeedLeaseOutcome {
    pub token: String,
    pub exhausted: bool,
    pub expired: bool,
    pub remaining_bytes: Option<u64>,
}

/// Origin-scoped WebSeed lease credentials (`X-Pipe-Swarm-Lease`).
/// Strictly attached ONLY when the outgoing URL's exact `scheme://host[:port]` matches `origin`
/// and its path starts with `{base_path}/v1/models/swarm/blobs/`, and NEVER forwarded to
/// third-party WebSeeds or cross-origin redirects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSeedLease {
    pub origin: String,
    pub base_path: String,
    pub infohash_v2: Option<String>,
    pub token: String,
    pub tier: String,
    pub max_concurrency: usize,
}

impl WebSeedLease {
    pub fn for_api_url(
        api_url: &str,
        token: impl Into<String>,
        tier: impl Into<String>,
        max_concurrency: usize,
    ) -> Option<Self> {
        let parsed = Url::parse(api_url).ok()?;
        let origin = normalize_origin(&parsed)?;
        let raw_path = parsed.path().trim_end_matches('/');
        let base_path = if raw_path == "/" {
            String::new()
        } else {
            raw_path.to_owned()
        };
        let tok = token.into();
        if tok.trim().is_empty() {
            return None;
        }
        Some(Self {
            origin,
            base_path,
            infohash_v2: None,
            token: tok.trim().to_owned(),
            tier: tier.into(),
            max_concurrency: max_concurrency.clamp(1, 32),
        })
    }

    /// Scope this lease to a specific target archive `infohash_v2` so a poisoned catalog mirror
    /// cannot redirect Paid Turbo egress onto an unrelated archive on the same origin.
    pub fn with_infohash_v2(mut self, ih2: impl Into<String>) -> Self {
        let clean = ih2.into().trim().to_ascii_lowercase();
        if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.infohash_v2 = Some(clean);
        }
        self
    }

    /// Returns `true` if `raw_url` parses cleanly and matches this lease's origin, path prefix,
    /// and optional `infohash_v2` archive scope.
    pub fn matches_webseed_url_str(&self, raw_url: &str) -> bool {
        Url::parse(raw_url)
            .ok()
            .is_some_and(|u| self.matches_webseed_url(&u))
    }

    pub(crate) fn matches_webseed_url(&self, url: &Url) -> bool {
        if normalize_origin(url).as_deref() != Some(self.origin.as_str()) {
            return false;
        }
        let suffix = match &self.infohash_v2 {
            Some(ih2) => format!("{SWARM_WEBSEED_PATH_PREFIX}{ih2}/"),
            None => SWARM_WEBSEED_PATH_PREFIX.to_owned(),
        };
        let expected_prefix = format!("{}{suffix}", self.base_path);
        let path = url.path();
        let remainder = if let Some(rest) = path.strip_prefix(&expected_prefix) {
            rest
        } else if !self.base_path.is_empty() {
            let Some(rest) = path.strip_prefix(&suffix) else {
                return false;
            };
            rest
        } else {
            return false;
        };
        safe_lease_path_remainder(remainder)
    }
}

/// Reject percent-encoded traversal (`%2e%2e`, double-encoded `%252e%252e`), encoded slashes
/// (`%2f`/`%5c`), empty segments, control chars, or malformed `%` escapes in the path suffix
/// after `/v1/models/swarm/blobs/<ih2>/` so a crafted WebSeed URL cannot escape Paid Turbo
/// archive scoping through a proxy that percent-decodes dot-segments.
fn safe_lease_path_remainder(remainder: &str) -> bool {
    let trimmed = remainder.strip_suffix('/').unwrap_or(remainder);
    if trimmed.is_empty() {
        return true;
    }
    for raw_seg in trimmed.split('/') {
        if raw_seg.is_empty() {
            return false;
        }
        let bytes = raw_seg.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return false;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        let pass1 = percent_encoding::percent_decode_str(raw_seg).decode_utf8_lossy();
        let pass2 = percent_encoding::percent_decode_str(&pass1).decode_utf8_lossy();
        for seg in [pass1.as_ref(), pass2.as_ref()] {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.contains('/')
                || seg.contains('\\')
                || seg.contains('\0')
                || seg.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return false;
            }
        }
    }
    true
}

pub(crate) fn normalize_origin(url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some(format!("{}://{host}:{port}", url.scheme()))
}

/// Custom `reqwest` DNS resolver that rejects any non-public IP address at dial time,
/// preventing DNS-rebinding SSRF while preserving HTTP keep-alive and TLS connection pooling.
pub struct PublicDnsResolver;

impl reqwest::dns::Resolve for PublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let host_clean = host.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = host_clean.parse::<IpAddr>() {
                if is_non_public_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("refusing non-public IP {ip}"),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: reqwest::dns::Addrs =
                    Box::new(std::iter::once(std::net::SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let resolved = tokio::net::lookup_host((host_clean, 0)).await?;
            let mut verified = Vec::new();
            for addr in resolved {
                if is_non_public_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing host '{host}' resolving to non-public IP {}",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                verified.push(addr);
            }
            if verified.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("host '{host}' resolved to zero public addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: reqwest::dns::Addrs = Box::new(verified.into_iter());
            Ok(addrs)
        })
    }
}

/// Custom `reqwest` DNS resolver for loopback-enabled dev/test modes: permits loopback
/// addresses (`127.0.0.0/8`, `::1`) and globally routable public IPs, while STILL rejecting
/// RFC1918, link-local, cloud-metadata (`169.254.169.254`), ULA, and other non-public IPs
/// against DNS-rebinding SSRF.
pub struct LoopbackOrPublicDnsResolver;

impl reqwest::dns::Resolve for LoopbackOrPublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let host_clean = host.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = host_clean.parse::<IpAddr>() {
                if is_non_public_ip(ip) && !ip.is_loopback() {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("refusing non-public non-loopback IP {ip}"),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: reqwest::dns::Addrs =
                    Box::new(std::iter::once(std::net::SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let resolved = tokio::net::lookup_host((host_clean, 0)).await?;
            let mut verified = Vec::new();
            for addr in resolved {
                if is_non_public_ip(addr.ip()) && !addr.ip().is_loopback() {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing host '{host}' resolving to non-public non-loopback IP {}",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                verified.push(addr);
            }
            if verified.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("host '{host}' resolved to zero permitted addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: reqwest::dns::Addrs = Box::new(verified.into_iter());
            Ok(addrs)
        })
    }
}

type LearnedMaxRangeCache = std::sync::Mutex<(
    std::collections::HashMap<String, u64>,
    std::collections::VecDeque<String>,
)>;

#[derive(Clone)]
pub struct WebSeedClient {
    http: Client,
    allow_insecure_loopback: bool,
    lease: Arc<std::sync::RwLock<Option<WebSeedLease>>>,
    lease_disabled: Arc<AtomicBool>,
    lease_exhausted_402: Arc<AtomicBool>,
    lease_expired_401: Arc<AtomicBool>,
    lease_single_piece_only: Arc<AtomicBool>,
    lease_remaining_bytes: Arc<AtomicU64>,
    learned_max_range: Arc<LearnedMaxRangeCache>,
}

enum RunChunkOutcome {
    Completed,
    Stopped,
    RetrySmaller { next_cap: u64, headerless_416: bool },
}

const MIN_WEBSEED_SUBRANGE_BYTES: u64 = 16 * 1024;
const MAX_LEARNED_RANGE_ORIGINS: usize = 64;

fn webseed_origin_key(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(0);
    format!("{scheme}://{host}:{port}")
}

fn strip_bytes_unit_prefix(hdr: &str) -> Option<&str> {
    let trimmed = hdr.trim();
    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bytes ") {
        Some(trimmed[6..].trim())
    } else {
        None
    }
}

fn parse_unsatisfied_content_range_total(hdr: &str) -> Option<u64> {
    let rest = strip_bytes_unit_prefix(hdr)?;
    let total_str = rest.strip_prefix("*/")?.trim();
    total_str.parse::<u64>().ok()
}

fn parse_partial_content_range(hdr: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = strip_bytes_unit_prefix(hdr)?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_part, end_part) = range_part.split_once('-')?;
    let start = start_part.trim().parse::<u64>().ok()?;
    let end = end_part.trim().parse::<u64>().ok()?;
    if start > end {
        return None;
    }
    let total_trimmed = total_part.trim();
    let total = if total_trimmed == "*" {
        None
    } else {
        let t = total_trimmed.parse::<u64>().ok()?;
        if end >= t {
            return None;
        }
        Some(t)
    };
    Some((start, end, total))
}

impl WebSeedClient {
    pub fn new(allow_insecure_loopback: bool) -> Result<Self> {
        Self::with_lease(allow_insecure_loopback, None)
    }

    pub fn with_lease(allow_insecure_loopback: bool, lease: Option<WebSeedLease>) -> Result<Self> {
        pipe_pq::tls::install_default();
        // SECURITY: Disable automatic redirects so every 30x hop is re-validated against
        // HTTPS-only and public-IP/DNS SSRF guards before sending the next request, and so
        // `X-Pipe-Swarm-Lease` is never leaked across origins. Attach `PublicDnsResolver` on
        // production clients so DNS rebinding is blocked while keeping connection pooling intact.
        let mut builder = Client::builder()
            .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30));
        if allow_insecure_loopback {
            builder = builder.dns_resolver(Arc::new(LoopbackOrPublicDnsResolver));
        } else {
            builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        let http = builder.build()?;
        Ok(Self {
            http,
            allow_insecure_loopback,
            lease: Arc::new(std::sync::RwLock::new(lease)),
            lease_disabled: Arc::new(AtomicBool::new(false)),
            lease_exhausted_402: Arc::new(AtomicBool::new(false)),
            lease_expired_401: Arc::new(AtomicBool::new(false)),
            lease_single_piece_only: Arc::new(AtomicBool::new(false)),
            lease_remaining_bytes: Arc::new(AtomicU64::new(u64::MAX)),
            learned_max_range: Arc::new(std::sync::Mutex::new((
                std::collections::HashMap::new(),
                std::collections::VecDeque::new(),
            ))),
        })
    }

    /// Return any per-origin maximum Range size learned from HTTP 416 / clamped 206 responses.
    pub fn learned_max_range_bytes(&self, webseed_base: &str) -> Option<u64> {
        let parsed = Url::parse(webseed_base).ok()?;
        let key = webseed_origin_key(&parsed);
        self.learned_max_range
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .get(&key)
            .copied()
    }

    fn record_max_range_bytes(&self, url: &Url, cap: u64) {
        let clamped = cap.max(MIN_WEBSEED_SUBRANGE_BYTES);
        let key = webseed_origin_key(url);
        let mut guard = self
            .learned_max_range
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (ref mut map, ref mut order) = *guard;
        if let Some(cur) = map.get_mut(&key) {
            *cur = (*cur).min(clamped);
        } else {
            while map.len() >= MAX_LEARNED_RANGE_ORIGINS {
                if let Some(oldest) = order.pop_front() {
                    map.remove(&oldest);
                } else {
                    break;
                }
            }
            order.push_back(key.clone());
            map.insert(key, clamped);
        }
    }

    fn current_lease(&self) -> Option<WebSeedLease> {
        self.lease.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Active lease concurrency when a lease is present and has not been disabled by 401/402.
    pub fn active_lease_max_concurrency(&self) -> Option<usize> {
        if self.is_lease_disabled() {
            return None;
        }
        self.current_lease().map(|l| l.max_concurrency)
    }

    /// Replace or clear the live WebSeed lease. Returns `true` if the lease changed (resetting
    /// any prior 401/402 exhaustion/step-down flags so a rotated token immediately takes effect).
    pub fn update_lease(&self, next: Option<WebSeedLease>) -> bool {
        let mut guard = self.lease.write().unwrap_or_else(|e| e.into_inner());
        let unchanged = match (guard.as_ref(), next.as_ref()) {
            (None, None) => true,
            (Some(cur), Some(new)) => {
                cur.token == new.token
                    && cur.origin == new.origin
                    && cur.base_path == new.base_path
                    && cur.infohash_v2 == new.infohash_v2
                    && cur.tier == new.tier
                    && cur.max_concurrency == new.max_concurrency
            }
            _ => false,
        };
        if unchanged {
            return false;
        }
        *guard = next;
        self.lease_disabled.store(false, Ordering::Relaxed);
        self.lease_exhausted_402.store(false, Ordering::Relaxed);
        self.lease_expired_401.store(false, Ordering::Relaxed);
        self.lease_single_piece_only.store(false, Ordering::Relaxed);
        self.lease_remaining_bytes
            .store(u64::MAX, Ordering::Relaxed);
        true
    }

    /// Disable sending the configured `X-Pipe-Swarm-Lease` header (e.g. after HTTP 401/402
    /// lease invalidation or exhaustion) so subsequent retries fall back cleanly to free WebSeed / P2P.
    pub fn disable_lease(&self) {
        self.lease_disabled.store(true, Ordering::Relaxed);
    }

    pub fn mark_lease_exhausted(&self) {
        self.lease_exhausted_402.store(true, Ordering::Relaxed);
        self.lease_remaining_bytes.store(0, Ordering::Relaxed);
        self.disable_lease();
    }

    pub fn mark_lease_expired(&self) {
        self.lease_expired_401.store(true, Ordering::Relaxed);
        self.disable_lease();
    }

    pub fn is_lease_disabled(&self) -> bool {
        self.lease_disabled.load(Ordering::Relaxed)
    }

    pub fn is_lease_exhausted(&self) -> bool {
        self.lease_exhausted_402.load(Ordering::Relaxed)
    }

    pub fn is_lease_expired(&self) -> bool {
        self.lease_expired_401.load(Ordering::Relaxed)
    }

    pub fn is_single_piece_only(&self) -> bool {
        self.lease_single_piece_only.load(Ordering::Relaxed)
    }

    pub fn observed_lease_remaining_bytes(&self) -> Option<u64> {
        let v = self.lease_remaining_bytes.load(Ordering::Relaxed);
        (v != u64::MAX).then_some(v)
    }

    pub fn lease_outcome(&self) -> Option<WebSeedLeaseOutcome> {
        let lease = self.current_lease()?;
        let exhausted = self.is_lease_exhausted();
        let expired = self.is_lease_expired();
        let remaining_bytes = self.observed_lease_remaining_bytes();
        if !exhausted && !expired && remaining_bytes.is_none() {
            return None;
        }
        Some(WebSeedLeaseOutcome {
            token: lease.token,
            exhausted,
            expired,
            remaining_bytes,
        })
    }

    fn record_response_lease_headers(&self, resp: &reqwest::Response, lease_was_attached: bool) {
        if !lease_was_attached {
            return;
        }
        if let Some(rem) = resp
            .headers()
            .get(SWARM_REMAINING_BYTES_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            self.lease_remaining_bytes.fetch_min(rem, Ordering::Relaxed);
            if rem == 0 {
                self.mark_lease_exhausted();
            }
        }
    }

    /// Returns `true` when an active `paid_turbo` or `pipe_boost` WebSeed lease is attached and
    /// not exhausted, allowing larger 16 MiB coalesced Range runs to minimize HTTP overhead.
    pub fn has_active_boost_or_turbo_lease(&self) -> bool {
        !self.is_lease_disabled()
            && self
                .current_lease()
                .is_some_and(|l| matches!(l.tier.as_str(), "paid_turbo" | "pipe_boost" | "custom"))
    }

    /// Validate a WebSeed URL against SSRF and downgrade attacks.
    pub fn validate_url(&self, raw: &str) -> Result<Url> {
        validate_webseed_url(raw, self.allow_insecure_loopback)
    }

    /// Issue a Range GET following up to `MAX_WEBSEED_REDIRECTS` hops while re-validating every hop,
    /// enforcing public DNS resolution via `PublicDnsResolver`, and attaching `X-Pipe-Swarm-Lease`
    /// STRICTLY when the request origin & path match the lease's Pipe API origin (never on
    /// cross-origin hops). Returns `(response, lease_was_attached)` so third-party HTTP 402
    /// responses cannot disable the user's Pipe lease.
    async fn get_range_with_safe_redirects(
        &self,
        initial_url: Url,
        range_hdr: &str,
    ) -> Result<(reqwest::Response, bool)> {
        let mut current = initial_url;
        let mut lease_attached_any = false;
        for hop in 0..=MAX_WEBSEED_REDIRECTS {
            self.validate_url(current.as_str())?;
            let active_lease = if hop == 0 && !self.lease_disabled.load(Ordering::Relaxed) {
                self.current_lease()
                    .filter(|l| l.matches_webseed_url(&current))
            } else {
                None
            };
            let attach_lease = active_lease.is_some();
            if attach_lease {
                lease_attached_any = true;
            }
            let mut req = self
                .http
                .get(current.clone())
                .header(reqwest::header::RANGE, range_hdr);
            if let Some(l) = &active_lease {
                req = req.header(SWARM_LEASE_HEADER, &l.token);
            }
            let resp = req.send().await?;
            if resp.status().is_redirection() {
                // Capture Pipe lease headers (e.g. X-Pipe-Swarm-Remaining-Bytes) emitted on the
                // initial 30x hop before following a redirect to a presigned CDN/S3 origin.
                self.record_response_lease_headers(&resp, attach_lease);
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        BtError::WebSeed("WebSeed redirect missing Location header".into())
                    })?;
                let next = current
                    .join(loc)
                    .map_err(|e| BtError::WebSeed(format!("invalid redirect URL: {e}")))?;
                if current.scheme() == "https" && next.scheme() != "https" {
                    return Err(BtError::WebSeed(
                        "refusing HTTPS to HTTP downgrade redirect".into(),
                    ));
                }
                self.validate_url(next.as_str())?;
                current = next;
                continue;
            }
            return Ok((resp, lease_attached_any && hop == 0));
        }
        Err(BtError::WebSeed("too many WebSeed redirects".into()))
    }

    /// Fetch the raw bytes for a single piece from a BEP-19 WebSeed URL using HTTP Range requests.
    /// If the origin enforces a per-request byte-range ceiling smaller than `slice_len` (returning
    /// HTTP 416 with `Content-Range: bytes */<total>` where `<total> > file_offset`, or a valid
    /// clamped 206 Partial Content), adaptively splits the slice into smaller sub-ranges, caches
    /// the learned per-origin range ceiling, and enforces a single piece-wide `WebSeedTransferGuard`.
    pub async fn fetch_piece(
        &self,
        webseed_base: &str,
        meta: &TorrentMeta,
        piece: &PieceInfo,
        dl_limiter: &RateLimiter,
    ) -> Result<Vec<u8>> {
        const MAX_WEBSEED_416_STEPDOWNS: u32 = 12;
        const MAX_HEADERLESS_416_STEPDOWNS: u32 = 3;
        const MAX_WEBSEED_SUBRANGES_PER_PIECE: u32 = 64;

        let base_url = self.validate_url(webseed_base)?;
        let mut out = vec![0u8; piece.payload_length as usize];
        // Single transfer guard across ALL slices and sub-ranges of this piece so a malicious
        // WebSeed cannot reset the 60s piece deadline or 15s grace clock via forced 416 splits.
        let mut xfer = WebSeedTransferGuard::new(1);
        let mut piece_requests: u32 = 0;

        for &(file_idx, file_offset, piece_offset, slice_len) in &piece.slices {
            if slice_len == 0 {
                continue;
            }
            let tf = &meta.files[file_idx];
            let target_url = resolve_file_url(&base_url, meta, &tf.path)?;
            let dst_start = piece_offset as usize;
            let dst_end = dst_start
                .checked_add(slice_len as usize)
                .ok_or_else(|| BtError::WebSeed("WebSeed slice range overflow".into()))?;
            if dst_end > out.len() {
                return Err(BtError::WebSeed(format!(
                    "WebSeed slice range {dst_start}..{dst_end} exceeds piece payload {}",
                    out.len()
                )));
            }

            let mut sub_offset = 0u64;
            let mut sub_chunk = self
                .learned_max_range_bytes(target_url.as_str())
                .map(|cap| (slice_len as u64).min(cap.max(MIN_WEBSEED_SUBRANGE_BYTES)))
                .unwrap_or(slice_len as u64);
            let mut stepdowns = 0u32;
            while sub_offset < slice_len as u64 {
                piece_requests = piece_requests.saturating_add(1);
                if piece_requests > MAX_WEBSEED_SUBRANGES_PER_PIECE {
                    return Err(BtError::WebSeed(format!(
                        "WebSeed {target_url} exceeded maximum sub-range requests per piece"
                    )));
                }
                let req_budget = xfer.remaining_budget(&target_url)?;
                let abs_start = file_offset
                    .checked_add(sub_offset)
                    .ok_or_else(|| BtError::WebSeed("WebSeed file offset overflow".into()))?;
                let req_len = (slice_len as u64 - sub_offset).min(sub_chunk);
                let end_inclusive = abs_start + req_len - 1;
                let range_hdr = format!("bytes={abs_start}-{end_inclusive}");

                let (mut resp, lease_was_attached) = tokio::time::timeout(
                    req_budget,
                    self.get_range_with_safe_redirects(target_url.clone(), &range_hdr),
                )
                .await
                .map_err(|_| {
                    BtError::WebSeed(format!(
                        "stalled: WebSeed {target_url} exceeded net transfer deadline"
                    ))
                })??;
                let status = resp.status();
                self.record_response_lease_headers(&resp, lease_was_attached);
                if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    return Err(BtError::WebSeed(format!(
                        "rate_limited: WebSeed {target_url} returned HTTP 429"
                    )));
                }
                if status == reqwest::StatusCode::UNAUTHORIZED {
                    if lease_was_attached {
                        self.mark_lease_expired();
                        return Err(BtError::WebSeed(format!(
                            "lease_expired: WebSeed {target_url} returned HTTP 401"
                        )));
                    }
                    return Err(BtError::WebSeed(format!(
                        "third-party WebSeed {target_url} returned HTTP 401"
                    )));
                }
                if status == reqwest::StatusCode::PAYMENT_REQUIRED {
                    if lease_was_attached {
                        if self
                            .observed_lease_remaining_bytes()
                            .is_some_and(|rem| rem > 0)
                        {
                            self.disable_lease();
                            return Err(BtError::WebSeed(format!(
                                "lease_exhausted: WebSeed {target_url} returned HTTP 402 (remaining bytes insufficient for single piece)"
                            )));
                        }
                        self.mark_lease_exhausted();
                        return Err(BtError::WebSeed(format!(
                            "lease_exhausted: WebSeed {target_url} returned HTTP 402"
                        )));
                    }
                    return Err(BtError::WebSeed(format!(
                        "third-party WebSeed {target_url} returned HTTP 402"
                    )));
                }
                if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
                    let eof_total = resp
                        .headers()
                        .get(reqwest::header::CONTENT_RANGE)
                        .and_then(|v| v.to_str().ok())
                        .and_then(parse_unsatisfied_content_range_total);
                    if eof_total.is_some_and(|total| abs_start >= total) {
                        return Err(BtError::WebSeed(format!(
                            "WebSeed {target_url} returned HTTP 416 past EOF"
                        )));
                    }
                    let max_steps = if eof_total.is_some() {
                        MAX_WEBSEED_416_STEPDOWNS
                    } else {
                        MAX_HEADERLESS_416_STEPDOWNS
                    };
                    if req_len > MIN_WEBSEED_SUBRANGE_BYTES && stepdowns < max_steps {
                        stepdowns += 1;
                        sub_chunk = (req_len / 2).max(MIN_WEBSEED_SUBRANGE_BYTES);
                        self.record_max_range_bytes(&target_url, sub_chunk);
                        continue;
                    }
                    return Err(BtError::WebSeed(format!(
                        "WebSeed {target_url} returned HTTP {status}"
                    )));
                }
                if status != reqwest::StatusCode::PARTIAL_CONTENT
                    && (status != reqwest::StatusCode::OK || sub_offset != 0)
                {
                    return Err(BtError::WebSeed(format!(
                        "WebSeed {target_url} returned HTTP {status}"
                    )));
                }

                // Validate HTTP 206 `Content-Range` when provided and handle valid clamped ranges.
                let expected_part_len = if status == reqwest::StatusCode::PARTIAL_CONTENT {
                    if let Some(cr_raw) = resp
                        .headers()
                        .get(reqwest::header::CONTENT_RANGE)
                        .and_then(|v| v.to_str().ok())
                    {
                        let Some((r_start, r_end, _)) = parse_partial_content_range(cr_raw) else {
                            return Err(BtError::WebSeed(format!(
                                "WebSeed {target_url} returned invalid Content-Range '{cr_raw}'"
                            )));
                        };
                        if r_start != abs_start || r_end > end_inclusive {
                            return Err(BtError::WebSeed(format!(
                                "WebSeed {target_url} Content-Range {r_start}-{r_end} does not match requested {abs_start}-{end_inclusive}"
                            )));
                        }
                        let part_len = (r_end - r_start + 1) as usize;
                        if (part_len as u64) < req_len {
                            sub_chunk =
                                sub_chunk.min((part_len as u64).max(MIN_WEBSEED_SUBRANGE_BYTES));
                            self.record_max_range_bytes(&target_url, sub_chunk);
                        }
                        part_len
                    } else {
                        req_len as usize
                    }
                } else {
                    slice_len as usize
                };

                // Stream with strict byte budget so a rogue server ignoring Range cannot OOM the client
                let max_allowed = if status == reqwest::StatusCode::PARTIAL_CONTENT {
                    expected_part_len
                } else {
                    let needed_end = file_offset.saturating_add(slice_len as u64);
                    if needed_end > MAX_WEBSEED_200_FALLBACK_BYTES as u64 {
                        return Err(BtError::WebSeed(
                            "WebSeed ignored Range header on file exceeding 64 MiB 200-fallback cap"
                                .into(),
                        ));
                    }
                    tf.length.min(MAX_WEBSEED_200_FALLBACK_BYTES as u64) as usize
                };
                if let Some(cl) = resp.content_length() {
                    if cl > max_allowed as u64 {
                        return Err(BtError::WebSeed(format!(
                            "WebSeed Content-Length {cl} exceeds allowed limit {max_allowed}"
                        )));
                    }
                }

                if status == reqwest::StatusCode::PARTIAL_CONTENT {
                    // Zero-copy fast path: stream 206 Partial Content chunks directly into `out`
                    // without allocating a second 4–32 MiB intermediate buffer per slice.
                    let part_dst_start = dst_start + sub_offset as usize;
                    let mut written = 0usize;
                    loop {
                        let chunk_timeout = xfer.next_chunk_timeout(&target_url)?;
                        let chunk = tokio::time::timeout(chunk_timeout, resp.chunk())
                            .await
                            .map_err(|_| {
                                BtError::WebSeed(format!(
                                    "stalled: WebSeed {target_url} read timed out"
                                ))
                            })??;
                        let Some(chunk) = chunk else { break };
                        let next = written.saturating_add(chunk.len());
                        if next > max_allowed {
                            return Err(BtError::WebSeed(format!(
                                "WebSeed response exceeded maximum allowed size ({max_allowed} bytes)"
                            )));
                        }
                        xfer.record_bytes_and_check(chunk.len(), &target_url)?;
                        let wait_start = Instant::now();
                        dl_limiter.acquire(chunk.len()).await;
                        xfer.record_non_net(wait_start.elapsed());
                        out[part_dst_start + written..part_dst_start + next]
                            .copy_from_slice(&chunk);
                        written = next;
                    }
                    if written != expected_part_len {
                        return Err(BtError::WebSeed(format!(
                            "WebSeed range size mismatch: expected {expected_part_len}, got {written}"
                        )));
                    }
                    sub_offset = sub_offset.saturating_add(expected_part_len as u64);
                } else {
                    // Fallback if server ignored Range and returned the entire small file (HTTP 200):
                    // stream-slice directly into `out` while charging `dl_limiter` per chunk so a
                    // Range-ignoring origin cannot allocate an extra 64 MiB buffer or bypass rate limits.
                    let slice_start = usize::try_from(file_offset).map_err(|_| {
                        BtError::WebSeed("WebSeed 200 slice offset overflow".into())
                    })?;
                    let slice_end =
                        slice_start.checked_add(slice_len as usize).ok_or_else(|| {
                            BtError::WebSeed("WebSeed 200 slice range overflow".into())
                        })?;
                    let mut stream_pos = 0usize;
                    let mut copied = 0usize;
                    loop {
                        let chunk_timeout = xfer.next_chunk_timeout(&target_url)?;
                        let chunk = tokio::time::timeout(chunk_timeout, resp.chunk())
                            .await
                            .map_err(|_| {
                                BtError::WebSeed(format!(
                                    "stalled: WebSeed {target_url} read timed out"
                                ))
                            })??;
                        let Some(chunk) = chunk else { break };
                        let next_pos = stream_pos.saturating_add(chunk.len());
                        if next_pos > max_allowed {
                            return Err(BtError::WebSeed(format!(
                                "WebSeed response exceeded maximum allowed size ({max_allowed} bytes)"
                            )));
                        }
                        xfer.record_bytes_and_check(chunk.len(), &target_url)?;
                        let wait_start = Instant::now();
                        dl_limiter.acquire(chunk.len()).await;
                        xfer.record_non_net(wait_start.elapsed());
                        let overlap_start = stream_pos.max(slice_start);
                        let overlap_end = next_pos.min(slice_end);
                        if overlap_start < overlap_end {
                            let src_lo = overlap_start - stream_pos;
                            let src_hi = overlap_end - stream_pos;
                            let dst_lo = dst_start + (overlap_start - slice_start);
                            let dst_hi = dst_start + (overlap_end - slice_start);
                            out[dst_lo..dst_hi].copy_from_slice(&chunk[src_lo..src_hi]);
                            copied += overlap_end - overlap_start;
                        }
                        stream_pos = next_pos;
                        if stream_pos >= slice_end {
                            break;
                        }
                    }
                    if copied != slice_len as usize {
                        return Err(BtError::WebSeed(
                            "WebSeed 200 body shorter than piece".into(),
                        ));
                    }
                    break;
                }
            }
        }

        if out.len() != piece.payload_length as usize {
            return Err(BtError::WebSeed(format!(
                "assembled WebSeed piece {} has {} bytes, expected {}",
                piece.index,
                out.len(),
                piece.payload_length
            )));
        }
        Ok(out)
    }

    /// Fetch one or more WebSeed pieces, coalescing maximal contiguous single-file runs into a
    /// single HTTP Range request and yielding each completed piece's bytes to
    /// `on_piece(piece_idx, bytes)` incrementally as chunks arrive on the wire.
    ///
    /// Non-contiguous pieces or pieces spanning multiple files are partitioned into safe sub-runs
    /// and fetched via `fetch_piece` so byte offsets can never misalign and trailing pieces are
    /// never dropped.
    pub async fn fetch_piece_run_streaming<F, Fut>(
        &self,
        webseed_base: &str,
        meta: &TorrentMeta,
        run: &[PieceInfo],
        dl_limiter: &RateLimiter,
        mut on_piece: F,
    ) -> Result<()>
    where
        F: FnMut(u32, Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let mut pos = 0usize;
        while pos < run.len() {
            let p = &run[pos];
            let single_file_whole = p.slices.len() == 1
                && p.slices[0].2 == 0
                && p.slices[0].3 == p.payload_length
                && p.payload_length > 0;
            if !single_file_whole {
                let bytes = self.fetch_piece(webseed_base, meta, p, dl_limiter).await?;
                if !on_piece(p.index, bytes).await {
                    return Ok(());
                }
                pos += 1;
                continue;
            }
            let (file_idx, file_offset, _, first_len) = p.slices[0];
            let mut next_expected_offset = file_offset.checked_add(first_len as u64);
            let mut end = pos + 1;
            while end < run.len() {
                let Some(expected_off) = next_expected_offset else {
                    break;
                };
                let cand = &run[end];
                if cand.slices.len() == 1
                    && cand.slices[0].0 == file_idx
                    && cand.slices[0].1 == expected_off
                    && cand.slices[0].2 == 0
                    && cand.slices[0].3 == cand.payload_length
                    && cand.payload_length > 0
                {
                    next_expected_offset = expected_off.checked_add(cand.payload_length as u64);
                    end += 1;
                } else {
                    break;
                }
            }
            let sub_run = &run[pos..end];
            if sub_run.len() == 1 {
                let bytes = self
                    .fetch_piece(webseed_base, meta, &sub_run[0], dl_limiter)
                    .await?;
                if !on_piece(sub_run[0].index, bytes).await {
                    return Ok(());
                }
                pos = end;
                continue;
            }
            // Respect any previously learned per-origin range ceiling, and if a coalesced
            // multi-piece run receives HTTP 416 or a clamped 206, step down with strict per-run
            // retry caps, local cap tracking, and a single run-wide transfer deadline guard so a
            // hostile WebSeed cannot stall workers for O(N) round-trips or loop past 64 origins.
            const MAX_RUN_STEPDOWNS: u32 = 8;
            const MAX_RUN_HEADERLESS_416: u32 = 3;
            let mut xfer = WebSeedTransferGuard::new(sub_run.len());
            let mut local_cap = self
                .learned_max_range_bytes(webseed_base)
                .unwrap_or(u64::MAX);
            let mut stepdowns = 0u32;
            let mut headerless_416s = 0u32;
            let mut chunk_pos = 0usize;
            while chunk_pos < sub_run.len() {
                if let Some(learned) = self.learned_max_range_bytes(webseed_base) {
                    local_cap = local_cap.min(learned);
                }
                let mut chunk_end = chunk_pos;
                let mut acc_bytes = 0u64;
                while chunk_end < sub_run.len() {
                    let plen = sub_run[chunk_end].payload_length as u64;
                    if chunk_end > chunk_pos && acc_bytes.saturating_add(plen) > local_cap {
                        break;
                    }
                    acc_bytes = acc_bytes.saturating_add(plen);
                    chunk_end += 1;
                }
                let slice_run = &sub_run[chunk_pos..chunk_end];
                if slice_run.len() == 1 {
                    // `fetch_piece` enforces its own transfer guard; exclude its wall time and
                    // `on_piece` disk/verify wait from this coalesced-run guard so subsequent
                    // multi-piece slices on mixed-piece-size runs never falsely trip stall checks.
                    let single_start = Instant::now();
                    let bytes = self
                        .fetch_piece(webseed_base, meta, &slice_run[0], dl_limiter)
                        .await?;
                    let keep_going = on_piece(slice_run[0].index, bytes).await;
                    xfer.record_non_net(single_start.elapsed());
                    if !keep_going {
                        return Ok(());
                    }
                    chunk_pos = chunk_end;
                    continue;
                }
                let chunk_file_offset = slice_run[0].slices[0].1;
                match self
                    .fetch_contiguous_single_file_run(
                        webseed_base,
                        meta,
                        file_idx,
                        chunk_file_offset,
                        slice_run,
                        dl_limiter,
                        &mut xfer,
                        &mut on_piece,
                    )
                    .await?
                {
                    RunChunkOutcome::Completed => {
                        chunk_pos = chunk_end;
                    }
                    RunChunkOutcome::Stopped => {
                        return Ok(());
                    }
                    RunChunkOutcome::RetrySmaller {
                        next_cap,
                        headerless_416,
                    } => {
                        stepdowns += 1;
                        if headerless_416 {
                            headerless_416s += 1;
                        }
                        if stepdowns > MAX_RUN_STEPDOWNS || headerless_416s > MAX_RUN_HEADERLESS_416
                        {
                            return Err(BtError::WebSeed(format!(
                                "WebSeed {webseed_base} exceeded max coalesced-run stepdown retries"
                            )));
                        }
                        // Guarantee at least exponential (2x) shrinkage per retry so a hostile
                        // origin clamping by 1 byte per request cannot cause O(N) round-trips.
                        let half_attempt = (acc_bytes / 2).max(MIN_WEBSEED_SUBRANGE_BYTES);
                        let shrunk_cap = next_cap.min(half_attempt);
                        if shrunk_cap >= acc_bytes {
                            return Err(BtError::WebSeed(format!(
                                "WebSeed {webseed_base} rejected minimum coalesced run"
                            )));
                        }
                        local_cap = local_cap.min(shrunk_cap);
                        continue;
                    }
                }
            }
            pos = end;
        }
        Ok(())
    }

    /// Fetch a contiguous multi-piece slice in one Range request under a run-wide transfer guard.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_contiguous_single_file_run<F, Fut>(
        &self,
        webseed_base: &str,
        meta: &TorrentMeta,
        file_idx: usize,
        file_offset: u64,
        run: &[PieceInfo],
        dl_limiter: &RateLimiter,
        xfer: &mut WebSeedTransferGuard,
        on_piece: &mut F,
    ) -> Result<RunChunkOutcome>
    where
        F: FnMut(u32, Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let total_len: usize = run.iter().map(|p| p.payload_length as usize).sum();
        if total_len == 0 {
            return Ok(RunChunkOutcome::Completed);
        }
        let base_url = self.validate_url(webseed_base)?;
        let tf = &meta.files[file_idx];
        let target_url = resolve_file_url(&base_url, meta, &tf.path)?;
        let end_inclusive = file_offset + total_len as u64 - 1;
        let range_hdr = format!("bytes={file_offset}-{end_inclusive}");

        let req_budget = xfer.remaining_budget(&target_url)?;
        let (mut resp, lease_was_attached) = tokio::time::timeout(
            req_budget,
            self.get_range_with_safe_redirects(target_url.clone(), &range_hdr),
        )
        .await
        .map_err(|_| {
            BtError::WebSeed(format!(
                "stalled: WebSeed {target_url} exceeded net transfer deadline"
            ))
        })??;
        let status = resp.status();
        self.record_response_lease_headers(&resp, lease_was_attached);
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(BtError::WebSeed(format!(
                "rate_limited: WebSeed {target_url} returned HTTP 429"
            )));
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            if lease_was_attached {
                self.mark_lease_expired();
                return Err(BtError::WebSeed(format!(
                    "lease_expired: WebSeed {target_url} returned HTTP 401"
                )));
            }
            return Err(BtError::WebSeed(format!(
                "third-party WebSeed {target_url} returned HTTP 401"
            )));
        }
        if status == reqwest::StatusCode::PAYMENT_REQUIRED {
            if lease_was_attached {
                if self.observed_lease_remaining_bytes() == Some(0) {
                    self.mark_lease_exhausted();
                    return Err(BtError::WebSeed(format!(
                        "lease_exhausted: WebSeed {target_url} returned HTTP 402"
                    )));
                }
                self.lease_single_piece_only.store(true, Ordering::Relaxed);
                return Err(BtError::WebSeed(format!(
                    "lease_run_too_large: WebSeed {target_url} returned HTTP 402 for {total_len}-byte run"
                )));
            }
            return Err(BtError::WebSeed(format!(
                "third-party WebSeed {target_url} returned HTTP 402"
            )));
        }
        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            let eof_total = resp
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_unsatisfied_content_range_total);
            if eof_total.is_some_and(|total| file_offset >= total) {
                return Err(BtError::WebSeed(format!(
                    "WebSeed {target_url} returned HTTP 416 past EOF"
                )));
            }
            let halved = ((total_len as u64) / 2).max(MIN_WEBSEED_SUBRANGE_BYTES);
            self.record_max_range_bytes(&target_url, halved);
            return Ok(RunChunkOutcome::RetrySmaller {
                next_cap: halved,
                headerless_416: eof_total.is_none(),
            });
        }
        if status != reqwest::StatusCode::PARTIAL_CONTENT && status != reqwest::StatusCode::OK {
            return Err(BtError::WebSeed(format!(
                "WebSeed {target_url} returned HTTP {status}"
            )));
        }
        if status == reqwest::StatusCode::PARTIAL_CONTENT {
            if let Some(cr_raw) = resp
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
            {
                let Some((r_start, r_end, _)) = parse_partial_content_range(cr_raw) else {
                    return Err(BtError::WebSeed(format!(
                        "WebSeed {target_url} returned invalid Content-Range '{cr_raw}'"
                    )));
                };
                if r_start != file_offset || r_end > end_inclusive {
                    return Err(BtError::WebSeed(format!(
                        "WebSeed {target_url} Content-Range {r_start}-{r_end} does not match requested {file_offset}-{end_inclusive}"
                    )));
                }
                if r_end < end_inclusive {
                    // Origin clamped the coalesced run to a shorter valid range: learn its cap
                    // and fall back to smaller chunks cleanly without discarding verified work.
                    let clamped = (r_end - r_start + 1).max(MIN_WEBSEED_SUBRANGE_BYTES);
                    self.record_max_range_bytes(&target_url, clamped);
                    return Ok(RunChunkOutcome::RetrySmaller {
                        next_cap: clamped,
                        headerless_416: false,
                    });
                }
            }
        }

        let max_allowed = if status == reqwest::StatusCode::PARTIAL_CONTENT {
            total_len
        } else {
            let needed_end = file_offset.saturating_add(total_len as u64);
            if needed_end > MAX_WEBSEED_200_FALLBACK_BYTES as u64 {
                return Err(BtError::WebSeed(
                    "WebSeed ignored Range header on file exceeding 64 MiB 200-fallback cap".into(),
                ));
            }
            tf.length.min(MAX_WEBSEED_200_FALLBACK_BYTES as u64) as usize
        };
        if let Some(cl) = resp.content_length() {
            if cl > max_allowed as u64 {
                return Err(BtError::WebSeed(format!(
                    "WebSeed Content-Length {cl} exceeds allowed limit {max_allowed}"
                )));
            }
        }

        let mut piece_pos = 0usize;
        let mut cur_buf = Vec::with_capacity(run[0].payload_length as usize);
        let mut stream_pos = 0usize;
        let mut delivered_bytes = 0usize;
        let slice_start = if status == reqwest::StatusCode::PARTIAL_CONTENT {
            0usize
        } else {
            usize::try_from(file_offset)
                .map_err(|_| BtError::WebSeed("WebSeed 200 slice offset overflow".into()))?
        };
        let slice_end = slice_start.saturating_add(total_len);

        loop {
            let chunk_timeout = xfer.next_chunk_timeout(&target_url)?;
            let chunk = tokio::time::timeout(chunk_timeout, resp.chunk())
                .await
                .map_err(|_| {
                    BtError::WebSeed(format!("stalled: WebSeed {target_url} read timed out"))
                })??;
            let Some(chunk) = chunk else { break };
            let next_pos = stream_pos.saturating_add(chunk.len());
            if next_pos > max_allowed {
                return Err(BtError::WebSeed(format!(
                    "WebSeed response exceeded maximum allowed size ({max_allowed} bytes)"
                )));
            }
            xfer.record_bytes_and_check(chunk.len(), &target_url)?;
            let wait_start = Instant::now();
            dl_limiter.acquire(chunk.len()).await;
            xfer.record_non_net(wait_start.elapsed());
            let overlap_start = stream_pos.max(slice_start);
            let overlap_end = next_pos.min(slice_end);
            stream_pos = next_pos;
            if overlap_start >= overlap_end {
                continue;
            }
            let mut slice = &chunk
                [overlap_start - (next_pos - chunk.len())..overlap_end - (next_pos - chunk.len())];
            delivered_bytes += slice.len();
            while !slice.is_empty() && piece_pos < run.len() {
                let target_len = run[piece_pos].payload_length as usize;
                let need = target_len - cur_buf.len();
                let take = slice.len().min(need);
                cur_buf.extend_from_slice(&slice[..take]);
                slice = &slice[take..];
                if cur_buf.len() == target_len {
                    let finished_idx = run[piece_pos].index;
                    piece_pos += 1;
                    let next_cap = run
                        .get(piece_pos)
                        .map(|p| p.payload_length as usize)
                        .unwrap_or(0);
                    let completed = std::mem::replace(&mut cur_buf, Vec::with_capacity(next_cap));
                    let cb_start = Instant::now();
                    let keep_going = on_piece(finished_idx, completed).await;
                    xfer.record_non_net(cb_start.elapsed());
                    if !keep_going {
                        return Ok(RunChunkOutcome::Stopped);
                    }
                }
            }
            if stream_pos >= slice_end {
                break;
            }
        }
        if delivered_bytes != total_len || piece_pos != run.len() {
            return Err(BtError::WebSeed(format!(
                "WebSeed streaming range mismatch: expected {total_len} bytes across {} pieces, got {delivered_bytes} bytes ({piece_pos} pieces)",
                run.len()
            )));
        }
        Ok(RunChunkOutcome::Completed)
    }
}

fn resolve_file_url(base: &Url, meta: &TorrentMeta, rel_path: &str) -> Result<Url> {
    let encoded_rel = encode_url_path_segments(rel_path);
    let mut url = base.clone();
    url.set_fragment(None);
    let base_path = base.path();
    if base_path.ends_with('/') {
        // Directory-style WebSeed (HF resolve/<sha>/ or Pipe CDN prefix/): join relative file path
        // onto the URL path while preserving any signed query parameters.
        url.set_path(&format!("{base_path}{encoded_rel}"));
        Ok(url)
    } else if meta.files.len() == 1 {
        Ok(url)
    } else {
        let encoded_name = encode_url_path_segments(&meta.name);
        url.set_path(&format!("{base_path}/{encoded_name}/{encoded_rel}"));
        Ok(url)
    }
}

pub(crate) fn encode_url_path_segments(rel_path: &str) -> String {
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

/// Normalize an IP address for per-IP rate limits, connection caps, and Sybil buckets:
/// unwraps IPv4-mapped IPv6 addresses to IPv4 and collapses non-loopback IPv6 addresses to
/// their `/48` prefix so a single host or VPS with an IPv6 `/48` or `/56` allocation cannot
/// spawn thousands of Sybil rate-limit / connection buckets.
pub(crate) fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let masked = u128::from(v6) & (!0u128 << 80);
                IpAddr::V6(std::net::Ipv6Addr::from(masked))
            }
        }
    }
}

pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0 // 0.0.0.0/8 ("this host on this network")
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
                || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
                || (a == 198 && (18..=19).contains(&b)) // 198.18.0.0/15 benchmarking
                || a >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) // 64:ff9b::/96 NAT64 well-known
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // 64:ff9b:1::/48 local NAT64
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 discard-only
                || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) // ::/96 IPv4-compatible
                || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0) // ::ffff:0:0:0/96 SIIT
                || seg[0] == 0x2002 // 2002::/16 6to4
                || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 Teredo
                || v6.to_ipv4_mapped().is_some_and(|v4| is_non_public_ip(IpAddr::V4(v4)))
        }
    }
}

/// Pure SSRF/downgrade validation for a WebSeed or cross-origin artifact URL without allocating
/// an HTTP client or loading OS CA roots.
pub fn validate_webseed_url(raw: &str, allow_insecure_loopback: bool) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|e| BtError::WebSeed(format!("invalid WebSeed URL '{raw}': {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BtError::WebSeed(
            "WebSeed URL must not embed credentials".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| BtError::WebSeed("WebSeed URL missing host".into()))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let host_lower = host_clean.trim_end_matches('.').to_ascii_lowercase();
    let is_loopback = matches!(host_lower.as_str(), "localhost" | "127.0.0.1" | "::1")
        || host_lower.ends_with(".localhost")
        || host_clean
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if url.scheme() != "https"
        && !(allow_insecure_loopback && url.scheme() == "http" && is_loopback)
    {
        return Err(BtError::WebSeed(format!(
            "WebSeed URL requires HTTPS (got '{}')",
            url.scheme()
        )));
    }
    if host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || (!allow_insecure_loopback
            && (host_lower == "localhost" || host_lower.ends_with(".localhost")))
    {
        return Err(BtError::WebSeed(format!(
            "refusing internal WebSeed host '{host}'"
        )));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_non_public_ip(ip) && !(allow_insecure_loopback && ip.is_loopback()) {
            return Err(BtError::WebSeed(format!(
                "refusing non-public WebSeed IP {ip}"
            )));
        }
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{pack_path, PackOptions};
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    #[tokio::test]
    async fn webseed_fetches_ranges_and_blocks_ssrf() {
        let strict = WebSeedClient::new(false).unwrap();
        assert!(strict.validate_url("http://127.0.0.1:8080/").is_err());
        assert!(strict.validate_url("https://10.0.0.5/model/").is_err());
        assert!(strict
            .validate_url("https://models.pipedev.network/v1/")
            .is_ok());

        let server = MockServer::start().await;
        let payload: Vec<u8> = (0..70 * 1024).map(|i| (i % 199) as u8).collect();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = pack_path(
            tmp.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                webseeds: vec![format!("{}/blobs/", server.uri())],
                ..PackOptions::default()
            },
        )
        .unwrap();

        let served = payload.clone();
        Mock::given(method("GET"))
            .and(path("/blobs/weights.gguf"))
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

        let ws = WebSeedClient::new(true).unwrap();
        let rl = RateLimiter::new(0);
        let table = packed.meta.piece_table();
        let p1 = ws
            .fetch_piece(&packed.meta.webseeds[0], &packed.meta, &table[1], &rl)
            .await
            .unwrap();
        assert_eq!(p1, &payload[32 * 1024..64 * 1024]);

        // Security: reject metadata SSRF redirect target and oversized 200 response
        assert!(strict
            .validate_url("https://169.254.169.254/latest/")
            .is_err());
        assert!(strict.validate_url("https://[::ffff:127.0.0.1]/").is_err());
        assert!(strict.validate_url("https://service.internal/").is_err());

        let evil = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/redirect/weights.gguf"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&evil)
            .await;
        Mock::given(method("GET"))
            .and(path("/oversized/weights.gguf"))
            .respond_with(ResponseTemplate::new(206).set_body_bytes(vec![0u8; 64 * 1024]))
            .mount(&evil)
            .await;

        assert!(ws
            .fetch_piece(
                &format!("{}/redirect/", evil.uri()),
                &packed.meta,
                &table[0],
                &rl
            )
            .await
            .is_err());
        assert!(ws
            .fetch_piece(
                &format!("{}/oversized/", evil.uri()),
                &packed.meta,
                &table[0],
                &rl
            )
            .await
            .is_err());

        // Security: X-Pipe-Swarm-Lease MUST be sent to matching Pipe origin, and MUST NOT be
        // sent to third-party WebSeeds or cross-origin redirects!
        let pipe_origin = MockServer::start().await;
        let third_party = MockServer::start().await;

        let served_pipe = payload.clone();
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/ih/weights.gguf"))
            .and(wiremock::matchers::header(
                SWARM_LEASE_HEADER,
                "pbt_lease_secret_tok",
            ))
            .respond_with(move |req: &Request| {
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206).set_body_bytes(served_pipe[start..=end].to_vec())
            })
            .mount(&pipe_origin)
            .await;

        let served_third = payload.clone();
        Mock::given(method("GET"))
            .and(path("/hf/weights.gguf"))
            .respond_with(move |req: &Request| {
                // Fail loudly if the lease token ever leaks to a different origin!
                assert!(
                    req.headers.get(SWARM_LEASE_HEADER).is_none(),
                    "lease header MUST NOT be sent to third-party WebSeed origins"
                );
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206).set_body_bytes(served_third[start..=end].to_vec())
            })
            .mount(&third_party)
            .await;

        let served_same_origin_other = payload.clone();
        Mock::given(method("GET"))
            .and(path("/v1/other-endpoint/weights.gguf"))
            .respond_with(move |req: &Request| {
                assert!(
                    req.headers.get(SWARM_LEASE_HEADER).is_none(),
                    "lease header MUST NOT be sent to non-WebSeed paths on the same origin"
                );
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206)
                    .set_body_bytes(served_same_origin_other[start..=end].to_vec())
            })
            .mount(&pipe_origin)
            .await;

        let third_target = format!("{}/hf/weights.gguf", third_party.uri());
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/redir/weights.gguf"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", third_target))
            .mount(&pipe_origin)
            .await;

        let lease =
            WebSeedLease::for_api_url(&pipe_origin.uri(), "pbt_lease_secret_tok", "paid_turbo", 32)
                .unwrap();
        let leased_ws = WebSeedClient::with_lease(true, Some(lease)).unwrap();
        // 1. Matching Pipe origin receives header and succeeds
        let got = leased_ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/ih/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got, &payload[..32 * 1024]);
        // 2. Third-party origin does NOT receive lease header
        let got2 = leased_ws
            .fetch_piece(
                &format!("{}/hf/", third_party.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got2, &payload[..32 * 1024]);
        // 3. Cross-origin 307 redirect from Pipe origin to third-party S3 strips lease header
        let got3 = leased_ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/redir/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got3, &payload[..32 * 1024]);
        // 4. Same-origin non-WebSeed path does NOT receive lease header
        let got4 = leased_ws
            .fetch_piece(
                &format!("{}/v1/other-endpoint/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got4, &payload[..32 * 1024]);

        // 5. HTTP 402 (lease_exhausted) automatically disables the exhausted lease so the next
        // retry drops X-Pipe-Swarm-Lease and succeeds cleanly via free fallback!
        let served_fallback = payload.clone();
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/exhausted/weights.gguf"))
            .respond_with(move |req: &Request| {
                if req.headers.get(SWARM_LEASE_HEADER).is_some() {
                    return ResponseTemplate::new(402);
                }
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206).set_body_bytes(served_fallback[start..=end].to_vec())
            })
            .mount(&pipe_origin)
            .await;

        assert!(!leased_ws.is_lease_disabled());
        let err = leased_ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/exhausted/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("lease_exhausted:"));
        assert!(leased_ws.is_lease_disabled());
        let recovered = leased_ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/exhausted/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(recovered, &payload[..32 * 1024]);
    }

    #[tokio::test]
    async fn webseed_lease_supports_prefixed_api_path_blocks_third_party_402_sabotage_and_normalizes_ipv6(
    ) {
        // 1. Prefixed production API path (e.g. `/control-api`) attaches X-Pipe-Swarm-Lease
        //    to `/control-api/v1/models/swarm/blobs/...` while rejecting unrelated paths.
        let pipe_origin = MockServer::start().await;
        let evil_origin = MockServer::start().await;
        let payload: Vec<u8> = (0..32 * 1024).map(|i| (i % 211) as u8).collect();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = pack_path(
            tmp.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let table = packed.meta.piece_table();
        let rl = RateLimiter::new(0);

        let lease = WebSeedLease::for_api_url(
            &format!("{}/control-api", pipe_origin.uri()),
            "pbt_lease_prefixed_tok",
            "paid_turbo",
            32,
        )
        .unwrap();
        assert_eq!(lease.base_path, "/control-api");
        assert!(lease.matches_webseed_url(
            &Url::parse(&format!(
                "{}/control-api/v1/models/swarm/blobs/abc/weights.gguf",
                pipe_origin.uri()
            ))
            .unwrap()
        ));
        assert!(!lease.matches_webseed_url(
            &Url::parse(&format!(
                "{}/control-api/other/weights.gguf",
                pipe_origin.uri()
            ))
            .unwrap()
        ));

        let leased_ws = WebSeedClient::with_lease(true, Some(lease)).unwrap();

        // 2. Third-party WebSeed returning HTTP 402 MUST NOT disable the active Pipe lease!
        Mock::given(method("GET"))
            .and(path("/thirdparty/weights.gguf"))
            .respond_with(ResponseTemplate::new(402))
            .mount(&evil_origin)
            .await;
        let err = leased_ws
            .fetch_piece(
                &format!("{}/thirdparty/", evil_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("third-party WebSeed"));
        assert!(
            !leased_ws.is_lease_disabled(),
            "third-party 402 must NEVER disable active Pipe Turbo lease"
        );

        // 3. Subsequent prefixed Pipe WebSeed request MUST still carry X-Pipe-Swarm-Lease!
        let served = payload.clone();
        Mock::given(method("GET"))
            .and(path("/control-api/v1/models/swarm/blobs/abc/weights.gguf"))
            .respond_with(move |req: &Request| {
                let tok = req
                    .headers
                    .get(SWARM_LEASE_HEADER)
                    .and_then(|v| v.to_str().ok());
                if tok != Some("pbt_lease_prefixed_tok") {
                    return ResponseTemplate::new(401);
                }
                ResponseTemplate::new(206).set_body_bytes(served.clone())
            })
            .mount(&pipe_origin)
            .await;
        let got = leased_ws
            .fetch_piece(
                &format!(
                    "{}/control-api/v1/models/swarm/blobs/abc/",
                    pipe_origin.uri()
                ),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got, payload);

        // 4. IPv6 /64 normalization & IPv4-mapped unwrap
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(a), normalize_rate_limit_ip(b));
        assert_eq!(
            normalize_rate_limit_ip("::ffff:203.0.113.5".parse().unwrap()),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn validate_webseed_url_blocks_non_public_ips_even_with_loopback_and_preserves_query() {
        assert!(validate_webseed_url("https://169.254.169.254/latest/meta-data/", true).is_err());
        assert!(validate_webseed_url("https://10.0.0.5/weights/", true).is_err());
        assert!(validate_webseed_url("http://192.168.1.1/weights/", true).is_err());
        assert!(validate_webseed_url("https://metadata.internal/weights/", true).is_err());
        assert!(validate_webseed_url("http://127.0.0.1:8080/weights/", true).is_ok());

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("model.bin"), b"abcd").unwrap();
        let packed = pack_path(
            dir.path(),
            &PackOptions {
                override_piece_length: Some(16 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let base = Url::parse("https://cdn.example.com/weights/?sig=abc123#frag").unwrap();
        let resolved = resolve_file_url(&base, &packed.meta, "dir/model.bin").unwrap();
        assert_eq!(
            resolved.as_str(),
            "https://cdn.example.com/weights/dir/model.bin?sig=abc123"
        );
    }

    #[test]
    fn webseed_lease_rejects_encoded_path_traversal_suffixes() {
        let ih2 = "ab".repeat(32);
        let lease =
            WebSeedLease::for_api_url("https://api.pipe.network", "pbt_lease_secret", "turbo", 4)
                .unwrap()
                .with_infohash_v2(&ih2);
        let good = Url::parse(&format!(
            "https://api.pipe.network/v1/models/swarm/blobs/{ih2}/weights/part-0.gguf"
        ))
        .unwrap();
        assert!(lease.matches_webseed_url(&good));

        for suffix in [
            "%2e%2e/other/secret",
            "%252e%252e/other/secret",
            "a%2fb",
            "a%5cb",
            "%ZZ/bad",
            "a%00b",
            "sub//double-slash",
        ] {
            let bad = format!("https://api.pipe.network/v1/models/swarm/blobs/{ih2}/{suffix}");
            let u = Url::parse(&bad).unwrap();
            assert!(
                !lease.matches_webseed_url(&u),
                "lease must refuse encoded traversal/escape path: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn webseed_401_disables_expired_lease_and_402_steps_down_multi_piece_runs() {
        let pipe_origin = MockServer::start().await;
        let evil_origin = MockServer::start().await;
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 199) as u8).collect();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = pack_path(
            tmp.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let table = packed.meta.piece_table();
        assert_eq!(table.len(), 2);
        let rl = RateLimiter::new(0);

        // 1. Third-party 401 must NOT disable Pipe lease; Pipe-origin 401 MUST disable and mark expired.
        let boost_lease =
            WebSeedLease::for_api_url(&pipe_origin.uri(), "pbt_lease_boost_tok", "pipe_boost", 12)
                .unwrap();
        let boost_ws = WebSeedClient::with_lease(true, Some(boost_lease)).unwrap();
        Mock::given(method("GET"))
            .and(path("/thirdparty/weights.gguf"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&evil_origin)
            .await;
        let err = boost_ws
            .fetch_piece(
                &format!("{}/thirdparty/", evil_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("third-party WebSeed"));
        assert!(!boost_ws.is_lease_disabled());
        assert!(!boost_ws.is_lease_expired());

        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/expired/weights.gguf"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&pipe_origin)
            .await;
        let err = boost_ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/expired/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            BtError::WebSeed(ref m) if m.starts_with("lease_expired:")
        ));
        assert!(boost_ws.is_lease_disabled());
        assert!(boost_ws.is_lease_expired());
        let outcome = boost_ws.lease_outcome().unwrap();
        assert!(outcome.expired);
        assert!(!outcome.exhausted);

        // 2. Multi-piece 64 KiB run hitting 402 steps down to single-piece instead of disabling lease,
        //    so the remaining 32 KiB piece succeeds and records X-Pipe-Swarm-Remaining-Bytes = 0.
        let turbo_lease =
            WebSeedLease::for_api_url(&pipe_origin.uri(), "pbt_lease_turbo_tok", "paid_turbo", 32)
                .unwrap();
        let turbo_ws = WebSeedClient::with_lease(true, Some(turbo_lease)).unwrap();
        let p0 = payload[..32 * 1024].to_vec();
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/tail/weights.gguf"))
            .respond_with(move |req: &Request| {
                let range = req
                    .headers
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if range == "bytes=0-65535" {
                    ResponseTemplate::new(402)
                } else {
                    ResponseTemplate::new(206)
                        .insert_header(SWARM_REMAINING_BYTES_HEADER, "0")
                        .set_body_bytes(p0.clone())
                }
            })
            .mount(&pipe_origin)
            .await;

        let run_err = turbo_ws
            .fetch_piece_run_streaming(
                &format!("{}/v1/models/swarm/blobs/tail/", pipe_origin.uri()),
                &packed.meta,
                &table,
                &rl,
                |_idx, _bytes| async { true },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            run_err,
            BtError::WebSeed(ref m) if m.starts_with("lease_run_too_large:")
        ));
        assert!(turbo_ws.is_single_piece_only());
        assert!(
            !turbo_ws.is_lease_disabled(),
            "multi-piece 402 must step down to single piece before disabling lease"
        );

        let got = turbo_ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/tail/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got, &payload[..32 * 1024]);
        assert_eq!(turbo_ws.observed_lease_remaining_bytes(), Some(0));
        assert!(turbo_ws.is_lease_exhausted());
        assert!(turbo_ws.is_lease_disabled());
    }

    #[tokio::test]
    async fn webseed_partitions_non_contiguous_runs_captures_redirect_remaining_and_preserves_positive_tail_402(
    ) {
        let pipe_origin = MockServer::start().await;
        let cdn_origin = MockServer::start().await;
        let payload: Vec<u8> = (0..96 * 1024).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = pack_path(
            tmp.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let table = packed.meta.piece_table();
        assert_eq!(table.len(), 3);
        let rl = RateLimiter::new(0);

        // 1. Non-contiguous run [piece 0, piece 2] must issue separate Range GETs and deliver exact bytes.
        let served = payload.clone();
        Mock::given(method("GET"))
            .and(path("/files/weights.gguf"))
            .respond_with(move |req: &Request| {
                let range = req
                    .headers
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let rest = range.strip_prefix("bytes=").unwrap();
                let (s, e) = rest.split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                ResponseTemplate::new(206).set_body_bytes(served[start..=end].to_vec())
            })
            .mount(&cdn_origin)
            .await;

        let plain_ws = WebSeedClient::new(true).unwrap();
        let mut received = Vec::new();
        plain_ws
            .fetch_piece_run_streaming(
                &format!("{}/files/", cdn_origin.uri()),
                &packed.meta,
                &[table[0].clone(), table[2].clone()],
                &rl,
                |idx, bytes| {
                    received.push((idx, bytes));
                    async { true }
                },
            )
            .await
            .unwrap();
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].0, 0);
        assert_eq!(received[0].1, payload[..32 * 1024]);
        assert_eq!(received[1].0, 2);
        assert_eq!(received[1].1, payload[64 * 1024..]);

        // 2. 302 redirect from Pipe origin to CDN must record X-Pipe-Swarm-Remaining-Bytes from hop 0.
        let lease =
            WebSeedLease::for_api_url(&pipe_origin.uri(), "pbt_lease_redir_tok", "paid_turbo", 16)
                .unwrap();
        let ws = WebSeedClient::with_lease(true, Some(lease)).unwrap();
        let cdn_target = format!("{}/files/weights.gguf", cdn_origin.uri());
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/redir/weights.gguf"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", cdn_target)
                    .insert_header(SWARM_REMAINING_BYTES_HEADER, "123456"),
            )
            .mount(&pipe_origin)
            .await;
        let got = ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/redir/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got, payload[..32 * 1024]);
        assert_eq!(ws.observed_lease_remaining_bytes(), Some(123_456));
        assert!(!ws.is_lease_exhausted());

        // 3. Single-piece 402 carrying positive X-Pipe-Swarm-Remaining-Bytes must disable lease for
        //    this client WITHOUT overwriting observed remaining bytes to 0 or setting exhausted=true.
        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/blobs/tail402/weights.gguf"))
            .respond_with(
                ResponseTemplate::new(402).insert_header(SWARM_REMAINING_BYTES_HEADER, "10240"),
            )
            .mount(&pipe_origin)
            .await;
        let err = ws
            .fetch_piece(
                &format!("{}/v1/models/swarm/blobs/tail402/", pipe_origin.uri()),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, BtError::WebSeed(ref m) if m.starts_with("lease_exhausted:")));
        assert!(ws.is_lease_disabled());
        assert!(!ws.is_lease_exhausted());
        assert_eq!(ws.observed_lease_remaining_bytes(), Some(10_240));
        let outcome = ws.lease_outcome().unwrap();
        assert!(!outcome.exhausted);
        assert_eq!(outcome.remaining_bytes, Some(10_240));
    }

    #[tokio::test]
    async fn fetch_piece_splits_subranges_on_416_max_range_cap() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 31 + 11) % 251) as u8)
            .collect();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = crate::pack::pack_path(
            &tmp.path().join("weights.gguf"),
            &crate::pack::PackOptions {
                override_piece_length: Some(64 * 1024),
                ..Default::default()
            },
        )
        .unwrap();
        let table = packed.meta.piece_table();
        assert_eq!(table.len(), 1);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data = payload.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let range_hdr = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim())
                    })
                    .unwrap_or("");
                let (s, e) = range_hdr
                    .strip_prefix("bytes=")
                    .and_then(|r| r.split_once('-'))
                    .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)))
                    .unwrap();
                let len = e - s + 1;
                if len > 16 * 1024 {
                    let resp = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&data[s..=e]).await;
                }
                let _ = sock.shutdown().await;
            }
        });

        let ws = WebSeedClient::new(true).unwrap();
        let rl = RateLimiter::new(0);
        let got = ws
            .fetch_piece(
                &format!("http://127.0.0.1:{port}/blobs/"),
                &packed.meta,
                &table[0],
                &rl,
            )
            .await
            .unwrap();
        assert_eq!(got, payload);
        srv.abort();
    }

    #[tokio::test]
    async fn fetch_piece_run_learns_416_range_cap_and_rejects_mismatched_206_content_range() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..(96 * 1024))
            .map(|i| ((i * 17 + 5) % 251) as u8)
            .collect();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = crate::pack::pack_path(
            &tmp.path().join("weights.gguf"),
            &crate::pack::PackOptions {
                override_piece_length: Some(32 * 1024),
                ..Default::default()
            },
        )
        .unwrap();
        let table = packed.meta.piece_table();
        assert_eq!(table.len(), 3);

        // 1. Origin enforcing a 16 KiB max Range via HTTP 416 on a 3-piece (96 KiB) run.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data = payload.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let range_hdr = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim())
                    })
                    .unwrap_or("");
                let (s, e) = range_hdr
                    .strip_prefix("bytes=")
                    .and_then(|r| r.split_once('-'))
                    .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)))
                    .unwrap();
                let len = e - s + 1;
                if len > 16 * 1024 {
                    let resp = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: Bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&data[s..=e]).await;
                }
                let _ = sock.shutdown().await;
            }
        });

        let base_url = format!("http://127.0.0.1:{port}/blobs/");
        let ws = WebSeedClient::new(true).unwrap();
        let rl = RateLimiter::new(0);
        let mut received = Vec::new();
        ws.fetch_piece_run_streaming(&base_url, &packed.meta, &table, &rl, |idx, bytes| {
            received.push((idx, bytes));
            async { true }
        })
        .await
        .unwrap();
        assert_eq!(received.len(), 3);
        assert_eq!(received[0], (0, payload[0..32 * 1024].to_vec()));
        assert_eq!(received[1], (1, payload[32 * 1024..64 * 1024].to_vec()));
        assert_eq!(received[2], (2, payload[64 * 1024..96 * 1024].to_vec()));
        let learned = ws.learned_max_range_bytes(&base_url);
        assert!(
            learned.is_some_and(|cap| cap <= 16 * 1024),
            "expected learned_max_range_bytes <= 16 KiB, got {learned:?}"
        );
        srv.abort();

        // 2. Mismatched HTTP 206 Content-Range offset must be rejected immediately.
        let bad = MockServer::start().await;
        let wrong_slice = payload[0..32 * 1024].to_vec();
        Mock::given(method("GET"))
            .and(path("/bad/weights.gguf"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-range", format!("bytes 0-32767/{}", payload.len()))
                    .set_body_bytes(wrong_slice),
            )
            .mount(&bad)
            .await;
        let err = ws
            .fetch_piece(&format!("{}/bad/", bad.uri()), &packed.meta, &table[1], &rl)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("Content-Range"),
            "expected mismatched Content-Range error, got: {err}"
        );
    }

    #[tokio::test]
    async fn fetch_piece_run_bounds_clamped_206_stepdowns_and_evicts_past_64_origins() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..(16 * 32 * 1024))
            .map(|i| ((i * 13 + 7) % 251) as u8)
            .collect();
        std::fs::write(tmp.path().join("weights.gguf"), &payload).unwrap();
        let packed = crate::pack::pack_path(
            &tmp.path().join("weights.gguf"),
            &crate::pack::PackOptions {
                override_piece_length: Some(32 * 1024),
                ..Default::default()
            },
        )
        .unwrap();
        let table = packed.meta.piece_table();
        assert_eq!(table.len(), 16);

        // Pre-fill all 64 learned origin slots so the test server is origin #65.
        let ws = WebSeedClient::new(true).unwrap();
        for i in 0..70u16 {
            let u = Url::parse(&format!("http://127.0.0.1:{}/blobs/", 30_000 + i)).unwrap();
            ws.record_max_range_bytes(&u, 64 * 1024);
        }

        // Hostile WebSeed: always clamps any multi-piece (>32 KiB) Range by 1 byte (`end - 1`).
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let data = payload.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_srv.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let range_hdr = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim())
                    })
                    .unwrap_or("");
                let (s, e) = range_hdr
                    .strip_prefix("bytes=")
                    .and_then(|r| r.split_once('-'))
                    .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)))
                    .unwrap();
                let len = e - s + 1;
                if len > 32 * 1024 {
                    // Clamped by 1 byte on every multi-piece request
                    let clamped_end = e - 1;
                    let clamped_len = clamped_end - s + 1;
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{clamped_end}/{}\r\nContent-Length: {clamped_len}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&data[s..=clamped_end]).await;
                } else {
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&data[s..=e]).await;
                }
                let _ = sock.shutdown().await;
            }
        });

        let base_url = format!("http://127.0.0.1:{port}/blobs/");
        let rl = RateLimiter::new(0);
        let mut received = Vec::new();
        ws.fetch_piece_run_streaming(&base_url, &packed.meta, &table, &rl, |idx, bytes| {
            received.push((idx, bytes));
            async { true }
        })
        .await
        .unwrap();
        assert_eq!(received.len(), 16);
        // Must shrink exponentially (4 halvings from 512 KiB -> 32 KiB) + 16 single-piece fetches,
        // never O(N) clamped round-trips or an infinite loop past 64 origins.
        let total_hits = hits.load(Ordering::Relaxed);
        assert!(
            total_hits <= 22,
            "expected exponential stepdown (<= 22 requests), got {total_hits}"
        );
        assert!(
            ws.learned_max_range_bytes(&base_url).is_some(),
            "65th+ origin must be recorded via FIFO eviction"
        );
        srv.abort();
    }
}
