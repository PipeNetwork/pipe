//! HTTP/2 (`h2c` / TLS) 1-to-N server-streaming gRPC fan-out hub.
//!
//! Maintains at most ONE upstream gRPC subscription per unique `(route_id, grpc_path, filter_hash)`
//! feed key and fans complete length-prefixed gRPC frames out locally to N downstream HTTP/2
//! subscribers with bounded per-subscriber queues and automatic upstream teardown when the last
//! subscriber disconnects.

use crate::envelope::{
    sign_node_origin_request, sign_node_origin_request_pq, HDR_NODE_PQ_PUBKEY, HDR_NODE_PQ_SIG,
    HDR_NODE_PUBKEY, HDR_NODE_SIG, HDR_NODE_TS,
};
use crate::error::{EdgeError, Result};
use crate::policy::EdgeOriginRoute;
use bytes::{Buf, Bytes, BytesMut};
use ed25519_dalek::SigningKey;
use http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex, OnceLock,
};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch, Semaphore};

pub const MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_ACTIVE_FEEDS: usize = 128;
/// Maximum active gRPC feeds anonymous (non-gateway) clients may create so direct floods cannot
/// exhaust the node's fan-out feed table against authenticated Pipe gateways.
const MAX_ACTIVE_FEEDS_ANONYMOUS: usize = 64;
const MAX_FEEDS_PER_IP: usize = 8;
const MAX_SUBSCRIBERS_PER_IP: usize = 16;
const MAX_SUBSCRIBERS_PER_FEED: usize = 512;

/// Per-address stream quota. Anonymous clients get the default; an authenticated Pipe gateway,
/// which carries every customer behind it on one address, gets [`SubscriberLimits::GATEWAY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriberLimits {
    pub max_subscribers: usize,
    pub max_feeds: usize,
    pub is_gateway: bool,
}

impl SubscriberLimits {
    pub const GATEWAY: Self = Self {
        max_subscribers: 256,
        max_feeds: 64,
        is_gateway: true,
    };
}

impl Default for SubscriberLimits {
    fn default() -> Self {
        Self {
            max_subscribers: MAX_SUBSCRIBERS_PER_IP,
            max_feeds: MAX_FEEDS_PER_IP,
            is_gateway: false,
        }
    }
}
const FEED_CHANNEL_CAPACITY: usize = 8192;
const DETACH_SLAB_MIN_CAPACITY: usize = 256 * 1024;
const STREAM_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_CONSECUTIVE_EMPTY_UPSTREAM_FAILS: u32 = 5;

fn canonical_exact_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn normalize_subscriber_ip(ip: IpAddr, is_gateway: bool) -> IpAddr {
    let exact = canonical_exact_ip(ip);
    if is_gateway {
        return exact;
    }
    match exact {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
        other => other,
    }
}

/// Supported wire encodings for streaming gRPC frames (`identity` or bounded `zstd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrpcStreamEncoding {
    Identity,
    Zstd,
}

/// Strictly parse `grpc-encoding` response headers for streaming feeds, failing closed on
/// multi-header smuggling or unsupported encodings (`gzip`, `deflate`, etc.).
pub fn parse_stream_grpc_encoding(headers: &HeaderMap) -> Result<GrpcStreamEncoding> {
    let mut resolved: Option<GrpcStreamEncoding> = None;
    for val in headers.get_all("grpc-encoding") {
        let raw = val
            .to_str()
            .map_err(|_| EdgeError::Upstream("non-UTF-8 grpc-encoding header".into()))?
            .trim();
        let enc = if raw.is_empty() || raw.eq_ignore_ascii_case("identity") {
            GrpcStreamEncoding::Identity
        } else if raw.eq_ignore_ascii_case("zstd") {
            GrpcStreamEncoding::Zstd
        } else {
            return Err(EdgeError::Upstream(format!(
                "unsupported grpc-encoding '{raw}' (only identity or zstd permitted)"
            )));
        };
        if let Some(prev) = resolved {
            if prev != enc {
                return Err(EdgeError::Upstream(
                    "conflicting multi-value grpc-encoding headers rejected".into(),
                ));
            }
        }
        resolved = Some(enc);
    }
    Ok(resolved.unwrap_or(GrpcStreamEncoding::Identity))
}

/// Parse all complete 5-byte length-prefixed gRPC frames (`[compressed:1][len:4][payload:len]`)
/// from `buf`, decompressing bounded `zstd` frames (capped at [`MAX_GRPC_FRAME_BYTES`] against
/// zip-bomb DoS) using a caller-owned reusable [`zstd::bulk::Decompressor`] into a single-alloc
/// canonical uncompressed 5-byte gRPC frame (`raw`) while preserving the already-validated
/// original upstream `zstd` frame (`upstream_zstd`) for zero-recompression passthrough!
pub fn drain_grpc_shared_frames_with_decompressor<F>(
    buf: &mut BytesMut,
    encoding: GrpcStreamEncoding,
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
    mut on_frame: F,
) -> Result<()>
where
    F: FnMut(Arc<GrpcSharedFrame>),
{
    let mut split_large = false;
    loop {
        if buf.len() < 5 {
            break;
        }
        let compressed = buf[0];
        if compressed > 1 {
            return Err(EdgeError::Upstream(format!(
                "invalid gRPC frame compression flag {compressed}"
            )));
        }
        if compressed == 1 && encoding != GrpcStreamEncoding::Zstd {
            return Err(EdgeError::Upstream(
                "unsupported compressed gRPC frame flag 1 (only identity encoding permitted)"
                    .into(),
            ));
        }
        let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if msg_len > MAX_GRPC_FRAME_BYTES {
            return Err(EdgeError::Upstream(format!(
                "gRPC frame length {msg_len} exceeds {MAX_GRPC_FRAME_BYTES} byte cap"
            )));
        }
        let total = 5 + msg_len;
        if buf.len() < total {
            break;
        }
        let shared = if compressed == 1 {
            let upstream_zstd = if total > DETACH_SLAB_MIN_CAPACITY {
                split_large = true;
                buf.split_to(total).freeze()
            } else if buf.capacity() <= DETACH_SLAB_MIN_CAPACITY {
                buf.split_to(total).freeze()
            } else {
                let detached = Bytes::copy_from_slice(&buf[..total]);
                buf.advance(total);
                detached
            };
            let dec = match decompressor.as_mut() {
                Some(d) => d,
                None => {
                    let created = zstd::bulk::Decompressor::new().map_err(|e| {
                        EdgeError::Upstream(format!("init zstd decompressor failed: {e}"))
                    })?;
                    decompressor.insert(created)
                }
            };
            let src = &upstream_zstd[5..];
            let raw = match zstd::bulk::Decompressor::upper_bound(src) {
                Some(exact) => {
                    if exact > MAX_GRPC_FRAME_BYTES {
                        return Err(EdgeError::Upstream(format!(
                            "declared zstd gRPC frame {exact} exceeds {MAX_GRPC_FRAME_BYTES} byte cap"
                        )));
                    }
                    let mut raw_vec = vec![0u8; 5 + exact];
                    let written =
                        dec.decompress_to_buffer(src, &mut raw_vec[5..])
                            .map_err(|e| {
                                EdgeError::Upstream(format!(
                                    "zstd gRPC frame decompress failed: {e}"
                                ))
                            })?;
                    if written > MAX_GRPC_FRAME_BYTES {
                        return Err(EdgeError::Upstream(format!(
                            "decompressed zstd gRPC frame {written} exceeds {MAX_GRPC_FRAME_BYTES} byte cap"
                        )));
                    }
                    raw_vec[0] = 0;
                    raw_vec[1..5].copy_from_slice(&(written as u32).to_be_bytes());
                    raw_vec.truncate(5 + written);
                    Bytes::from(raw_vec)
                }
                None => {
                    let decompressed = dec.decompress(src, MAX_GRPC_FRAME_BYTES).map_err(|e| {
                        EdgeError::Upstream(format!("zstd gRPC frame decompress failed: {e}"))
                    })?;
                    if decompressed.len() > MAX_GRPC_FRAME_BYTES {
                        return Err(EdgeError::Upstream(format!(
                            "decompressed zstd gRPC frame {} exceeds {MAX_GRPC_FRAME_BYTES} byte cap",
                            decompressed.len()
                        )));
                    }
                    encode_grpc_frame(&decompressed)
                }
            };
            Arc::new(GrpcSharedFrame::new(raw, Some(upstream_zstd)))
        } else {
            let raw = if total > DETACH_SLAB_MIN_CAPACITY {
                split_large = true;
                buf.split_to(total).freeze()
            } else if buf.capacity() <= DETACH_SLAB_MIN_CAPACITY {
                buf.split_to(total).freeze()
            } else {
                let detached = Bytes::copy_from_slice(&buf[..total]);
                buf.advance(total);
                detached
            };
            Arc::new(GrpcSharedFrame::new(raw, None))
        };
        on_frame(shared);
    }
    if buf.is_empty() {
        if split_large || buf.capacity() > DETACH_SLAB_MIN_CAPACITY {
            *buf = BytesMut::new();
        }
    } else if split_large && buf.len() <= DETACH_SLAB_MIN_CAPACITY {
        let mut fresh = BytesMut::with_capacity(buf.len());
        fresh.extend_from_slice(&buf[..]);
        *buf = fresh;
    }
    Ok(())
}

/// Parse all complete 5-byte length-prefixed gRPC frames (`[compressed:1][len:4][payload:len]`)
/// from `buf`, decompressing bounded `zstd` frames (capped at [`MAX_GRPC_FRAME_BYTES`] against
/// zip-bomb DoS) using a caller-owned reusable [`zstd::bulk::Decompressor`] (avoiding per-frame
/// ~256 KiB `ZSTD_DCtx` allocation/free), into canonical uncompressed 5-byte gRPC frames
/// (`compressed == 0`), and invoking `on_frame` for each complete frame.
pub fn drain_grpc_frames_each_with_decompressor<F>(
    buf: &mut BytesMut,
    encoding: GrpcStreamEncoding,
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
    mut on_frame: F,
) -> Result<()>
where
    F: FnMut(Bytes),
{
    drain_grpc_shared_frames_with_decompressor(buf, encoding, decompressor, |shared| {
        on_frame(shared.raw.clone());
    })
}

/// Parse all complete 5-byte length-prefixed gRPC frames (`[compressed:1][len:4][payload:len]`)
/// from `buf`, decompressing bounded `zstd` frames (capped at [`MAX_GRPC_FRAME_BYTES`] against
/// zip-bomb DoS) into canonical uncompressed 5-byte gRPC frames (`compressed == 0`), and invoking
/// `on_frame` for each complete frame.
pub fn drain_grpc_frames_each_encoded<F>(
    buf: &mut BytesMut,
    encoding: GrpcStreamEncoding,
    on_frame: F,
) -> Result<()>
where
    F: FnMut(Bytes),
{
    let mut dec = None;
    drain_grpc_frames_each_with_decompressor(buf, encoding, &mut dec, on_frame)
}

/// Parse all complete 5-byte length-prefixed gRPC frames (`[compressed:1][len:4][payload:len]`)
/// from `buf`, invoking `on_frame` for each complete frame without intermediate `Vec` allocation
/// and leaving any trailing partial frame in `buf`.
pub fn drain_grpc_frames_each<F>(buf: &mut BytesMut, on_frame: F) -> Result<()>
where
    F: FnMut(Bytes),
{
    drain_grpc_frames_each_encoded(buf, GrpcStreamEncoding::Identity, on_frame)
}

/// Parse all complete 5-byte length-prefixed gRPC frames (`[compressed:1][len:4][payload:len]`)
/// from `buf`, leaving any trailing partial frame in `buf`.
pub fn drain_grpc_frames(buf: &mut BytesMut) -> Result<Vec<Bytes>> {
    let mut frames = Vec::new();
    drain_grpc_frames_each(buf, |frame| frames.push(frame))?;
    Ok(frames)
}

/// Resolve an `h2c` upstream `(host, port)` and connect strictly to a validated IP address,
/// preventing DNS-rebinding SSRF to private/loopback/metadata addresses when `!allow_loopback`.
async fn connect_validated_h2c_tcp(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<TcpStream> {
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let resolved: Vec<std::net::SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host_unbracketed, port)),
    )
    .await
    .map_err(|_| EdgeError::Upstream("upstream h2c DNS timeout".into()))?
    .map_err(|e| EdgeError::Upstream(format!("upstream h2c DNS lookup failed: {e}")))?
    .collect();

    if resolved.is_empty() {
        return Err(EdgeError::Upstream(
            "upstream h2c DNS returned no addresses".into(),
        ));
    }

    let mut targets: Vec<std::net::SocketAddr> = Vec::with_capacity(resolved.len());
    for addr in resolved {
        let ip = addr.ip();
        if pipe_bittorrent::webseed::is_non_public_ip(ip) {
            if allow_loopback && ip.is_loopback() {
                targets.push(addr);
            } else {
                return Err(EdgeError::Rejected(format!(
                    "refusing upstream h2c connection to non-public resolved IP {ip}"
                )));
            }
        } else {
            targets.push(addr);
        }
    }
    if targets.is_empty() {
        return Err(EdgeError::Rejected(
            "no permissible upstream h2c IP resolved".into(),
        ));
    }
    // Try each validated resolved IP in order (bounded by a 10s total connect budget and 4s per
    // address) so dual-stack / multi-A origins fail over cleanly from unreachable AAAA/A records.
    let total_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut last_err = None;
    for sock_addr in targets.into_iter().take(8) {
        let Some(rem) = total_deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        let attempt_timeout = rem.min(Duration::from_secs(4));
        match tokio::time::timeout(attempt_timeout, TcpStream::connect(sock_addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = Some(EdgeError::Upstream(format!(
                    "upstream h2c connect failed: {e}"
                )))
            }
            Err(_) => last_err = Some(EdgeError::Upstream("upstream h2c connect timeout".into())),
        }
    }
    Err(last_err.unwrap_or_else(|| EdgeError::Upstream("upstream h2c connect timeout".into())))
}

const MAX_STREAM_BUFFER_BYTES: usize = MAX_GRPC_FRAME_BYTES + 5 + 1024 * 1024;

/// Encode a raw protobuf payload into a single uncompressed gRPC length-prefixed frame.
pub fn encode_grpc_frame(payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + payload.len());
    out.extend_from_slice(&[0u8]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.freeze()
}

/// Encode a raw protobuf payload into a zstd-compressed (or uncompressed when `want_zstd == false`
/// or payload is tiny) 5-byte length-prefixed gRPC frame using a thread-local reusable
/// [`zstd::bulk::Compressor`] and scratch buffer (zero per-frame `ZSTD_CCtx` or `Vec` allocs).
pub fn encode_grpc_frame_maybe_zstd(payload: &[u8], want_zstd: bool) -> Result<Bytes> {
    if want_zstd && payload.len() >= 64 {
        thread_local! {
            static TLS_ZSTD: std::cell::RefCell<(Option<zstd::bulk::Compressor<'static>>, Vec<u8>)> =
                const { std::cell::RefCell::new((None, Vec::new())) };
        }
        let maybe_frame = TLS_ZSTD.with(|cell| -> Result<Option<Bytes>> {
            let mut slot = cell.borrow_mut();
            let (ref mut comp_opt, ref mut comp_buf) = *slot;
            let comp = match comp_opt.as_mut() {
                Some(c) => c,
                None => {
                    let c = zstd::bulk::Compressor::new(1).map_err(|e| {
                        EdgeError::Upstream(format!("init zstd compressor failed: {e}"))
                    })?;
                    comp_opt.insert(c)
                }
            };
            let bound = payload
                .len()
                .saturating_add(payload.len() >> 6)
                .saturating_add(256);
            comp_buf.clear();
            if comp_buf.capacity() < bound {
                comp_buf.reserve(bound - comp_buf.len());
            }
            let written = comp.compress_to_buffer(payload, comp_buf).map_err(|e| {
                EdgeError::Upstream(format!("zstd gRPC frame compress failed: {e}"))
            })?;
            let result = if written < payload.len() {
                let mut out = BytesMut::with_capacity(5 + written);
                out.extend_from_slice(&[1u8]);
                out.extend_from_slice(&(written as u32).to_be_bytes());
                out.extend_from_slice(&comp_buf[..written]);
                Some(out.freeze())
            } else {
                None
            };
            if comp_buf.capacity() > 256 * 1024 {
                *comp_buf = Vec::new();
            }
            Ok(result)
        })?;
        if let Some(frame) = maybe_frame {
            return Ok(frame);
        }
    }
    Ok(encode_grpc_frame(payload))
}

/// Live telemetry for the gRPC streaming fan-out hub.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrpcFanoutStats {
    pub active_feeds: usize,
    pub active_subscribers: usize,
    pub upstream_connections: u64,
    pub frames_fanned_out: u64,
}

/// Shared single-hop gRPC fan-out frame carrying the canonical uncompressed 5-byte gRPC frame,
/// the already-validated original upstream `zstd` frame (for zero-recompression passthrough on
/// shared feeds), and a lazy `OnceLock` cache of StreamRouter parsed metadata.
pub struct GrpcSharedFrame {
    pub raw: Bytes,
    pub upstream_zstd: Option<Bytes>,
    pub(crate) stream_prepared: OnceLock<Option<crate::stream_router::PreparedStreamMessage>>,
}

impl std::fmt::Debug for GrpcSharedFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcSharedFrame")
            .field("raw_len", &self.raw.len())
            .field("has_upstream_zstd", &self.upstream_zstd.is_some())
            .finish()
    }
}

impl GrpcSharedFrame {
    pub fn new(raw: Bytes, upstream_zstd: Option<Bytes>) -> Self {
        Self {
            raw,
            upstream_zstd,
            stream_prepared: OnceLock::new(),
        }
    }
}

/// Event fanned out from an upstream streaming gRPC pump to local downstream subscribers.
#[derive(Clone, Debug)]
pub enum GrpcFeedEvent {
    Frame(Arc<GrpcSharedFrame>),
    Closed { grpc_status: u8, message: String },
}

type PolicyRouteChecker = Arc<dyn Fn(&str, &str, &str) -> bool + Send + Sync>;

struct FeedSlot {
    id: u64,
    route_id: String,
    upstream_url: String,
    grpc_path: String,
    created_by_anonymous: bool,
    tx: broadcast::Sender<GrpcFeedEvent>,
    subscribers: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

/// Check that every `grpc-encoding` header present (if any) is strictly `identity`.
pub(crate) fn headers_have_only_identity_grpc_encoding(headers: &HeaderMap) -> bool {
    headers.get_all("grpc-encoding").iter().all(|v| {
        v.to_str()
            .ok()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("identity"))
    })
}

/// Owned per-IP gRPC stream quota guard that can be detached from [`GrpcFeedSubscription`] and
/// bound to the downstream HTTP/2 response stream lifetime so an attacker cannot release their
/// per-IP quota while unread buffered frames remain pinned in memory.
pub struct GrpcSubscriberIpGuard {
    hub: Arc<GrpcFanoutHub>,
    feed_key: String,
    subscriber_ip: Option<IpAddr>,
}

impl Drop for GrpcSubscriberIpGuard {
    fn drop(&mut self) {
        if let Some(ip) = self.subscriber_ip.take() {
            self.hub.release_ip_slot(ip, &self.feed_key);
        }
    }
}

/// Subscription handle automatically tearing down the upstream gRPC stream when the last
/// downstream subscriber drops.
pub struct GrpcFeedSubscription {
    pub rx: broadcast::Receiver<GrpcFeedEvent>,
    hub: Arc<GrpcFanoutHub>,
    feed_key: String,
    feed_id: u64,
    subscriber_ip: Option<IpAddr>,
    subscribers: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

impl GrpcFeedSubscription {
    /// Detach the per-IP subscription quota guard from this upstream subscription so the caller
    /// can tie it to the downstream HTTP/2 stream / unread-frame receiver lifetime.
    pub fn take_ip_guard(&mut self) -> GrpcSubscriberIpGuard {
        GrpcSubscriberIpGuard {
            hub: self.hub.clone(),
            feed_key: self.feed_key.clone(),
            subscriber_ip: self.subscriber_ip.take(),
        }
    }
}

impl Drop for GrpcFeedSubscription {
    fn drop(&mut self) {
        if let Some(ip) = self.subscriber_ip.take() {
            self.hub.release_ip_slot(ip, &self.feed_key);
        }
        // Hold `self.hub.feeds` across decrement + stop_tx + removal so a concurrent `subscribe()`
        // can NEVER attach a new subscriber to a slot whose pump has already been signalled to stop.
        let mut map = self.hub.feeds.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.subscribers.fetch_sub(1, Ordering::AcqRel);
        self.hub.total_subscribers.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let _ = self.stop_tx.send(true);
            if let Some(cur) = map.get(&self.feed_key) {
                if cur.id == self.feed_id && self.subscribers.load(Ordering::Acquire) == 0 {
                    map.remove(&self.feed_key);
                }
            }
        }
    }
}

pub struct GrpcFanoutHub {
    feeds: Mutex<HashMap<String, Arc<FeedSlot>>>,
    /// Per-normalized-IP active feed subscription counts (non-loopback peers only).
    per_ip_feeds: Mutex<HashMap<IpAddr, HashMap<String, usize>>>,
    /// Global permit held across the ENTIRE lifetime of every spawned `run_upstream_pump` task
    /// (including DNS/TCP/TLS/H2 dialing) so immediate subscribe+disconnect churn cannot spawn
    /// unbounded orphaned upstream connection attempts.
    active_pumps_sem: Arc<Semaphore>,
    policy_check: Mutex<PolicyRouteChecker>,
    next_feed_id: AtomicU64,
    total_subscribers: AtomicUsize,
    upstream_connections: AtomicU64,
    frames_fanned_out: AtomicU64,
    unary_pool: UnaryH2Pool,
    node_key: Arc<SigningKey>,
    allow_loopback: bool,
}

impl GrpcFanoutHub {
    pub fn new(node_key: Arc<SigningKey>, allow_loopback: bool) -> Result<Arc<Self>> {
        pipe_pq::tls::install_default();
        Ok(Arc::new(Self {
            feeds: Mutex::new(HashMap::new()),
            per_ip_feeds: Mutex::new(HashMap::new()),
            active_pumps_sem: Arc::new(Semaphore::new(MAX_ACTIVE_FEEDS)),
            policy_check: Mutex::new(Arc::new(|_, _, _| true)),
            next_feed_id: AtomicU64::new(1),
            total_subscribers: AtomicUsize::new(0),
            upstream_connections: AtomicU64::new(0),
            frames_fanned_out: AtomicU64::new(0),
            unary_pool: UnaryH2Pool::default(),
            node_key,
            allow_loopback,
        }))
    }

    /// Install a live policy-route validator (`(route_id, upstream_url, grpc_path) -> bool`)
    /// checked both periodically inside pumps and immediately when [`revoke_unauthorized_feeds`]
    /// is called.
    pub fn set_policy_checker(&self, checker: PolicyRouteChecker) {
        *self.policy_check.lock().unwrap_or_else(|e| e.into_inner()) = checker;
    }

    fn is_route_authorized(&self, route_id: &str, upstream_url: &str, grpc_path: &str) -> bool {
        let chk = Arc::clone(&self.policy_check.lock().unwrap_or_else(|e| e.into_inner()));
        chk(route_id, upstream_url, grpc_path)
    }

    /// Terminate any active upstream streaming feed whose `(route_id, upstream_url, grpc_path)` is
    /// no longer permitted by the current unexpired signed edge policy.
    pub fn revoke_unauthorized_feeds(&self) {
        let chk = Arc::clone(&self.policy_check.lock().unwrap_or_else(|e| e.into_inner()));
        let mut map = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
        let mut to_remove = Vec::new();
        for (k, slot) in map.iter() {
            if !chk(&slot.route_id, &slot.upstream_url, &slot.grpc_path) {
                let _ = slot.tx.send(GrpcFeedEvent::Closed {
                    grpc_status: 7,
                    message: "edge policy expired or route revoked".into(),
                });
                let _ = slot.stop_tx.send(true);
                to_remove.push(k.clone());
            }
        }
        for k in to_remove {
            map.remove(&k);
        }
    }

    pub fn has_active_feed(&self, feed_key: &str) -> bool {
        self.feeds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(feed_key)
    }

    fn reserve_ip_slot(
        &self,
        peer_ip: IpAddr,
        feed_key: &str,
        limits: SubscriberLimits,
    ) -> Result<Option<IpAddr>> {
        if peer_ip.is_loopback() {
            return Ok(None);
        }
        let norm = normalize_subscriber_ip(peer_ip, limits.is_gateway);
        let mut per_ip = self.per_ip_feeds.lock().unwrap_or_else(|e| e.into_inner());
        let ip_feeds = per_ip.entry(norm).or_default();
        let total_for_ip: usize = ip_feeds.values().copied().sum();
        if total_for_ip >= limits.max_subscribers {
            return Err(EdgeError::Rejected(
                "maximum active gRPC stream subscriptions reached for this client IP".into(),
            ));
        }
        if !ip_feeds.contains_key(feed_key) && ip_feeds.len() >= limits.max_feeds {
            return Err(EdgeError::Rejected(
                "maximum distinct gRPC stream feeds reached for this client IP".into(),
            ));
        }
        *ip_feeds.entry(feed_key.to_owned()).or_insert(0) += 1;
        Ok(Some(norm))
    }

    fn release_ip_slot(&self, ip: IpAddr, feed_key: &str) {
        let mut per_ip = self.per_ip_feeds.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ip_feeds) = per_ip.get_mut(&ip) {
            if let Some(cnt) = ip_feeds.get_mut(feed_key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    ip_feeds.remove(feed_key);
                }
            }
            if ip_feeds.is_empty() {
                per_ip.remove(&ip);
            }
        }
    }

    /// Reserve a per-IP subscriber quota guard independently of [`Self::subscribe_with_limits`]
    /// (used by [`crate::stream_router::StreamRouterState`] when sharing a single parsed upstream
    /// subscription across many local subscribers while still enforcing per-IP admission limits).
    pub fn reserve_ip_guard(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        feed_key: &str,
        limits: SubscriberLimits,
    ) -> Result<GrpcSubscriberIpGuard> {
        let subscriber_ip = self.reserve_ip_slot(peer_ip, feed_key, limits)?;
        Ok(GrpcSubscriberIpGuard {
            hub: self.clone(),
            feed_key: feed_key.to_owned(),
            subscriber_ip,
        })
    }

    pub fn record_fanned_out(&self, count: u64) {
        if count > 0 {
            self.frames_fanned_out.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> GrpcFanoutStats {
        let active_feeds = self.feeds.lock().unwrap_or_else(|e| e.into_inner()).len();
        GrpcFanoutStats {
            active_feeds,
            active_subscribers: self.total_subscribers.load(Ordering::Relaxed),
            upstream_connections: self.upstream_connections.load(Ordering::Relaxed),
            frames_fanned_out: self.frames_fanned_out.load(Ordering::Relaxed),
        }
    }

    /// Signal every active upstream gRPC streaming pump to stop immediately and clear this
    /// server's pooled unary HTTP/2 upstream connections.
    pub fn shutdown(&self) {
        let mut map = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
        for (_, slot) in map.drain() {
            let _ = slot.stop_tx.send(true);
        }
        drop(map);
        self.unary_pool.clear();
    }

    /// Execute a pooled upstream unary gRPC call scoped to this server's HTTP/2 pool, invoking
    /// `budget_check(n, is_precheck)` to pre-check declared response/frame sizes (`is_precheck = true`)
    /// and incrementally reserve received chunk bytes (`is_precheck = false`) so concurrent unary
    /// fills stay bounded by the node's origin-fill memory budget.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_unary<F>(
        &self,
        route: &EdgeOriginRoute,
        grpc_path: &str,
        request_body: Bytes,
        cache_key: &str,
        max_entry_bytes: usize,
        budget_check: F,
    ) -> Result<(u16, HeaderMap, Bytes)>
    where
        F: FnMut(usize, bool) -> bool,
    {
        call_upstream_grpc_unary_with_pool(
            Some(&self.unary_pool),
            route,
            grpc_path,
            request_body,
            &self.node_key,
            cache_key,
            self.allow_loopback,
            max_entry_bytes,
            budget_check,
        )
        .await
    }

    /// Subscribe to a streaming gRPC feed, sharing a single upstream connection across all callers
    /// that request the exact same `(route, grpc_path, subscribe_frame)`.
    pub fn subscribe(
        self: &Arc<Self>,
        feed_key: String,
        route: EdgeOriginRoute,
        grpc_path: String,
        subscribe_frame: Bytes,
        peer_ip: IpAddr,
    ) -> Result<GrpcFeedSubscription> {
        self.subscribe_with_limits(
            feed_key,
            route,
            grpc_path,
            subscribe_frame,
            peer_ip,
            SubscriberLimits::default(),
        )
    }

    /// [`Self::subscribe`] with an explicit per-address quota.
    pub fn subscribe_with_limits(
        self: &Arc<Self>,
        feed_key: String,
        route: EdgeOriginRoute,
        grpc_path: String,
        subscribe_frame: Bytes,
        peer_ip: IpAddr,
        limits: SubscriberLimits,
    ) -> Result<GrpcFeedSubscription> {
        let mut map = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&feed_key).cloned() {
            if !*existing.stop_tx.borrow() {
                if existing.subscribers.load(Ordering::Acquire) >= MAX_SUBSCRIBERS_PER_FEED {
                    return Err(EdgeError::Rejected(
                        "maximum subscribers reached for gRPC feed".into(),
                    ));
                }
                let subscriber_ip = self.reserve_ip_slot(peer_ip, &feed_key, limits)?;
                existing.subscribers.fetch_add(1, Ordering::AcqRel);
                self.total_subscribers.fetch_add(1, Ordering::AcqRel);
                return Ok(GrpcFeedSubscription {
                    rx: existing.tx.subscribe(),
                    hub: self.clone(),
                    feed_key,
                    feed_id: existing.id,
                    subscriber_ip,
                    subscribers: existing.subscribers.clone(),
                    stop_tx: existing.stop_tx.clone(),
                });
            }
            map.remove(&feed_key);
        }

        let is_anonymous_creator = !limits.is_gateway && !peer_ip.is_loopback();
        if map.len() >= MAX_ACTIVE_FEEDS {
            return Err(EdgeError::Rejected(
                "maximum active gRPC fan-out feeds reached on this edge node".into(),
            ));
        }
        if is_anonymous_creator {
            let anon_feeds = map.values().filter(|s| s.created_by_anonymous).count();
            if anon_feeds >= MAX_ACTIVE_FEEDS_ANONYMOUS {
                return Err(EdgeError::Rejected(
                    "maximum anonymous gRPC fan-out feeds reached on this edge node".into(),
                ));
            }
        }
        let Ok(pump_permit) = self.active_pumps_sem.clone().try_acquire_owned() else {
            return Err(EdgeError::Rejected(
                "maximum active gRPC upstream pumps reached on this edge node".into(),
            ));
        };
        let subscriber_ip = self.reserve_ip_slot(peer_ip, &feed_key, limits)?;

        let feed_id = self.next_feed_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = broadcast::channel(FEED_CHANNEL_CAPACITY);
        let (stop_tx, stop_rx) = watch::channel(false);
        let subscribers = Arc::new(AtomicUsize::new(1));
        let slot = Arc::new(FeedSlot {
            id: feed_id,
            route_id: route.route_id.clone(),
            upstream_url: route.upstream_url.clone(),
            grpc_path: grpc_path.clone(),
            created_by_anonymous: is_anonymous_creator,
            tx: tx.clone(),
            subscribers: subscribers.clone(),
            stop_tx: stop_tx.clone(),
        });
        map.insert(feed_key.clone(), slot);
        self.total_subscribers.fetch_add(1, Ordering::AcqRel);
        drop(map);

        let hub_bg = self.clone();
        let key_bg = feed_key.clone();
        tokio::spawn(async move {
            let _pump_permit = pump_permit;
            hub_bg
                .run_upstream_pump(
                    key_bg,
                    feed_id,
                    route,
                    grpc_path,
                    subscribe_frame,
                    tx,
                    stop_rx,
                )
                .await;
        });

        Ok(GrpcFeedSubscription {
            rx,
            hub: self.clone(),
            feed_key,
            feed_id,
            subscriber_ip,
            subscribers,
            stop_tx,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_upstream_pump(
        self: Arc<Self>,
        feed_key: String,
        feed_id: u64,
        route: EdgeOriginRoute,
        grpc_path: String,
        subscribe_frame: Bytes,
        tx: broadcast::Sender<GrpcFeedEvent>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let mut backoff = Duration::from_millis(200);
        let mut consecutive_empty_fails = 0u32;
        let mut terminal_close: Option<(u8, String)> = None;
        loop {
            if *stop_rx.borrow() {
                break;
            }
            if !self.is_route_authorized(&route.route_id, &route.upstream_url, &grpc_path) {
                terminal_close = Some((7, "edge policy expired or route revoked".into()));
                break;
            }
            self.upstream_connections.fetch_add(1, Ordering::Relaxed);
            // Select on `stop_rx.changed()` across the ENTIRE `pump_once` call (including DNS,
            // TCP, TLS, H2 handshake, and `send_request`) so immediate client disconnects abort
            // upstream dials immediately instead of leaking for up to 50s.
            let mut stop_rx_inner = stop_rx.clone();
            let res = tokio::select! {
                _ = stop_rx.changed() => break,
                r = self.pump_once(
                    &feed_key,
                    &route,
                    &grpc_path,
                    subscribe_frame.clone(),
                    &tx,
                    &mut stop_rx_inner,
                ) => r,
            };
            if *stop_rx.borrow() {
                break;
            }
            match res {
                Ok(_frames_sent) => {
                    // Clean EOF from upstream stream: notify subscribers with grpc-status: 0
                    terminal_close = Some((0, String::new()));
                    break;
                }
                Err((EdgeError::Rejected(msg), code_opt, _)) => {
                    // Permanent 4xx/SSRF/gRPC permission/invalid-argument error: do NOT retry.
                    // Preserve exact non-retryable upstream gRPC status codes (e.g. 3 INVALID_ARGUMENT,
                    // 5 NOT_FOUND) so client-induced errors never masquerade as 7 PERMISSION_DENIED.
                    terminal_close = Some((code_opt.unwrap_or(7), msg));
                    break;
                }
                Err((err, _, frames_sent)) => {
                    if frames_sent > 0 {
                        consecutive_empty_fails = 0;
                        backoff = Duration::from_millis(200);
                    } else {
                        consecutive_empty_fails = consecutive_empty_fails.saturating_add(1);
                        if consecutive_empty_fails >= MAX_CONSECUTIVE_EMPTY_UPSTREAM_FAILS {
                            terminal_close = Some((14, err.to_string()));
                            break;
                        }
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = stop_rx.changed() => break,
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
            }
        }
        {
            let mut map = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = map.get(&feed_key) {
                if cur.id == feed_id {
                    let _ = cur.stop_tx.send(true);
                    map.remove(&feed_key);
                }
            }
        }
        if let Some((grpc_status, message)) = terminal_close {
            let _ = tx.send(GrpcFeedEvent::Closed {
                grpc_status,
                message,
            });
        }
    }

    async fn pump_once(
        &self,
        feed_key: &str,
        route: &EdgeOriginRoute,
        grpc_path: &str,
        subscribe_frame: Bytes,
        tx: &broadcast::Sender<GrpcFeedEvent>,
        stop_rx: &mut watch::Receiver<bool>,
    ) -> std::result::Result<u64, (EdgeError, Option<u8>, u64)> {
        let mut frames_sent = 0u64;
        let parsed = crate::policy::validate_route_origin(&route.upstream_url, self.allow_loopback)
            .map_err(|e| (e, None, frames_sent))?;
        let ts_unix = chrono::Utc::now().timestamp();
        let (node_pk, node_ts, node_sig) =
            sign_node_origin_request(&self.node_key, ts_unix, &route.route_id, feed_key);
        let key_bg = self.node_key.clone();
        let route_id_bg = route.route_id.clone();
        let feed_key_bg = feed_key.to_owned();
        let node_pq = tokio::task::spawn_blocking(move || {
            sign_node_origin_request_pq(&key_bg, ts_unix, &route_id_bg, &feed_key_bg)
        })
        .await
        .ok()
        .flatten();

        // Unified HTTP/2 (`h2c` over http:// or PQ TLS ALPN `h2` over https://) upstream stream
        let (mut sender, uri, _conn_guard) =
            connect_upstream_h2(&parsed, grpc_path, self.allow_loopback)
                .await
                .map_err(|e| (e, None, frames_sent))?;
        let mut req_builder = Request::builder()
            .method("POST")
            .uri(&uri)
            .header("content-type", "application/grpc")
            .header("grpc-accept-encoding", "zstd,identity")
            .header("te", "trailers")
            .header(HDR_NODE_PUBKEY, node_pk)
            .header(HDR_NODE_TS, node_ts)
            .header(HDR_NODE_SIG, node_sig);
        if let Some((pq_pk, pq_sig)) = node_pq {
            req_builder = req_builder
                .header(HDR_NODE_PQ_PUBKEY, pq_pk)
                .header(HDR_NODE_PQ_SIG, pq_sig);
        }
        let keep_request_open = grpc_path.eq_ignore_ascii_case("/geyser.Geyser/Subscribe");
        let (req_tx, req_rx) = tokio::sync::mpsc::channel::<
            std::result::Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
        >(1);
        let _ = req_tx.try_send(Ok(hyper::body::Frame::data(subscribe_frame)));
        let _keep_bidi_req_tx = if keep_request_open {
            Some(req_tx)
        } else {
            drop(req_tx);
            None
        };
        let req_body = http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(
            futures_util::stream::unfold(req_rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            }),
        ));
        let req = req_builder
            .body(req_body)
            .map_err(|e| (EdgeError::Upstream(e.to_string()), None, frames_sent))?;

        let mut resp = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
            .await
            .map_err(|_| {
                (
                    EdgeError::Upstream("upstream gRPC stream start timeout".into()),
                    None,
                    frames_sent,
                )
            })?
            .map_err(|e| {
                (
                    EdgeError::Upstream(format!("upstream gRPC request failed: {e}")),
                    None,
                    frames_sent,
                )
            })?;
        if resp.status() != StatusCode::OK {
            let status = resp.status();
            let (err, grpc_code) = match status {
                // gRPC-over-HTTP2 treats 429 Too Many Requests and 408 Request Timeout as
                // transient retryable conditions (UNAVAILABLE), never permanent PERMISSION_DENIED.
                StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => (
                    EdgeError::Upstream(format!("upstream gRPC returned transient HTTP {status}")),
                    None,
                ),
                StatusCode::UNAUTHORIZED => (
                    EdgeError::Rejected(format!("upstream gRPC rejected HTTP {status}")),
                    Some(16),
                ),
                StatusCode::FORBIDDEN => (
                    EdgeError::Rejected(format!("upstream gRPC rejected HTTP {status}")),
                    Some(7),
                ),
                StatusCode::NOT_FOUND => (
                    EdgeError::Rejected(format!("upstream gRPC rejected HTTP {status}")),
                    Some(12),
                ),
                StatusCode::BAD_REQUEST => (
                    EdgeError::Rejected(format!("upstream gRPC rejected HTTP {status}")),
                    Some(13),
                ),
                s if s.is_client_error() => (
                    EdgeError::Rejected(format!("upstream gRPC rejected HTTP {status}")),
                    Some(7),
                ),
                _ => (
                    EdgeError::Upstream(format!("upstream gRPC returned HTTP {status}")),
                    None,
                ),
            };
            return Err((err, grpc_code, frames_sent));
        }

        let stream_encoding =
            parse_stream_grpc_encoding(resp.headers()).map_err(|e| (e, None, frames_sent))?;

        // Check standard gRPC Trailers-Only errors carried directly in initial HEADERS.
        let mut saw_grpc_status = resp.headers().contains_key("grpc-status");
        if let Some((err, terminal_code)) = check_grpc_status_headers(resp.headers()) {
            return Err((err, terminal_code, frames_sent));
        }

        let mut buf = BytesMut::new();
        let mut zstd_dec: Option<zstd::bulk::Decompressor<'static>> = None;
        let mut policy_tick = tokio::time::interval(Duration::from_secs(5));
        policy_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        policy_tick.tick().await;
        // Hoist idle timeout OUTSIDE the loop so the 5s `policy_tick` never resets the 90s idle
        // deadline on a wedged upstream stream.
        let idle_sleep = tokio::time::sleep(STREAM_IDLE_READ_TIMEOUT);
        tokio::pin!(idle_sleep);
        loop {
            let next_frame = tokio::select! {
                _ = stop_rx.changed() => return Ok(frames_sent),
                _ = policy_tick.tick() => {
                    if !self.is_route_authorized(&route.route_id, &route.upstream_url, grpc_path) {
                        return Err((
                            EdgeError::Rejected("edge policy expired or route revoked".into()),
                            None,
                            frames_sent,
                        ));
                    }
                    continue;
                }
                _ = &mut idle_sleep => {
                    return Err((
                        EdgeError::Upstream("upstream gRPC stream idle timeout".into()),
                        None,
                        frames_sent,
                    ));
                }
                f = resp.body_mut().frame() => f,
            };
            idle_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + STREAM_IDLE_READ_TIMEOUT);
            match next_frame {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        // A Trailers-Only initial `grpc-status: 0` cannot validate a response that
                        // subsequently emits DATA frames; require an explicit trailing `grpc-status`
                        // after the data stream completes.
                        saw_grpc_status = false;
                        if buf.len().saturating_add(data.len()) > MAX_STREAM_BUFFER_BYTES {
                            return Err((
                                EdgeError::Upstream(
                                    "upstream gRPC stream buffer exceeded cap".into(),
                                ),
                                None,
                                frames_sent,
                            ));
                        }
                        buf.extend_from_slice(data);
                        drain_grpc_shared_frames_with_decompressor(
                            &mut buf,
                            stream_encoding,
                            &mut zstd_dec,
                            |complete| {
                                frames_sent = frames_sent.saturating_add(1);
                                let subs = tx.receiver_count() as u64;
                                if subs > 0 {
                                    self.frames_fanned_out.fetch_add(subs, Ordering::Relaxed);
                                }
                                let _ = tx.send(GrpcFeedEvent::Frame(complete));
                            },
                        )
                        .map_err(|e| (e, None, frames_sent))?;
                    }
                    if let Some(trailers) = frame.trailers_ref() {
                        if trailers.contains_key("grpc-status") {
                            saw_grpc_status = true;
                        }
                        if let Some((err, terminal_code)) = check_grpc_status_headers(trailers) {
                            return Err((err, terminal_code, frames_sent));
                        }
                    }
                }
                Some(Err(e)) => {
                    return Err((
                        EdgeError::Upstream(format!("upstream gRPC stream read error: {e}")),
                        None,
                        frames_sent,
                    ));
                }
                None => {
                    if !buf.is_empty() {
                        return Err((
                            EdgeError::Upstream("truncated gRPC frame at upstream EOF".into()),
                            None,
                            frames_sent,
                        ));
                    }
                    if !saw_grpc_status {
                        return Err((
                            EdgeError::Upstream(
                                "upstream gRPC stream ended without grpc-status trailer".into(),
                            ),
                            None,
                            frames_sent,
                        ));
                    }
                    return Ok(frames_sent);
                }
            }
        }
    }
}

fn check_grpc_status_headers(headers: &HeaderMap) -> Option<(EdgeError, Option<u8>)> {
    for val in headers.get_all("grpc-status") {
        let Ok(raw) = val.to_str() else {
            return Some((
                EdgeError::Upstream("upstream gRPC returned non-UTF-8 grpc-status".into()),
                None,
            ));
        };
        let gs = raw.trim();
        if gs != "0" {
            let msg = format!("upstream gRPC stream terminated with grpc-status={gs}");
            return Some(match gs {
                "3" => (EdgeError::Rejected(msg), Some(3)),
                "5" => (EdgeError::Rejected(msg), Some(5)),
                "7" => (EdgeError::Rejected(msg), Some(7)),
                "12" => (EdgeError::Rejected(msg), Some(12)),
                "16" => (EdgeError::Rejected(msg), Some(16)),
                _ => (EdgeError::Upstream(msg), None),
            });
        }
    }
    None
}

struct AbortConnOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortConnOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn load_system_root_cert_store() -> &'static rustls::RootCertStore {
    static ROOTS: OnceLock<rustls::RootCertStore> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        // Always include Mozilla WebPKI roots so upstream HTTPS gRPC works out of the box on
        // Windows and minimal/distroless Linux containers without Unix PEM bundle files.
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
            "/run/current-system/sw/etc/ssl/certs/ca-bundle.crt",
            "/usr/local/share/certs/ca-root-nss.crt",
        ] {
            if let Ok(iter) = CertificateDer::pem_file_iter(path) {
                let mut added = 0usize;
                for cert in iter.flatten() {
                    if store.add(cert).is_ok() {
                        added += 1;
                    }
                }
                if added > 0 {
                    break;
                }
            }
        }
        store
    })
}

type TlsEnvCacheKey = (bool, Option<String>, Option<String>, Option<String>);

fn current_tls_env_cache_key() -> TlsEnvCacheKey {
    (
        pipe_pq::tls::strict_pq_tls_enabled(),
        std::env::var("PIPE_EDGE_UPSTREAM_CA_FILE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        std::env::var("SSL_CERT_FILE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        std::env::var("NIX_SSL_CERT_FILE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
    )
}

/// Build or reuse a cached PQ TLS 1.3 ALPN `h2` `ClientConfig` (avoiding per-connection blocking
/// disk PEM reads and `RootCertStore` clones on Tokio worker threads).
async fn cached_upstream_h2_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static TLS_CACHE: OnceLock<Mutex<HashMap<TlsEnvCacheKey, Arc<rustls::ClientConfig>>>> =
        OnceLock::new();
    let key = current_tls_env_cache_key();
    let cache = TLS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(existing) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Ok(Arc::clone(existing));
    }
    let key_bg = key.clone();
    let built = tokio::task::spawn_blocking(move || -> Result<Arc<rustls::ClientConfig>> {
        let mut roots = load_system_root_cert_store().clone();
        if let Some(explicit_ca) = key_bg.1.as_deref() {
            let iter = CertificateDer::pem_file_iter(explicit_ca).map_err(|e| {
                EdgeError::Upstream(format!(
                    "failed to read configured PIPE_EDGE_UPSTREAM_CA_FILE '{explicit_ca}': {e}"
                ))
            })?;
            let mut added = 0usize;
            for cert in iter {
                let der = cert.map_err(|e| {
                    EdgeError::Upstream(format!(
                        "invalid PEM cert in PIPE_EDGE_UPSTREAM_CA_FILE '{explicit_ca}': {e}"
                    ))
                })?;
                if roots.add(der).is_ok() {
                    added += 1;
                }
            }
            if added == 0 {
                return Err(EdgeError::Upstream(format!(
                    "configured PIPE_EDGE_UPSTREAM_CA_FILE '{explicit_ca}' contained zero valid CA certificates"
                )));
            }
        }
        for path in [key_bg.2, key_bg.3].into_iter().flatten() {
            if let Ok(iter) = CertificateDer::pem_file_iter(&path) {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
        if roots.is_empty() {
            return Err(EdgeError::Upstream(
                "no trusted CA certificates available for upstream HTTPS gRPC (set PIPE_EDGE_UPSTREAM_CA_FILE or SSL_CERT_FILE)".into(),
            ));
        }
        let mut cfg = rustls::ClientConfig::builder_with_provider(pipe_pq::tls::arc_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| EdgeError::Upstream(format!("PQ TLS version config failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Arc::new(cfg))
    })
    .await
    .map_err(|e| EdgeError::Upstream(format!("TLS config builder panicked: {e}")))??;

    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 16 {
        guard.clear();
    }
    guard.insert(key, Arc::clone(&built));
    Ok(built)
}

async fn connect_upstream_h2<B>(
    parsed: &url::Url,
    grpc_path: &str,
    allow_loopback: bool,
) -> Result<(
    hyper::client::conn::http2::SendRequest<B>,
    String,
    AbortConnOnDrop,
)>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let host = parsed
        .host_str()
        .ok_or_else(|| EdgeError::Upstream("missing upstream host".into()))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let scheme = parsed.scheme();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port_or_known_default().unwrap_or(default_port);
    let tcp = connect_validated_h2c_tcp(host_clean, port, allow_loopback).await?;
    let base_path = parsed.path().trim_end_matches('/');
    let full_path = if base_path.is_empty() || base_path == "/" {
        grpc_path.to_owned()
    } else {
        format!("{base_path}{grpc_path}")
    };
    let uri = if host_clean.contains(':') {
        format!("{scheme}://[{host_clean}]:{port}{full_path}")
    } else {
        format!("{scheme}://{host_clean}:{port}{full_path}")
    };

    let mut h2_builder =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
    h2_builder
        .timer(hyper_util::rt::TokioTimer::new())
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .keep_alive_interval(Duration::from_secs(15))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true);

    if scheme == "https" {
        let tls_cfg = cached_upstream_h2_tls_config().await?;
        let server_name = ServerName::try_from(host_clean.to_owned())
            .map_err(|_| EdgeError::Upstream(format!("invalid TLS server name '{host_clean}'")))?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    EdgeError::Upstream("upstream HTTPS gRPC TLS handshake timeout".into())
                })?
                .map_err(|e| EdgeError::Upstream(format!("upstream HTTPS gRPC TLS failed: {e}")))?;
        if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(EdgeError::Upstream(
                "upstream HTTPS gRPC server did not negotiate ALPN h2".into(),
            ));
        }
        let io = TokioIo::new(tls_stream);
        let (sender, conn) =
            tokio::time::timeout(Duration::from_secs(10), h2_builder.handshake(io))
                .await
                .map_err(|_| EdgeError::Upstream("upstream HTTPS h2 handshake timeout".into()))?
                .map_err(|e| {
                    EdgeError::Upstream(format!("upstream HTTPS h2 handshake failed: {e}"))
                })?;
        let handle = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok((sender, uri, AbortConnOnDrop(handle)))
    } else {
        let io = TokioIo::new(tcp);
        let (sender, conn) =
            tokio::time::timeout(Duration::from_secs(10), h2_builder.handshake(io))
                .await
                .map_err(|_| EdgeError::Upstream("upstream h2c handshake timeout".into()))?
                .map_err(|e| EdgeError::Upstream(format!("upstream h2c handshake failed: {e}")))?;
        let handle = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok((sender, uri, AbortConnOnDrop(handle)))
    }
}

struct PooledUnaryH2 {
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    _guard: AbortConnOnDrop,
}

type UnaryH2PoolKey = (String, String, u16, bool, Option<TlsEnvCacheKey>);
const MAX_POOLED_UNARY_H2_ORIGINS: usize = 64;

#[derive(Default)]
struct UnaryH2Pool {
    conns: Mutex<HashMap<UnaryH2PoolKey, Arc<PooledUnaryH2>>>,
    dial_locks: Mutex<HashMap<UnaryH2PoolKey, Arc<tokio::sync::Mutex<()>>>>,
}

impl UnaryH2Pool {
    fn clear(&self) {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dial_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn dial_lock_for(&self, key: &UnaryH2PoolKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.dial_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = locks.get(key) {
            return Arc::clone(lock);
        }
        if locks.len() >= MAX_POOLED_UNARY_H2_ORIGINS {
            locks.retain(|_, v| Arc::strong_count(v) > 1);
            if locks.len() >= MAX_POOLED_UNARY_H2_ORIGINS {
                if let Some(k) = locks.keys().next().cloned() {
                    locks.remove(&k);
                }
            }
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.clone(), Arc::clone(&lock));
        lock
    }

    async fn checkout(
        &self,
        parsed: &url::Url,
        grpc_path: &str,
        allow_loopback: bool,
    ) -> Result<(Arc<PooledUnaryH2>, UnaryH2PoolKey, String, bool)> {
        let (key, uri) = upstream_h2_uri(parsed, grpc_path, allow_loopback)?;
        if let Some(entry) = self
            .conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            if !entry.sender.is_closed() {
                return Ok((entry, key, uri, true));
            }
            self.evict(&key, &entry);
        }
        // Coalesce concurrent cold-start / post-eviction dials per origin so bursty cache misses
        // do not trigger a thundering herd of redundant TCP + PQ-TLS + H2 handshakes.
        let dial_lock = self.dial_lock_for(&key);
        let _dial_guard = dial_lock.lock().await;
        if let Some(entry) = self
            .conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            if !entry.sender.is_closed() {
                return Ok((entry, key, uri, true));
            }
            self.evict(&key, &entry);
        }
        let (sender, uri, guard) = connect_upstream_h2(parsed, grpc_path, allow_loopback).await?;
        let entry = Arc::new(PooledUnaryH2 {
            sender,
            _guard: guard,
        });
        let mut pool = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() >= MAX_POOLED_UNARY_H2_ORIGINS && !pool.contains_key(&key) {
            pool.retain(|_, v| !v.sender.is_closed());
            if pool.len() >= MAX_POOLED_UNARY_H2_ORIGINS {
                if let Some(evict) = pool.keys().next().cloned() {
                    pool.remove(&evict);
                }
            }
        }
        pool.insert(key.clone(), Arc::clone(&entry));
        Ok((entry, key, uri, false))
    }

    fn evict(&self, key: &UnaryH2PoolKey, entry: &Arc<PooledUnaryH2>) {
        let mut pool = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if pool.get(key).is_some_and(|cur| Arc::ptr_eq(cur, entry)) {
            pool.remove(key);
        }
    }
}

fn upstream_h2_uri(
    parsed: &url::Url,
    grpc_path: &str,
    allow_loopback: bool,
) -> Result<(UnaryH2PoolKey, String)> {
    let host = parsed
        .host_str()
        .ok_or_else(|| EdgeError::Upstream("missing upstream host".into()))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let scheme = parsed.scheme();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port_or_known_default().unwrap_or(default_port);
    let base_path = parsed.path().trim_end_matches('/');
    let full_path = if base_path.is_empty() || base_path == "/" {
        grpc_path.to_owned()
    } else {
        format!("{base_path}{grpc_path}")
    };
    let uri = if host_clean.contains(':') {
        format!("{scheme}://[{host_clean}]:{port}{full_path}")
    } else {
        format!("{scheme}://{host_clean}:{port}{full_path}")
    };
    let tls_key = (scheme == "https").then(current_tls_env_cache_key);
    Ok((
        (
            scheme.to_owned(),
            host_clean.to_owned(),
            port,
            allow_loopback,
            tls_key,
        ),
        uri,
    ))
}

enum UnarySendFailure {
    /// Failed before transmitting the HTTP/2 POST request (safe to reconnect & retry once).
    PreSend(EdgeError),
    /// Failed after the request may have been transmitted (never blindly retry POST).
    PostSend(EdgeError),
    /// Timed out waiting for upstream response headers after sending (do not retry POST, but
    /// evict the potentially blackholed pooled H2 connection so new callers dial fresh).
    PostSendTimeout(EdgeError),
}

async fn send_unary_once(
    sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    req: Request<Full<Bytes>>,
) -> std::result::Result<hyper::Response<hyper::body::Incoming>, UnarySendFailure> {
    tokio::time::timeout(Duration::from_secs(10), sender.ready())
        .await
        .map_err(|_| {
            UnarySendFailure::PreSend(EdgeError::Upstream(
                "upstream unary gRPC ready timeout".into(),
            ))
        })?
        .map_err(|e| {
            UnarySendFailure::PreSend(EdgeError::Upstream(format!(
                "upstream unary gRPC not ready: {e}"
            )))
        })?;
    match tokio::time::timeout(Duration::from_secs(15), sender.send_request(req)).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) if e.is_canceled() => Err(UnarySendFailure::PreSend(EdgeError::Upstream(
            format!("upstream unary gRPC canceled before send: {e}"),
        ))),
        Ok(Err(e)) => Err(UnarySendFailure::PostSend(EdgeError::Upstream(format!(
            "upstream unary gRPC failed: {e}"
        )))),
        Err(_) => Err(UnarySendFailure::PostSendTimeout(EdgeError::Upstream(
            "upstream unary gRPC timeout".into(),
        ))),
    }
}

/// Execute a single upstream unary gRPC call over either `http://` (`h2c`) or `https://` (PQ TLS
/// ALPN `h2`), capturing BOTH response headers and HTTP/2 `TRAILERS` (`grpc-status`).
#[allow(clippy::too_many_arguments)]
pub async fn call_upstream_grpc_unary(
    route: &EdgeOriginRoute,
    grpc_path: &str,
    request_body: Bytes,
    node_key: &SigningKey,
    cache_key: &str,
    allow_loopback: bool,
    _https_client: &reqwest::Client,
    max_entry_bytes: usize,
) -> Result<(u16, HeaderMap, Bytes)> {
    call_upstream_grpc_unary_with_pool(
        None,
        route,
        grpc_path,
        request_body,
        node_key,
        cache_key,
        allow_loopback,
        max_entry_bytes,
        |_, _| true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn call_upstream_grpc_unary_with_pool<F>(
    pool: Option<&UnaryH2Pool>,
    route: &EdgeOriginRoute,
    grpc_path: &str,
    request_body: Bytes,
    node_key: &SigningKey,
    cache_key: &str,
    allow_loopback: bool,
    max_entry_bytes: usize,
    mut budget_check: F,
) -> Result<(u16, HeaderMap, Bytes)>
where
    F: FnMut(usize, bool) -> bool,
{
    let parsed = crate::policy::validate_route_origin(&route.upstream_url, allow_loopback)?;
    let ts_unix = chrono::Utc::now().timestamp();
    let (node_pk, node_ts, node_sig) =
        sign_node_origin_request(node_key, ts_unix, &route.route_id, cache_key);
    let key_bg = node_key.clone();
    let route_id_bg = route.route_id.clone();
    let cache_key_bg = cache_key.to_owned();
    let node_pq = tokio::task::spawn_blocking(move || {
        sign_node_origin_request_pq(&key_bg, ts_unix, &route_id_bg, &cache_key_bg)
    })
    .await
    .ok()
    .flatten();

    let build_req = |uri: &str, body: Bytes| -> Result<Request<Full<Bytes>>> {
        let mut req_builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/grpc")
            .header("grpc-accept-encoding", "identity")
            .header("te", "trailers")
            .header(HDR_NODE_PUBKEY, &node_pk)
            .header(HDR_NODE_TS, &node_ts)
            .header(HDR_NODE_SIG, &node_sig);
        if let Some((ref pq_pk, ref pq_sig)) = node_pq {
            req_builder = req_builder
                .header(HDR_NODE_PQ_PUBKEY, pq_pk)
                .header(HDR_NODE_PQ_SIG, pq_sig);
        }
        req_builder
            .body(Full::new(body))
            .map_err(|e| EdgeError::Upstream(e.to_string()))
    };

    let (mut pooled, mut pool_key_opt, uri, reused) = match pool {
        Some(p) => {
            let (entry, key, uri, reused) = p.checkout(&parsed, grpc_path, allow_loopback).await?;
            (entry, Some(key), uri, reused)
        }
        None => {
            let (sender, uri, guard) =
                connect_upstream_h2(&parsed, grpc_path, allow_loopback).await?;
            (
                Arc::new(PooledUnaryH2 {
                    sender,
                    _guard: guard,
                }),
                None,
                uri,
                false,
            )
        }
    };

    let mut sender = pooled.sender.clone();
    let req = build_req(&uri, request_body.clone())?;
    let mut resp = match send_unary_once(&mut sender, req).await {
        Ok(r) => r,
        Err(UnarySendFailure::PreSend(_)) if reused => {
            if let (Some(p), Some(key)) = (pool, pool_key_opt.as_ref()) {
                p.evict(key, &pooled);
                let (fresh, fresh_key, fresh_uri, _) =
                    p.checkout(&parsed, grpc_path, allow_loopback).await?;
                pooled = fresh;
                pool_key_opt = Some(fresh_key);
                let mut fresh_sender = pooled.sender.clone();
                let retry_req = build_req(&fresh_uri, request_body)?;
                match send_unary_once(&mut fresh_sender, retry_req).await {
                    Ok(r) => r,
                    Err(
                        UnarySendFailure::PreSend(err) | UnarySendFailure::PostSendTimeout(err),
                    ) => {
                        if let Some(key) = pool_key_opt.as_ref() {
                            p.evict(key, &pooled);
                        }
                        return Err(err);
                    }
                    Err(UnarySendFailure::PostSend(err)) => {
                        if let Some(key) = pool_key_opt.as_ref() {
                            if pooled.sender.is_closed() {
                                p.evict(key, &pooled);
                            }
                        }
                        return Err(err);
                    }
                }
            } else {
                return Err(EdgeError::Upstream(
                    "upstream unary gRPC failed before send".into(),
                ));
            }
        }
        Err(UnarySendFailure::PreSend(err) | UnarySendFailure::PostSendTimeout(err)) => {
            if let (Some(p), Some(key)) = (pool, pool_key_opt.as_ref()) {
                p.evict(key, &pooled);
            }
            return Err(err);
        }
        Err(UnarySendFailure::PostSend(err)) => {
            if let (Some(p), Some(key)) = (pool, pool_key_opt.as_ref()) {
                if pooled.sender.is_closed() {
                    p.evict(key, &pooled);
                }
            }
            return Err(err);
        }
    };
    let status = resp.status().as_u16();
    let mut headers = resp.headers().clone();
    let evict_if_closed =
        |p_opt: Option<&UnaryH2Pool>, key_opt: Option<&UnaryH2PoolKey>, h: &Arc<PooledUnaryH2>| {
            if h.sender.is_closed() {
                if let (Some(p), Some(key)) = (p_opt, key_opt) {
                    p.evict(key, h);
                }
            }
        };
    if status != StatusCode::OK.as_u16() {
        // Drain small plain-text error bodies (up to 4 KiB / 250ms) so `END_STREAM` is consumed
        // cleanly on the pooled H2 connection instead of emitting `RST_STREAM(CANCEL)` floods.
        let mut drained = 0usize;
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            while let Some(Ok(frame)) = resp.body_mut().frame().await {
                if let Some(d) = frame.data_ref() {
                    drained = drained.saturating_add(d.len());
                    if drained > 4096 {
                        break;
                    }
                }
            }
        })
        .await;
        evict_if_closed(pool, pool_key_opt.as_ref(), &pooled);
        return Ok((status, headers, Bytes::new()));
    }
    if let Some(cl) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > max_entry_bytes {
            evict_if_closed(pool, pool_key_opt.as_ref(), &pooled);
            return Err(EdgeError::Bypass(
                "upstream unary gRPC Content-Length exceeds max_entry_bytes".into(),
            ));
        }
        if !budget_check(cl, true) {
            evict_if_closed(pool, pool_key_opt.as_ref(), &pooled);
            return Err(EdgeError::Rejected(
                "origin fill memory budget saturated".into(),
            ));
        }
    }
    let mut out = BytesMut::new();
    let mut checked_grpc_frame_len = false;
    let body_res = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(frame) = resp.body_mut().frame().await {
            let frame = frame.map_err(|e| EdgeError::Upstream(e.to_string()))?;
            if let Some(data) = frame.data_ref() {
                if out.len().saturating_add(data.len()) > max_entry_bytes {
                    return Err(EdgeError::Bypass(
                        "upstream unary gRPC body exceeds max_entry_bytes".into(),
                    ));
                }
                if !budget_check(data.len(), false) {
                    return Err(EdgeError::Rejected(
                        "origin fill memory budget saturated".into(),
                    ));
                }
                out.extend_from_slice(data);
                if !checked_grpc_frame_len && out.len() >= 5 {
                    checked_grpc_frame_len = true;
                    let msg_len = u32::from_be_bytes([out[1], out[2], out[3], out[4]]) as usize;
                    let declared_total = 5usize.saturating_add(msg_len);
                    if declared_total > max_entry_bytes {
                        return Err(EdgeError::Bypass(
                            "upstream unary gRPC frame exceeds max_entry_bytes".into(),
                        ));
                    }
                    if declared_total > out.len() && !budget_check(declared_total, true) {
                        return Err(EdgeError::Rejected(
                            "origin fill memory budget saturated".into(),
                        ));
                    }
                }
            }
            if let Some(trailers) = frame.trailers_ref() {
                for (k, v) in trailers {
                    headers.append(k.clone(), v.clone());
                }
            }
        }
        Ok::<(), EdgeError>(())
    })
    .await;
    match body_res {
        Ok(Ok(())) => {
            evict_if_closed(pool, pool_key_opt.as_ref(), &pooled);
            Ok((status, headers, out.freeze()))
        }
        Ok(Err(err)) => {
            // Evict the pooled H2 entry whenever the underlying sender has closed (including after
            // local overload `EdgeError::Rejected`) so closed connections never linger in the pool.
            evict_if_closed(pool, pool_key_opt.as_ref(), &pooled);
            Err(err)
        }
        Err(_) => {
            // Unconditionally evict the pooled map entry on body-read timeout so a silently
            // blackholed H2 socket never lingers in the pool (concurrent streams holding their own
            // `Arc<PooledUnaryH2>` clones are unaffected).
            if let (Some(p), Some(key)) = (pool, pool_key_opt.as_ref()) {
                p.evict(key, &pooled);
            }
            Err(EdgeError::Upstream(
                "upstream unary gRPC body read timeout".into(),
            ))
        }
    }
}

/// Build standard gRPC `grpc-status: 0` trailing header map.
pub fn grpc_ok_trailers() -> HeaderMap {
    grpc_status_trailers(0, "")
}

/// Build gRPC trailing header map with explicit `grpc-status` and optional sanitized `grpc-message`.
pub fn grpc_status_trailers(code: u8, message: &str) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    let code_val =
        HeaderValue::from_str(&code.to_string()).unwrap_or_else(|_| HeaderValue::from_static("13"));
    trailers.insert("grpc-status", code_val);
    if !message.is_empty() {
        let clean: String = message
            .chars()
            .filter(|c| *c >= ' ' && *c <= '~')
            .take(256)
            .collect();
        if let Ok(mv) = HeaderValue::from_str(&clean) {
            trailers.insert("grpc-message", mv);
        }
    }
    trailers
}

/// Helper to drop unused bytes safely when verifying frame boundaries.
#[allow(dead_code)]
pub fn skip_prefix(buf: &mut BytesMut, n: usize) {
    buf.advance(n.min(buf.len()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_frame_codec_roundtrips_split_chunks_and_rejects_oversized() {
        let f1 = encode_grpc_frame(b"slot-100");
        let f2 = encode_grpc_frame(b"slot-101-payload");
        let mut combined = BytesMut::new();
        combined.extend_from_slice(&f1[..3]);
        assert!(drain_grpc_frames(&mut combined).unwrap().is_empty());
        combined.extend_from_slice(&f1[3..]);
        combined.extend_from_slice(&f2);
        let parsed = drain_grpc_frames(&mut combined).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], f1);
        assert_eq!(parsed[1], f2);
        assert!(combined.is_empty());

        let mut bad = BytesMut::new();
        bad.extend_from_slice(&[0u8, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(drain_grpc_frames(&mut bad).is_err());
    }

    #[tokio::test]
    async fn h2c_connect_blocks_private_and_metadata_ips() {
        // Loopback refused when allow_loopback = false
        assert!(connect_validated_h2c_tcp("127.0.0.1", 80, false)
            .await
            .is_err());
        // Cloud metadata & RFC1918 refused even when allow_loopback = true
        assert!(connect_validated_h2c_tcp("169.254.169.254", 80, true)
            .await
            .is_err());
        assert!(connect_validated_h2c_tcp("10.0.0.1", 80, true)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn grpc_fanout_enforces_per_ip_feed_cap_and_releases_on_drop() {
        let node_key = Arc::new(SigningKey::from_bytes(&[91u8; 32]));
        let hub = GrpcFanoutHub::new(node_key, true).unwrap();
        let route = EdgeOriginRoute {
            route_id: "solana-grpc".into(),
            kind: crate::policy::EdgeRouteKind::GrpcStream,
            upstream_url: "http://127.0.0.1:1".into(),
            path_prefix: "/geyser.Geyser/Subscribe".into(),
            default_ttl_ms: 0,
            max_entry_bytes: 1024 * 1024,
            allow_direct_non_tls: true,
            method_rules: std::collections::BTreeMap::new(),
        };
        let attacker_ip: IpAddr = "198.51.100.5".parse().unwrap();
        let honest_ip: IpAddr = "203.0.113.10".parse().unwrap();

        let mut subs = Vec::new();
        for i in 0..MAX_FEEDS_PER_IP {
            let sub = hub
                .subscribe(
                    format!("feed-{i}"),
                    route.clone(),
                    "/geyser.Geyser/Subscribe".into(),
                    Bytes::from_static(b""),
                    attacker_ip,
                )
                .expect("within per-IP feed cap");
            subs.push(sub);
        }
        // Exceeding MAX_FEEDS_PER_IP from the same attacker IP MUST fail
        assert!(hub
            .subscribe(
                "feed-overflow".into(),
                route.clone(),
                "/geyser.Geyser/Subscribe".into(),
                Bytes::from_static(b""),
                attacker_ip,
            )
            .is_err());

        // Honest client IP is unaffected
        let _honest = hub
            .subscribe(
                "feed-honest".into(),
                route.clone(),
                "/geyser.Geyser/Subscribe".into(),
                Bytes::from_static(b""),
                honest_ip,
            )
            .expect("honest IP must not be blocked by attacker's feed cap");

        // Dropping one attacker subscription frees its slot cleanly
        subs.pop();
        let _reclaimed = hub
            .subscribe(
                "feed-reclaimed".into(),
                route,
                "/geyser.Geyser/Subscribe".into(),
                Bytes::from_static(b""),
                attacker_ip,
            )
            .expect("dropping a subscription must release per-IP feed quota");
    }

    #[test]
    fn check_grpc_status_headers_preserves_exact_terminal_codes() {
        for expected_code in [3u8, 5, 7, 12, 16] {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                "grpc-status",
                HeaderValue::from_str(&expected_code.to_string()).unwrap(),
            );
            hdrs.insert("grpc-message", HeaderValue::from_static("client error"));
            let (err, code) = check_grpc_status_headers(&hdrs).expect("non-zero must error");
            assert!(matches!(err, EdgeError::Rejected(_)));
            assert_eq!(
                code,
                Some(expected_code),
                "terminal upstream gRPC status {expected_code} must be preserved verbatim"
            );
        }

        // Transient codes (e.g. 14 UNAVAILABLE) stay retryable `EdgeError::Upstream`
        let mut unavailable = HeaderMap::new();
        unavailable.insert("grpc-status", HeaderValue::from_static("14"));
        let (err, code) = check_grpc_status_headers(&unavailable).expect("14 must error");
        assert!(matches!(err, EdgeError::Upstream(_)));
        assert_eq!(code, None);

        // Status 0 succeeds
        let mut ok = HeaderMap::new();
        ok.insert("grpc-status", HeaderValue::from_static("0"));
        assert!(check_grpc_status_headers(&ok).is_none());
    }
}
