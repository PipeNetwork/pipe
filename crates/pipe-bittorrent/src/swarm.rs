//! Swarm coordinator: unified piece/16 KiB block picker, concurrent TCP + uTP (BEP-29)
//! peer sessions, BEP-9 `ut_metadata` magnet fetch, BEP-11 PEX, BEP-52 hash request serving,
//! and concurrent BEP-19 HTTP WebSeed hydration.

use crate::bencode::{self, Value as BValue};
use crate::error::{BtError, Result};
use crate::merkle::BLOCK_SIZE;
use crate::pack::{parse_torrent_with_options, MagnetLink, PieceInfo, TorrentMeta};
use crate::peer_tls::{peer_pubkey_from_certs, PeerEncryptionMode, PeerTlsMaterial};
use crate::peer_wire::{
    bitfield_has, decode_seeder_proof_request, encode_ext_handshake,
    encode_ext_handshake_with_pipe_id, encode_pex, generate_peer_id, parse_ext_handshake,
    parse_pex, read_handshake, read_message, read_message_pooled, sign_seeder_proof,
    write_handshake, write_message, BlockBufPool, Handshake, HolepunchError, HolepunchMessage,
    MetadataMessage, PeerMessage, EXT_ID_HANDSHAKE, LOCAL_EXT_PIPE_ID, LOCAL_EXT_UT_HOLEPUNCH,
    LOCAL_EXT_UT_METADATA, LOCAL_EXT_UT_PEX, MAX_HOLEPUNCH_MESSAGE_LEN, MAX_METADATA_SIZE,
    MAX_PIPE_ID_MESSAGE_LEN, METADATA_PIECE_SIZE,
};
use crate::rate_limit::RateLimiter;
use crate::storage::{HashRequestWork, TorrentStorage};
use crate::tracker::{self, AnnounceRequest, TrackerEvent};
use crate::udp_mux::UdpMux;
use crate::utp::UtpSocket;
use crate::webseed::{WebSeedClient, WebSeedLease};
use ed25519_dalek::SigningKey;
use reqwest::Client;
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch, Mutex, Notify, Semaphore};

const MAX_IN_FLIGHT_BLOCKS_PER_PEER: usize = 512;
const MAX_UPLOAD_REQUEST_BATCH: usize = 32;
const MAX_UPLOAD_BATCH_BYTES: usize = 512 * 1024;
const MAX_DOWNLOAD_PIECE_BATCH: usize = 64;
const MAX_CONCURRENT_PIECE_WRITES: usize = 16;
const PEER_READER_BUF_BYTES: usize = 256 * 1024;
const PEER_MSG_CHANNEL_CAP: usize = 1024;
const PEER_MSG_CHANNEL_BYTES: usize = 4 * 1024 * 1024;
const MAX_IN_FLIGHT_P2P_BYTES: usize = 256 * 1024 * 1024;
const MIN_IN_FLIGHT_P2P_PIECES: usize = 4;
const MAX_IN_FLIGHT_P2P_PIECES: usize = 64;
const MAX_GLOBAL_TCP_INBOUND_CONNS: usize = 192;
const MAX_GLOBAL_UTP_INBOUND_CONNS: usize = 128;
const MAX_INBOUND_CONNS_PER_IP: usize = 8;
const MAX_HOLEPUNCH_MSGS_PER_PEER_PER_MIN: u32 = 12;
const MAX_HOLEPUNCH_RELAYS_PER_SWARM_PER_MIN: u32 = 60;
/// How long an inbound connection may take to send its BitTorrent handshake.
const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// With the inbound pool full, a connection that has waited this long for a handshake gives its
/// permit to a new arrival (`InboundPool::evict_stale_handshake`).
const HANDSHAKE_EVICT_MIN_AGE: Duration = Duration::from_secs(1);
/// How long a new arrival waits for the permit of the connection it evicted.
const EVICTED_PERMIT_WAIT: Duration = Duration::from_secs(1);
const MAX_INBOUND_HANDSHAKES_PER_IP_PER_SEC: u32 = 8;
const MAX_INBOUND_HANDSHAKE_TRACKED_IPS: usize = 4096;
const MAX_PEERS_PER_IP_PER_SWARM: usize = 2;
const MAX_KNOWN_PEERS_PER_SWARM: usize = 512;
const MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC: u32 = 32;
/// Leaf (16 KiB block) hash requests this node sends one peer per second: below what a peer
/// answers (`MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC`), so a fast download never draws rejects,
/// retries and finally the flood disconnect (`MAX_HASH_REQUESTS_FLOOD_DISCONNECT`). A piece past
/// the budget asks on a later pass, or is checked against its piece hash alone.
const LEAF_HASH_REQUESTS_SENT_PER_PEER_PER_SEC: u32 =
    MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC * 3 / 4;
const MAX_UNCACHED_LEAF_COMPUTES_PER_PEER_PER_SEC: u32 = 2;
const INITIAL_IN_FLIGHT_BLOCKS_PER_PEER: usize = 32;
const MAX_PIECE_LAYER_HASH_REQUESTS_PER_PEER_PER_SEC: u32 = 128;
const MAX_INBOUND_HASHES_FLOOD_DISCONNECT: u32 = 64;
const MAX_METADATA_REQUESTS_PER_PEER_PER_SEC: u32 = 256;
const MAX_BLOCK_REQUESTS_PER_PEER_PER_SEC: u32 = 65_536;
const MAX_TINY_BLOCK_REQUESTS_PER_PEER_PER_SEC: u32 = 32;
const MIN_NORMAL_BLOCK_REQUEST_BYTES: u32 = 4096;
const MAX_MAGNET_METADATA_PEERS: usize = 12;
const MAX_BEP52_HASH_CHUNK: u32 = 512;
/// Bytes one WebSeed request asks for when consecutive missing pieces of one file can share it.
/// Pipe's free WebSeed limits requests per minute per IP, not bytes, and answers ranges up to
/// 32 MiB, so an archive with small pieces (256 KiB up to 64 MiB, 1 MiB up to 512 MiB) would
/// otherwise download at one small piece per request. 4 MiB is the piece size of a 2–4 GiB
/// archive, so no request asks for more than such an archive already does.
const WEBSEED_RUN_TARGET_BYTES: u64 = 4 * 1024 * 1024;
/// Coalesced WebSeed Range target when a `paid_turbo` or `pipe_boost` lease is active (16 MiB
/// runs verified piece-by-piece as chunks stream in, cutting HTTP overhead 4x on fast links).
const WEBSEED_RUN_TARGET_BYTES_TURBO: u64 = 16 * 1024 * 1024;
/// Time one worker's WebSeed run should take at the node's download limit. A request that
/// takes over 120 s fails with nothing kept, and P2P shares the limit.
const WEBSEED_RUN_SECS_AT_LIMIT: u64 = 30;
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const HANDSHAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(20);
const PARTIAL_PIECE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const HASH_REQUEST_RETRY_TIMEOUT: Duration = Duration::from_millis(1500);
const PEX_MIN_INTERVAL: Duration = Duration::from_secs(30);
const MAX_PEX_PEERS_PER_MSG: usize = 32;
const MAX_CONCURRENT_OUTBOUND_DIALS: usize = 8;
const MAX_PEX_CONCURRENT_DIALS: usize = 2;
const MAX_CORRUPTION_STRIKE_ENTRIES: usize = 1024;
const MULTI_PEER_CORRUPTION_DISCONNECT_STRIKES: u32 = 3;
const MAX_REPEAT_BLOCK_REQUESTS_WINDOW: Duration = Duration::from_secs(10);
const MAX_REPEAT_BLOCK_REQUESTS_PER_BLOCK: u32 = 4;
const MAX_TRACKED_REPEAT_BLOCKS_PER_PEER: usize = 256;
const MIN_FAIR_SHARE_UPLOAD_BPS: u64 = 65_536;
const PEER_IN_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);
const PEER_SNUB_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(25);
const SEEDER_IDLE_EVICT_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOADER_IDLE_EVICT_TIMEOUT: Duration = Duration::from_secs(60);
const PEER_BAN_DURATION: Duration = Duration::from_secs(900);
const MAX_BANNED_IPS: usize = 1024;
const MAX_CONCURRENT_LEAF_HASH_JOBS: usize = 4;
const MAX_WEBSEED_CONSECUTIVE_VERIFY_FAILS: u32 = 3;
const MAX_RECENTLY_CANCELLED_BLOCKS: usize = 512;
const MAX_TRACKED_VERIFIED_DL_PEERS: usize = 256;
/// Per-swarm cap on peers from one public IPv4 /24 (alongside `MAX_PEERS_PER_IP_PER_SWARM`).
const MAX_PEERS_PER_PREFIX_PER_SWARM: usize = 4;
/// Sliding transfer accounting: 18 buckets of 10 s (3 minutes of history per peer).
const TRANSFER_BUCKET_SECS: u64 = 10;
const TRANSFER_BUCKETS: usize = 18;
/// Window over which a peer's value (bytes actually transferred) is measured.
const PEER_VALUE_WINDOW: Duration = Duration::from_secs(60);
/// Below this many bytes per `PEER_VALUE_WINDOW` a peer is idle or trickling (a requester of
/// one 16 KiB block every 25 s moves at most 48 KiB per window).
const EVICT_IDLE_WINDOW_BYTES: u64 = 4 * BLOCK_SIZE as u64;
/// From this many bytes per `PEER_VALUE_WINDOW` (~17 KiB/s) a peer transfers at a healthy
/// rate; scaled down when our own rate limit cannot deliver that much per peer.
const EVICT_HEALTHY_WINDOW_BYTES: u64 = 1024 * 1024;
/// Eviction hysteresis: see `choose_eviction_victim`.
const PEER_EVICT_MIN_CONNECTED: Duration = Duration::from_secs(60);
const PEER_EVICT_COOLDOWN: Duration = Duration::from_secs(10);
const PEER_EVICT_HEALTHY_COOLDOWN: Duration = Duration::from_secs(60);
/// How long the registry remembers that an address bucket was evicted (it gets no fresh grace
/// period while it is remembered) or that it caused an eviction (it may not cause another).
const PEER_SLOT_GRACE_MEMORY: Duration = Duration::from_secs(600);
const MAX_SLOT_GRACE_ENTRIES: usize = 1024;
/// A bucket that reconnects within this gap continues its previous session's grace clock, so
/// reconnecting every 59 s never makes a peer "too young to evict" for good. Anybody who was
/// away longer (a storage challenge every few minutes, its retry, an honest peer coming back)
/// starts a fresh grace period.
const PEER_PRESENCE_GAP: Duration = Duration::from_secs(10);
/// Sessions a full swarm admits beyond `max_peers_per_swarm` (and beyond the per-IP and per-/24
/// caps, one per address bucket and per /24) while they are on probation, so a newcomer never
/// needs an eviction to get in and a newcomer that leaves again costs nobody their slot.
const PROBATION_SLOTS_PER_SWARM: usize = 4;
/// A probation session that is still connected after this long may ask for the slot of the
/// lowest-value peer. A storage challenge (1-5 s) never gets that far.
const PROBATION_EVICT_AFTER: Duration = Duration::from_secs(10);
/// A probation session that found no regular slot within this time is disconnected.
const PROBATION_MAX: Duration = Duration::from_secs(60);
/// Node-wide inbound permit pool pressure threshold (3/4 of the pool in established sessions).
const INBOUND_PRESSURE_NUM: usize = 3;
const INBOUND_PRESSURE_DEN: usize = 4;
/// Under inbound pressure, an inbound session that moved less than its useful-bytes threshold
/// (`pressure_min_useful_bytes`) during the last `PRESSURE_IDLE_EVICT_TIMEOUT` may be dropped,
/// one session per `PRESSURE_SHED_INTERVAL` per pool.
const PRESSURE_IDLE_EVICT_TIMEOUT: Duration = Duration::from_secs(180);
const PRESSURE_MIN_USEFUL_BYTES: u64 = 16 * BLOCK_SIZE as u64;
const PRESSURE_SHED_INTERVAL: Duration = Duration::from_secs(1);
/// Uncached BEP-52 leaf-hash computes are answered first and paid for afterwards: a session may
/// owe the upload limiters for up to this many computes (a storage challenge needs 3). Debt is
/// charged to the session's later uploads once it is `HASH_DEBT_GRACE` old, and in full before
/// a compute that would exceed the allowance.
const HASH_DEBT_MAX_COMPUTES: u32 = 4;
const HASH_DEBT_GRACE: Duration = Duration::from_secs(10);
/// Swarm-wide allowance for computes answered before being paid for: a refill rate per second
/// and a burst. Per-session debt alone does not bound the total, because a peer that drops the
/// session after its free computes and reconnects never pays; past this allowance a compute is
/// charged up front again. A storage challenge needs 3 in about 3 s.
const UNPAID_HASH_COMPUTES_PER_SEC: f64 = 2.0;
const UNPAID_HASH_COMPUTES_BURST: f64 = 8.0;
/// `pipe_id` seeder identity proof limits.
const MAX_SEEDER_PROOFS_PER_CONN: u32 = 2;
const MAX_SEEDER_PROOF_MESSAGES_PER_CONN: u32 = 8;
const MAX_SEEDER_PROOFS_PER_IP_PER_WINDOW: u32 = 12;
const SEEDER_PROOF_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_SEEDER_PROOF_TRACKED_IPS: usize = 4096;

/// Record a cancelled/choked/reaped in-flight block key with bounded FIFO eviction so large
/// bursts (e.g. Choke or piece completion) never wipe recent entries via a full `.clear()`.
fn record_recently_cancelled(
    map: &mut HashMap<(u32, usize), Instant>,
    order: &mut VecDeque<(u32, usize)>,
    key: (u32, usize),
    now: Instant,
    ttl: Duration,
) {
    if let std::collections::hash_map::Entry::Occupied(mut e) = map.entry(key) {
        e.insert(now);
        return;
    }
    while map.len() >= MAX_RECENTLY_CANCELLED_BLOCKS {
        if let Some(old_key) = order.pop_front() {
            if let Some(&ts) = map.get(&old_key) {
                if now.saturating_duration_since(ts) >= ttl
                    || map.len() >= MAX_RECENTLY_CANCELLED_BLOCKS
                {
                    map.remove(&old_key);
                }
            }
        } else {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < ttl);
            if map.len() >= MAX_RECENTLY_CANCELLED_BLOCKS {
                if let Some(oldest) = map.iter().min_by_key(|(_, ts)| **ts).map(|(k, _)| *k) {
                    map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }
    map.insert(key, now);
    order.push_back(key);
}

/// Record verified download timestamps for contributing peers while pruning stale entries from
/// disconnected peers so `peer_last_verified_dl` stays strictly bounded.
fn record_verified_dl_peers(
    vmap: &mut HashMap<SocketAddr, Instant>,
    peers: impl IntoIterator<Item = SocketAddr>,
    now: Instant,
) {
    let stale_after = PARTIAL_PIECE_STALL_TIMEOUT.saturating_mul(2);
    if vmap.len() >= MAX_TRACKED_VERIFIED_DL_PEERS {
        vmap.retain(|_, ts| now.saturating_duration_since(*ts) < stale_after);
    }
    for peer_addr in peers {
        if vmap.len() >= MAX_TRACKED_VERIFIED_DL_PEERS * 4 && !vmap.contains_key(&peer_addr) {
            if let Some(oldest) = vmap.iter().min_by_key(|(_, ts)| **ts).map(|(k, _)| *k) {
                vmap.remove(&oldest);
            }
        }
        vmap.insert(peer_addr, now);
    }
}

/// Cumulative snub-detection state for a peer download session.
/// Tracks active unchoked+interested waiting time without verified progress, never resetting on
/// in-flight timeout reaping, `Choke`/`Unchoke` oscillation, or unverified `Piece` pipeline drain,
/// while accumulating 0s while choked so honest seeders on optimistic-unchoke cycles are never
/// falsely evicted.
struct PeerSnubTracker {
    unverified_wait: Duration,
    last_seen_verified: Instant,
    last_progress_tick: Instant,
}

impl PeerSnubTracker {
    fn new(session_started: Instant) -> Self {
        Self {
            unverified_wait: Duration::ZERO,
            last_seen_verified: session_started,
            last_progress_tick: session_started,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_progress_tick(
        &mut self,
        now: Instant,
        last_useful_download: Instant,
        last_block_rx: Instant,
        is_complete: bool,
        peer_choking: bool,
        am_interested: bool,
        has_in_flight_or_expired: bool,
        unverified_grace: Duration,
    ) -> bool {
        let tick_delta = now.saturating_duration_since(self.last_progress_tick);
        self.last_progress_tick = now;
        if last_useful_download > self.last_seen_verified {
            self.last_seen_verified = last_useful_download;
            self.unverified_wait = Duration::ZERO;
        } else if !is_complete && !peer_choking && am_interested && has_in_flight_or_expired {
            self.unverified_wait = self.unverified_wait.saturating_add(tick_delta);
        }
        let actively_streaming_blocks =
            now.saturating_duration_since(last_block_rx) < PEER_SNUB_DISCONNECT_TIMEOUT;
        let threshold = if actively_streaming_blocks {
            unverified_grace
        } else {
            PEER_SNUB_DISCONNECT_TIMEOUT
        };
        !is_complete
            && !peer_choking
            && am_interested
            && has_in_flight_or_expired
            && self.unverified_wait >= threshold
    }
}

/// RAII session counter guard so panics or task aborts never leak `connected_peers` (and the
/// other session counters).
struct ConnectedPeerGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnectedPeerGuard {
    /// Count one more session (caps are enforced by `PeerRegistry`, not by this counter).
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for ConnectedPeerGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII tracker for in-flight `spawn_blocking` storage read/write jobs so archive eviction can
/// drain all active disk workers before unlinking weight directories.
pub(crate) struct IoJobGuard {
    active: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl IoJobGuard {
    pub(crate) fn enter(active: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self { active, notify }
    }
}

impl Drop for IoJobGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// RAII abort guard for `peer_loop`'s reader task.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Build a `.torrent` byte slice by splicing the verbatim verified `raw_info` bytes directly
/// under the `4:info` key (preserving exact v1/v2 infohashes even for non-canonical third-party
/// torrents), alongside optional trackers, WebSeeds, and BEP-52 `piece layers`.
pub(crate) fn build_synthetic_torrent(
    raw_info: &[u8],
    trackers: &[String],
    webseeds: &[String],
    piece_layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>,
) -> Vec<u8> {
    let mut entries: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    if let Some(tr) = trackers.first() {
        entries.insert(b"announce".to_vec(), bencode::encode(&BValue::str(tr)));
    }
    if !trackers.is_empty() {
        let val = BValue::List(
            trackers
                .iter()
                .map(|t| BValue::List(vec![BValue::str(t)]))
                .collect(),
        );
        entries.insert(b"announce-list".to_vec(), bencode::encode(&val));
    }
    entries.insert(b"info".to_vec(), raw_info.to_vec());
    if !piece_layers.is_empty() {
        let mut pl = BTreeMap::new();
        for (root, hashes) in piece_layers {
            let mut raw = Vec::with_capacity(hashes.len() * 32);
            for h in hashes {
                raw.extend_from_slice(h);
            }
            pl.insert(root.to_vec(), BValue::Bytes(raw));
        }
        entries.insert(b"piece layers".to_vec(), bencode::encode(&BValue::Dict(pl)));
    }
    if !webseeds.is_empty() {
        let val = BValue::List(webseeds.iter().map(BValue::str).collect());
        entries.insert(b"url-list".to_vec(), bencode::encode(&val));
    }
    let mut out = Vec::with_capacity(raw_info.len() + 256);
    out.push(b'd');
    for (k, v) in entries {
        out.extend_from_slice(k.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    out.push(b'e');
    out
}

/// Tracks repeated identical `(piece, begin, len)` block requests per peer within a 10s sliding
/// window in strict O(1) time (FIFO ring + HashMap) so a greedy or malicious peer cannot
/// monopolize an honest seeder's upload budget without scanning the map on every block.
#[derive(Default)]
struct PeerRepeatBlockTracker {
    seen: HashMap<(u32, u32, u32), (Instant, u32)>,
    order: VecDeque<(u32, u32, u32)>,
}

impl PeerRepeatBlockTracker {
    fn record_and_check(&mut self, key: (u32, u32, u32), now: Instant) -> bool {
        if let Some(entry) = self.seen.get_mut(&key) {
            if now.saturating_duration_since(entry.0) >= MAX_REPEAT_BLOCK_REQUESTS_WINDOW {
                *entry = (now, 1);
            } else {
                entry.1 = entry.1.saturating_add(1);
            }
            return entry.1 <= MAX_REPEAT_BLOCK_REQUESTS_PER_BLOCK;
        }
        while self.seen.len() >= MAX_TRACKED_REPEAT_BLOCKS_PER_PEER {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            } else {
                self.seen.clear();
                break;
            }
        }
        self.seen.insert(key, (now, 1));
        self.order.push_back(key);
        true
    }
}

/// Compute a fair per-peer upload rate ceiling when multiple peers are connected to a rate-limited
/// seeder (returns `0` / unlimited when global upload is unlimited or only 1 peer is connected).
fn compute_peer_fair_upload_bps(global_rate_bps: u64, connected_peers: usize) -> u64 {
    if global_rate_bps == 0 || connected_peers <= 1 {
        0
    } else {
        (global_rate_bps / connected_peers as u64)
            .max(MIN_FAIR_SHARE_UPLOAD_BPS.min(global_rate_bps))
    }
}

/// RAII per-IP connection counter guard (enforces per-IP caps on non-loopback peers and frees
/// the slot automatically on disconnect/error).
struct IpConnGuard {
    counts: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    ip: Option<IpAddr>,
}

impl IpConnGuard {
    fn try_acquire(
        counts: &Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
        raw_ip: IpAddr,
        max_per_ip: usize,
    ) -> Option<Self> {
        if raw_ip.is_loopback() {
            return Some(Self {
                counts: counts.clone(),
                ip: None,
            });
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= max_per_ip {
            return None;
        }
        *entry += 1;
        Some(Self {
            counts: counts.clone(),
            ip: Some(ip),
        })
    }
}

impl Drop for IpConnGuard {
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

/// Sliding-window byte counter (`TRANSFER_BUCKETS` buckets of `TRANSFER_BUCKET_SECS` seconds).
/// "Value" for slot decisions is bytes actually transferred over a window, never "any single
/// block": one 16 KiB request every 25 seconds must not look like a busy peer.
#[derive(Clone, Debug)]
struct TransferWindow {
    epoch: Instant,
    newest: u64,
    buckets: [u64; TRANSFER_BUCKETS],
}

impl TransferWindow {
    fn new(epoch: Instant) -> Self {
        Self {
            epoch,
            newest: 0,
            buckets: [0; TRANSFER_BUCKETS],
        }
    }

    fn bucket_index(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs() / TRANSFER_BUCKET_SECS
    }

    fn add(&mut self, now: Instant, bytes: u64) {
        let idx = self.bucket_index(now);
        if idx > self.newest {
            let gap = idx - self.newest;
            if gap >= TRANSFER_BUCKETS as u64 {
                self.buckets = [0; TRANSFER_BUCKETS];
            } else {
                for step in 1..=gap {
                    self.buckets[((self.newest + step) % TRANSFER_BUCKETS as u64) as usize] = 0;
                }
            }
            self.newest = idx;
        }
        let slot = (self.newest % TRANSFER_BUCKETS as u64) as usize;
        self.buckets[slot] = self.buckets[slot].saturating_add(bytes);
    }

    /// Bytes recorded during the last `span` (rounded to whole buckets, including the current
    /// partial one), as of `now`.
    fn sum(&self, now: Instant, span: Duration) -> u64 {
        let idx = self.bucket_index(now);
        let want = (span.as_secs() / TRANSFER_BUCKET_SECS).clamp(1, TRANSFER_BUCKETS as u64);
        let mut total = 0u64;
        for back in 0..want {
            let Some(bucket) = idx.checked_sub(back) else {
                break;
            };
            if bucket <= self.newest && self.newest - bucket < TRANSFER_BUCKETS as u64 {
                total =
                    total.saturating_add(self.buckets[(bucket % TRANSFER_BUCKETS as u64) as usize]);
            }
        }
        total
    }
}

/// Diversity group of a peer address for slot accounting: IPv4 /24, IPv6 /48 (the crate's
/// rate-limit normalization). Loopback peers are never grouped (local tests and tooling).
fn peer_prefix_group(ip: IpAddr) -> Option<IpAddr> {
    (!ip.is_loopback()).then(|| crate::dht::diversity_prefix(ip))
}

/// How much a connected peer is worth keeping, by bytes moved over `PEER_VALUE_WINDOW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EvictTier {
    /// Keep-alive only, or a trickle (under `EVICT_IDLE_WINDOW_BYTES` per window).
    Idle,
    /// Transferring, but below the healthy rate.
    Slow,
    /// Transferring at a healthy rate.
    Healthy,
}

fn evict_tier(window_bytes: u64, healthy_window_bytes: u64) -> EvictTier {
    if window_bytes < EVICT_IDLE_WINDOW_BYTES {
        EvictTier::Idle
    } else if window_bytes < healthy_window_bytes.max(EVICT_IDLE_WINDOW_BYTES * 2) {
        EvictTier::Slow
    } else {
        EvictTier::Healthy
    }
}

/// One connected peer as the eviction policy sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EvictionCandidate {
    id: u64,
    /// Diversity group (IPv4 /24, IPv6 /48); `None` for loopback.
    group: Option<IpAddr>,
    /// Age of this session's grace clock: normally the time since it connected (see
    /// `PeerRegistry::admit` for the exceptions).
    connected_for: Duration,
    /// Bytes moved in the value direction over `PEER_VALUE_WINDOW`. Seeding: bytes the peer
    /// downloaded from us (its download rate, not the mere fact that it asked). Leeching:
    /// bytes the peer gave us.
    window_bytes: u64,
}

/// Hysteresis knobs (constants in production; shortened by tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvictionTuning {
    /// A peer is never evicted before it has been connected this long.
    min_connected: Duration,
    /// Minimum spacing between two evictions in one swarm.
    cooldown: Duration,
    /// Minimum spacing before a peer transferring at a healthy rate may be evicted.
    healthy_cooldown: Duration,
    /// Probation age from which a newcomer may ask for an eviction (`PROBATION_EVICT_AFTER`).
    probation_evict_after: Duration,
    /// Probation age at which a newcomer without a regular slot is let go (`PROBATION_MAX`).
    probation_max: Duration,
}

impl Default for EvictionTuning {
    fn default() -> Self {
        Self {
            min_connected: PEER_EVICT_MIN_CONNECTED,
            cooldown: PEER_EVICT_COOLDOWN,
            healthy_cooldown: PEER_EVICT_HEALTHY_COOLDOWN,
            probation_evict_after: PROBATION_EVICT_AFTER,
            probation_max: PROBATION_MAX,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct EvictionRequest {
    tuning: EvictionTuning,
    /// Time since this swarm last evicted a peer for a newcomer (`None`: never).
    since_last_eviction: Option<Duration>,
    /// Highest tier that may be evicted for this newcomer.
    max_tier: EvictTier,
    /// Window bytes from which a peer counts as transferring at a healthy rate.
    healthy_window_bytes: u64,
}

/// Pick the connected peer to disconnect so a newcomer can have its slot, or `None` to keep
/// everybody. `peers` is every regular session of the swarm (they all count for the top-half
/// protection and the group sizes); only peers for which `eligible` holds may be picked (the
/// ones whose departure actually makes room for this newcomer: same IP when its IP is full,
/// same /24 when its /24 is full, inbound when the inbound share is full).
///
/// Rules, in order:
/// * at most one eviction per `cooldown` per swarm;
/// * the top half of the swarm by recent transfer is never evicted (peers that moved nothing
///   are never "top half", and ties are broken deterministically so a set of peers with
///   identical counters cannot all claim protection);
/// * a session whose grace clock is younger than `min_connected` is never evicted;
/// * a peer transferring at a healthy rate is evicted at most once per `healthy_cooldown`, so
///   an oversubscribed swarm rotates slowly instead of churning good peers;
/// * among what is left: lowest tier first, then the prefix group (IPv4 /24, IPv6 /48) holding
///   the most slots, then the fewest bytes, then the longest-connected.
fn choose_eviction_victim(
    peers: &[EvictionCandidate],
    req: &EvictionRequest,
    eligible: impl Fn(&EvictionCandidate) -> bool,
) -> Option<u64> {
    if req
        .since_last_eviction
        .is_some_and(|since| since < req.tuning.cooldown)
    {
        return None;
    }
    let healthy_allowed = req
        .since_last_eviction
        .is_none_or(|since| since >= req.tuning.healthy_cooldown);

    let mut ranked: Vec<&EvictionCandidate> = peers.iter().collect();
    ranked.sort_by(|a, b| {
        b.window_bytes
            .cmp(&a.window_bytes)
            .then(b.connected_for.cmp(&a.connected_for))
            .then(a.id.cmp(&b.id))
    });
    let protected: HashSet<u64> = ranked
        .iter()
        .take(peers.len().div_ceil(2))
        .filter(|p| p.window_bytes > 0)
        .map(|p| p.id)
        .collect();

    let mut group_sizes: HashMap<IpAddr, usize> = HashMap::new();
    for p in peers {
        if let Some(g) = p.group {
            *group_sizes.entry(g).or_insert(0) += 1;
        }
    }

    peers
        .iter()
        .filter(|p| !protected.contains(&p.id))
        .filter(|p| p.connected_for >= req.tuning.min_connected)
        .filter(|p| eligible(p))
        .filter_map(|p| {
            let tier = evict_tier(p.window_bytes, req.healthy_window_bytes);
            if tier > req.max_tier || (tier == EvictTier::Healthy && !healthy_allowed) {
                return None;
            }
            let group_size = p
                .group
                .and_then(|g| group_sizes.get(&g).copied())
                .unwrap_or(1);
            Some((
                (
                    tier,
                    std::cmp::Reverse(group_size),
                    p.window_bytes,
                    std::cmp::Reverse(p.connected_for),
                    p.id,
                ),
                p.id,
            ))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, id)| id)
}

/// Useful-bytes threshold for pressure shedding: `PRESSURE_MIN_USEFUL_BYTES`, scaled down to a
/// quarter of what one session can move during `PRESSURE_IDLE_EVICT_TIMEOUT` at the node's fair
/// share (rate limit / established sessions) in each rate-limited direction, so a throttled
/// node does not classify every peer it serves at its fair share as idle. Never below one block:
/// keep-alive-only sessions are always below it.
fn pressure_min_useful_bytes(upload_bps: u64, download_bps: u64, sessions: usize) -> u64 {
    let sessions = sessions.max(1) as u64;
    let secs = PRESSURE_IDLE_EVICT_TIMEOUT.as_secs();
    let mut threshold = PRESSURE_MIN_USEFUL_BYTES;
    for rate in [upload_bps, download_bps] {
        if rate > 0 {
            threshold = threshold.min(rate.saturating_mul(secs) / sessions / 4);
        }
    }
    threshold.max(BLOCK_SIZE as u64)
}

/// May an inbound session be dropped because the node-wide inbound pool is under pressure?
/// Only sessions that have been around for `PRESSURE_IDLE_EVICT_TIMEOUT` and moved (in either
/// direction) less than `min_useful_bytes` during that time: keep-alive-only and slow-trickle
/// sessions, whichever swarm they sit in and however empty that swarm is. The pool sheds at
/// most one of them per `PRESSURE_SHED_INTERVAL` (`InboundPool::try_claim_shed`).
fn pressure_idle_evictable(
    pool_under_pressure: bool,
    session_age: Duration,
    recent_transfer_bytes: u64,
    min_useful_bytes: u64,
) -> bool {
    pool_under_pressure
        && session_age >= PRESSURE_IDLE_EVICT_TIMEOUT
        && recent_transfer_bytes < min_useful_bytes
}

/// Fired when a session loses its slot (evicted for a newcomer, or displaced from probation).
/// The session's message loop and every one of its socket writes watch it, so a victim that
/// reads slowly cannot hold on to its slot for a whole write timeout.
#[derive(Default)]
struct EvictSignal {
    fired: AtomicBool,
    notify: Notify,
}

impl EvictSignal {
    fn fire(&self) {
        if !self.fired.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    fn is_fired(&self) -> bool {
        self.fired.load(Ordering::Acquire)
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_fired() {
                return;
            }
            notified.await;
        }
    }
}

fn evicted_error() -> BtError {
    BtError::Protocol("evicted: lowest-value peer makes room for a newcomer".into())
}

/// What makes a peer session stop waiting on its socket: swarm shutdown or losing its slot.
struct PeerStop {
    shutdown: watch::Receiver<bool>,
    evicted: Arc<EvictSignal>,
}

impl PeerStop {
    fn stopped_now(&self) -> Option<BtError> {
        if *self.shutdown.borrow() {
            Some(BtError::Protocol("swarm shutting down".into()))
        } else if self.evicted.is_fired() {
            Some(evicted_error())
        } else {
            None
        }
    }

    async fn stopped(&mut self) -> BtError {
        tokio::select! {
            _ = wait_shutdown(&mut self.shutdown) => {
                BtError::Protocol("swarm shutting down".into())
            }
            _ = self.evicted.wait() => evicted_error(),
        }
    }
}

struct PeerSlot {
    addr: SocketAddr,
    is_inbound: bool,
    /// Start of this session's grace clock (see `PeerRegistry::admit`).
    grace_from: Instant,
    /// The session's address bucket was evicted recently: it gets no grace period at all.
    grace_denied: bool,
    /// `Some(since)` while the session is on probation (admitted above a cap).
    probation_since: Option<Instant>,
    up: TransferWindow,
    down: TransferWindow,
    evicted: Arc<EvictSignal>,
}

/// What the registry remembers about one address bucket (IPv4 address / IPv6 /48).
struct BucketMemory {
    /// Start of the bucket's current (or most recent) continuous presence in the swarm.
    present_since: Instant,
    last_seen: Instant,
    live: usize,
    /// When a session of this bucket was last evicted for a newcomer.
    evicted_at: Option<Instant>,
    /// When a newcomer of this bucket last caused an eviction.
    triggered_at: Option<Instant>,
}

impl BucketMemory {
    fn forgettable(&self, now: Instant) -> bool {
        let recent = |at: Option<Instant>| {
            at.is_some_and(|t| now.saturating_duration_since(t) < PEER_SLOT_GRACE_MEMORY)
        };
        self.live == 0
            && now.saturating_duration_since(self.last_seen) > PEER_PRESENCE_GAP
            && !recent(self.evicted_at)
            && !recent(self.triggered_at)
    }
}

/// Caps on regular (non-probation) sessions of one swarm.
#[derive(Clone, Copy, Debug)]
struct SlotLimits {
    max_peers: usize,
    max_inbound: usize,
}

/// Who may be evicted for a probation session of this swarm.
#[derive(Clone, Copy, Debug)]
struct EvictionPolicy {
    /// Value direction: bytes the peer downloaded from us (seeding) or gave us (leeching).
    seeding: bool,
    /// Highest tier that may be evicted.
    max_tier: EvictTier,
    healthy_window_bytes: u64,
}

/// A session admitted by `PeerRegistry::admit`.
struct Admitted {
    id: u64,
    evicted: Arc<EvictSignal>,
    probation: bool,
    /// A stale probation session that had to make room for this one.
    displaced: Option<u64>,
}

/// Outcome of `PeerRegistry::promote` for a probation session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Promotion {
    /// The session holds a regular slot (it already did, or one was free).
    Regular,
    /// The session holds the regular slot of this peer, evicted for it just now.
    Evicted(u64),
    /// Still on probation.
    Waiting,
    /// Probation is over without a regular slot (or the session lost it): disconnect.
    Expired,
}

/// Address bucket a non-loopback peer is accounted under (IPv4 address, IPv6 /48).
fn rate_bucket(ip: IpAddr) -> Option<IpAddr> {
    (!ip.is_loopback()).then(|| crate::webseed::normalize_rate_limit_ip(ip))
}

/// Group a peer is capped under by `MAX_PEERS_PER_PREFIX_PER_SWARM`: the IPv4 /24 (IPv6 /48,
/// which the per-IP cap already limits harder). Loopback and private/LAN ranges are exempt:
/// they are not reachable by internet Sybils and legitimately host whole clusters.
fn capped_prefix(ip: IpAddr) -> Option<IpAddr> {
    if crate::webseed::is_non_public_ip(ip) {
        None
    } else {
        peer_prefix_group(ip)
    }
}

/// Per-swarm registry of connected peer sessions: who holds a slot (regular or on probation),
/// since when, and how many bytes moved recently. Sole source of the per-swarm, inbound-share,
/// per-IP and per-prefix caps and of every eviction decision.
///
/// A newcomer that does not fit under the caps is admitted on probation (up to
/// `PROBATION_SLOTS_PER_SWARM`, one per address bucket and per /24) and served at once. Only a
/// probation session that is still connected after `probation_evict_after` may evict anybody,
/// and the slot it frees goes straight to that session; the swarm-wide eviction cooldown starts
/// at that moment. A newcomer that leaves early (a storage challenge, or somebody who
/// handshakes and hangs up) costs nobody their slot.
#[derive(Default)]
struct PeerRegistry {
    next_id: u64,
    slots: HashMap<u64, PeerSlot>,
    last_eviction: Option<Instant>,
    buckets: HashMap<IpAddr, BucketMemory>,
    tuning: EvictionTuning,
}

impl PeerRegistry {
    /// Sessions that still hold their slot (not evicted or displaced).
    fn active(&self) -> impl Iterator<Item = (&u64, &PeerSlot)> {
        self.slots.iter().filter(|(_, s)| !s.evicted.is_fired())
    }

    /// Would `addr` fit in a regular slot if the sessions in `without` were gone? Checks the
    /// swarm and inbound-share caps (regular sessions) and the per-IP and per-/24 caps (every
    /// session that holds a slot, probation included).
    fn fits_regular(
        &self,
        addr: SocketAddr,
        is_inbound: bool,
        limits: SlotLimits,
        without: &[u64],
    ) -> bool {
        let bucket = rate_bucket(addr.ip());
        let prefix = capped_prefix(addr.ip());
        let (mut regular, mut regular_inbound, mut same_ip, mut same_prefix) = (0, 0, 0, 0);
        for (id, s) in self.active() {
            if without.contains(id) {
                continue;
            }
            if s.probation_since.is_none() {
                regular += 1;
                if s.is_inbound {
                    regular_inbound += 1;
                }
            }
            if bucket.is_some() && rate_bucket(s.addr.ip()) == bucket {
                same_ip += 1;
            }
            if prefix.is_some() && capped_prefix(s.addr.ip()) == prefix {
                same_prefix += 1;
            }
        }
        regular < limits.max_peers
            && (!is_inbound || regular_inbound < limits.max_inbound)
            && same_ip < MAX_PEERS_PER_IP_PER_SWARM
            && same_prefix < MAX_PEERS_PER_PREFIX_PER_SWARM
    }

    /// Room on probation for `addr`: `None` if there is none, else the stale probation session
    /// (if any) that has to make room. A probation session younger than `probation_evict_after`
    /// is never displaced; an older one has had its chance to find a regular slot.
    fn probation_room(&self, addr: SocketAddr, now: Instant) -> Option<Option<u64>> {
        let bucket = rate_bucket(addr.ip());
        let prefix = capped_prefix(addr.ip());
        let stale = |since: Instant| {
            now.saturating_duration_since(since) >= self.tuning.probation_evict_after
        };
        let mut others: Vec<(u64, Instant)> = Vec::new();
        let mut same_group = None;
        for (&id, s) in self.active() {
            let Some(since) = s.probation_since else {
                continue;
            };
            let conflicts = (bucket.is_some() && rate_bucket(s.addr.ip()) == bucket)
                || (prefix.is_some() && capped_prefix(s.addr.ip()) == prefix);
            if !conflicts {
                others.push((id, since));
            } else if stale(since) {
                // At most one: probation is limited to one session per bucket and per /24.
                same_group = Some(id);
            } else {
                return None;
            }
        }
        if same_group.is_some() || others.len() < PROBATION_SLOTS_PER_SWARM {
            return Some(same_group);
        }
        others
            .into_iter()
            .filter(|&(_, since)| stale(since))
            .min_by_key(|&(id, since)| (since, id))
            .map(|(id, _)| Some(id))
    }

    /// Admit a session that completed the BitTorrent handshake: into a regular slot if it fits
    /// under every cap, else on probation if `allow_probation` and there is room, else `None`.
    ///
    /// Grace (protection from eviction for `min_connected`) is per session: its clock starts
    /// when it connects, except that a bucket which was present until less than
    /// `PEER_PRESENCE_GAP` ago continues that presence's clock, and a bucket that was evicted
    /// during the last `PEER_SLOT_GRACE_MEMORY` gets no grace at all.
    fn admit(
        &mut self,
        addr: SocketAddr,
        is_inbound: bool,
        allow_probation: bool,
        limits: SlotLimits,
        now: Instant,
    ) -> Option<Admitted> {
        let (probation, displaced) = if self.fits_regular(addr, is_inbound, limits, &[]) {
            (false, None)
        } else if allow_probation {
            (true, self.probation_room(addr, now)?)
        } else {
            return None;
        };
        if let Some(slot) = displaced.and_then(|d| self.slots.get(&d)) {
            slot.evicted.fire();
        }
        let (grace_from, grace_denied) = self.open_bucket(addr, now);
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let evicted = Arc::new(EvictSignal::default());
        self.slots.insert(
            id,
            PeerSlot {
                addr,
                is_inbound,
                grace_from,
                grace_denied,
                probation_since: probation.then_some(now),
                up: TransferWindow::new(now),
                down: TransferWindow::new(now),
                evicted: evicted.clone(),
            },
        );
        Some(Admitted {
            id,
            evicted,
            probation,
            displaced,
        })
    }

    /// Note a new session of `addr`'s bucket; returns its grace clock start and whether grace
    /// is denied (see `admit`).
    fn open_bucket(&mut self, addr: SocketAddr, now: Instant) -> (Instant, bool) {
        let Some(key) = rate_bucket(addr.ip()) else {
            return (now, false);
        };
        if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_SLOT_GRACE_ENTRIES {
            self.buckets.retain(|_, b| !b.forgettable(now));
            if self.buckets.len() >= MAX_SLOT_GRACE_ENTRIES {
                let oldest = self
                    .buckets
                    .iter()
                    .filter(|(_, b)| b.live == 0)
                    .min_by_key(|(_, b)| b.last_seen)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.buckets.remove(&k);
                }
            }
        }
        let b = self.buckets.entry(key).or_insert(BucketMemory {
            present_since: now,
            last_seen: now,
            live: 0,
            evicted_at: None,
            triggered_at: None,
        });
        if b.live == 0 && now.saturating_duration_since(b.last_seen) > PEER_PRESENCE_GAP {
            b.present_since = now;
        }
        b.live += 1;
        b.last_seen = now;
        let denied = b
            .evicted_at
            .is_some_and(|t| now.saturating_duration_since(t) < PEER_SLOT_GRACE_MEMORY);
        (b.present_since, denied)
    }

    fn release(&mut self, id: u64, now: Instant) {
        let Some(slot) = self.slots.remove(&id) else {
            return;
        };
        if let Some(b) = rate_bucket(slot.addr.ip()).and_then(|k| self.buckets.get_mut(&k)) {
            b.live = b.live.saturating_sub(1);
            b.last_seen = now;
        }
    }

    fn note_transfer(&mut self, id: u64, now: Instant, uploaded: u64, downloaded: u64) {
        if let Some(slot) = self.slots.get_mut(&id) {
            if uploaded > 0 {
                slot.up.add(now, uploaded);
            }
            if downloaded > 0 {
                slot.down.add(now, downloaded);
            }
        }
    }

    /// Bytes moved in either direction by session `id` during the last `span`.
    fn recent_transfer(&self, id: u64, now: Instant, span: Duration) -> u64 {
        self.slots.get(&id).map_or(0, |s| {
            s.up.sum(now, span).saturating_add(s.down.sum(now, span))
        })
    }

    /// Regular sessions that still hold their slot, as the eviction policy sees them.
    fn candidates(&self, now: Instant, seeding: bool) -> Vec<EvictionCandidate> {
        self.active()
            .filter(|(_, s)| s.probation_since.is_none())
            .map(|(&id, s)| {
                let mut connected_for = now.saturating_duration_since(s.grace_from);
                if s.grace_denied {
                    connected_for = connected_for.saturating_add(self.tuning.min_connected);
                }
                EvictionCandidate {
                    id,
                    group: peer_prefix_group(s.addr.ip()),
                    connected_for,
                    window_bytes: if seeding {
                        s.up.sum(now, PEER_VALUE_WINDOW)
                    } else {
                        s.down.sum(now, PEER_VALUE_WINDOW)
                    },
                }
            })
            .collect()
    }

    fn eviction_request(&self, now: Instant, policy: EvictionPolicy) -> EvictionRequest {
        EvictionRequest {
            tuning: self.tuning,
            since_last_eviction: self
                .last_eviction
                .map(|at| now.saturating_duration_since(at)),
            max_tier: policy.max_tier,
            healthy_window_bytes: policy.healthy_window_bytes,
        }
    }

    /// Is there a regular session the policy would evict right now? (Probe dials.)
    fn has_victim(&self, now: Instant, policy: EvictionPolicy) -> bool {
        choose_eviction_victim(
            &self.candidates(now, policy.seeding),
            &self.eviction_request(now, policy),
            |_| true,
        )
        .is_some()
    }

    /// Settle a probation session: give it a regular slot if one is free; once it has been on
    /// probation for `probation_evict_after`, evict for it the lowest-value peer whose
    /// departure makes room (subject to `choose_eviction_victim`, and at most one eviction per
    /// bucket per `PEER_SLOT_GRACE_MEMORY`); let it go after `probation_max`.
    fn promote(
        &mut self,
        id: u64,
        limits: SlotLimits,
        policy: Option<EvictionPolicy>,
        now: Instant,
    ) -> Promotion {
        let Some(slot) = self.slots.get(&id) else {
            return Promotion::Expired;
        };
        let Some(since) = slot.probation_since else {
            return Promotion::Regular;
        };
        if slot.evicted.is_fired() {
            return Promotion::Expired;
        }
        let (addr, is_inbound) = (slot.addr, slot.is_inbound);
        let age = now.saturating_duration_since(since);
        let mut victim = None;
        if !self.fits_regular(addr, is_inbound, limits, &[id]) {
            let bucket = rate_bucket(addr.ip());
            let may_trigger = bucket
                .and_then(|k| self.buckets.get(&k))
                .and_then(|b| b.triggered_at)
                .is_none_or(|t| now.saturating_duration_since(t) >= PEER_SLOT_GRACE_MEMORY);
            let chosen = policy
                .filter(|_| may_trigger && age >= self.tuning.probation_evict_after)
                .and_then(|policy| {
                    choose_eviction_victim(
                        &self.candidates(now, policy.seeding),
                        &self.eviction_request(now, policy),
                        |c| self.fits_regular(addr, is_inbound, limits, &[id, c.id]),
                    )
                });
            let Some(v) = chosen else {
                return if age >= self.tuning.probation_max {
                    Promotion::Expired
                } else {
                    Promotion::Waiting
                };
            };
            self.last_eviction = Some(now);
            if let Some(victim_slot) = self.slots.get(&v) {
                victim_slot.evicted.fire();
                let victim_bucket = rate_bucket(victim_slot.addr.ip());
                if let Some(b) = victim_bucket.and_then(|k| self.buckets.get_mut(&k)) {
                    b.evicted_at = Some(now);
                }
            }
            if let Some(b) = bucket.and_then(|k| self.buckets.get_mut(&k)) {
                b.triggered_at = Some(now);
            }
            victim = Some(v);
        }
        if let Some(slot) = self.slots.get_mut(&id) {
            slot.probation_since = None;
        }
        victim.map_or(Promotion::Regular, Promotion::Evicted)
    }
}

/// RAII registration of one peer session in its swarm's `PeerRegistry`.
struct PeerSlotGuard {
    registry: Arc<std::sync::Mutex<PeerRegistry>>,
    id: u64,
    evicted: Arc<EvictSignal>,
}

impl PeerSlotGuard {
    /// Admit a session (see `PeerRegistry::admit`); returns the guard, whether the session is
    /// on probation, and the probation session displaced for it (to be kicked).
    fn admit(
        registry: &Arc<std::sync::Mutex<PeerRegistry>>,
        addr: SocketAddr,
        is_inbound: bool,
        allow_probation: bool,
        limits: SlotLimits,
    ) -> Option<(Self, bool, Option<u64>)> {
        let admitted = registry.lock().unwrap_or_else(|e| e.into_inner()).admit(
            addr,
            is_inbound,
            allow_probation,
            limits,
            Instant::now(),
        )?;
        Some((
            Self {
                registry: registry.clone(),
                id: admitted.id,
                evicted: admitted.evicted,
            },
            admitted.probation,
            admitted.displaced,
        ))
    }

    fn note_uploaded(&self, bytes: u64) {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .note_transfer(self.id, Instant::now(), bytes, 0);
    }

    fn note_downloaded(&self, bytes: u64) {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .note_transfer(self.id, Instant::now(), 0, bytes);
    }

    fn recent_transfer(&self, now: Instant, span: Duration) -> u64 {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent_transfer(self.id, now, span)
    }

    fn promote(&self, limits: SlotLimits, policy: Option<EvictionPolicy>) -> Promotion {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .promote(self.id, limits, policy, Instant::now())
    }

    fn is_evicted(&self) -> bool {
        self.evicted.is_fired()
    }
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(self.id, Instant::now());
    }
}

/// One of the node-wide inbound connection permit pools (TCP or uTP).
#[derive(Clone, Copy)]
struct InboundPresence {
    present_since: Instant,
    last_seen: Instant,
    live: usize,
    shed_at: Option<Instant>,
}

const MAX_INBOUND_PRESENCE_ENTRIES: usize = 1024;

struct InboundSessionGuard {
    _established: ConnectedPeerGuard,
    pool: Arc<InboundPool>,
    ip_bucket: IpAddr,
}

impl Drop for InboundSessionGuard {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut presence = self.pool.presence.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = presence.get_mut(&self.ip_bucket) {
            entry.live = entry.live.saturating_sub(1);
            entry.last_seen = now;
        }
    }
}

struct InboundPool {
    sem: Arc<Semaphore>,
    capacity: usize,
    /// Sessions of this pool past the BitTorrent handshake and slot admission. Only these count
    /// towards pressure: a connection that never completes a handshake holds a permit for at
    /// most the 5 s handshake timeout and must not be able to get real sessions shed.
    established: Arc<AtomicUsize>,
    last_shed: std::sync::Mutex<Option<Instant>>,
    /// Connections of this pool still waiting for the peer's BitTorrent handshake, oldest first.
    awaiting_handshake: std::sync::Mutex<AwaitingHandshakes>,
    /// Per-normalized-IP continuous presence memory across reconnects so reconnecting right
    /// before `PRESSURE_IDLE_EVICT_TIMEOUT` cannot reset pressure-shedding grace.
    presence: std::sync::Mutex<HashMap<IpAddr, InboundPresence>>,
}

/// See `InboundPool::evict_stale_handshake`.
#[derive(Default)]
struct AwaitingHandshakes {
    next_id: u64,
    entries: BTreeMap<u64, (Instant, Arc<tokio::sync::Notify>)>,
}

/// Leaves `InboundPool::awaiting_handshake` when the handshake is read, fails or is evicted.
struct AwaitingHandshakeGuard {
    pool: Arc<InboundPool>,
    id: u64,
    evicted: Arc<tokio::sync::Notify>,
}

impl Drop for AwaitingHandshakeGuard {
    fn drop(&mut self) {
        self.pool
            .awaiting_handshake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .remove(&self.id);
    }
}

impl InboundPool {
    fn new(capacity: usize) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(capacity)),
            capacity,
            established: Arc::new(AtomicUsize::new(0)),
            last_shed: std::sync::Mutex::new(None),
            awaiting_handshake: std::sync::Mutex::new(AwaitingHandshakes::default()),
            presence: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn await_handshake(self: &Arc<Self>, now: Instant) -> AwaitingHandshakeGuard {
        let evicted = Arc::new(tokio::sync::Notify::new());
        let mut table = self
            .awaiting_handshake
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let id = table.next_id;
        table.next_id += 1;
        table.entries.insert(id, (now, evicted.clone()));
        AwaitingHandshakeGuard {
            pool: self.clone(),
            id,
            evicted,
        }
    }

    /// With the pool full, end the connection that has waited longest for a handshake, if it has
    /// waited `HANDSHAKE_EVICT_MIN_AGE`; its permit comes back as it unwinds. Otherwise
    /// connections that never send a handshake could hold every permit for the whole handshake
    /// timeout, a few dozen addresses could keep it so, and every new peer would be turned away.
    /// An honest peer sends its handshake within a round trip, well inside that age.
    fn evict_stale_handshake(&self, now: Instant) -> bool {
        let mut table = self
            .awaiting_handshake
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some((&id, &(since, _))) = table.entries.iter().next() else {
            return false;
        };
        if now.saturating_duration_since(since) < HANDSHAKE_EVICT_MIN_AGE {
            return false;
        }
        if let Some((_, evicted)) = table.entries.remove(&id) {
            evicted.notify_one();
        }
        true
    }

    fn enter_session(&self) -> ConnectedPeerGuard {
        ConnectedPeerGuard::enter(self.established.clone())
    }

    fn enter_session_for(self: &Arc<Self>, raw_ip: IpAddr, now: Instant) -> InboundSessionGuard {
        let ip_bucket = crate::webseed::normalize_rate_limit_ip(raw_ip);
        {
            let mut presence = self.presence.lock().unwrap_or_else(|e| e.into_inner());
            if presence.len() >= MAX_INBOUND_PRESENCE_ENTRIES && !presence.contains_key(&ip_bucket)
            {
                presence.retain(|_, p| {
                    p.live > 0
                        || now.saturating_duration_since(p.last_seen) < PRESSURE_IDLE_EVICT_TIMEOUT
                });
                if presence.len() >= MAX_INBOUND_PRESENCE_ENTRIES {
                    if let Some(oldest) = presence
                        .iter()
                        .filter(|(_, p)| p.live == 0)
                        .min_by_key(|(_, p)| p.last_seen)
                        .map(|(k, _)| *k)
                    {
                        presence.remove(&oldest);
                    }
                }
            }
            match presence.get_mut(&ip_bucket) {
                Some(entry) => {
                    if entry.live == 0
                        && now.saturating_duration_since(entry.last_seen) > PEER_PRESENCE_GAP
                    {
                        entry.present_since = now;
                    }
                    entry.live = entry.live.saturating_add(1);
                    entry.last_seen = now;
                }
                None => {
                    presence.insert(
                        ip_bucket,
                        InboundPresence {
                            present_since: now,
                            last_seen: now,
                            live: 1,
                            shed_at: None,
                        },
                    );
                }
            }
        }
        InboundSessionGuard {
            _established: self.enter_session(),
            pool: self.clone(),
            ip_bucket,
        }
    }

    fn presence_age(&self, raw_ip: IpAddr, now: Instant, session_started: Instant) -> Duration {
        let ip_bucket = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let presence = self.presence.lock().unwrap_or_else(|e| e.into_inner());
        let session_age = now.saturating_duration_since(session_started);
        let Some(entry) = presence.get(&ip_bucket) else {
            return session_age;
        };
        if entry
            .shed_at
            .is_some_and(|at| now.saturating_duration_since(at) < PRESSURE_IDLE_EVICT_TIMEOUT)
        {
            return PRESSURE_IDLE_EVICT_TIMEOUT;
        }
        now.saturating_duration_since(entry.present_since)
            .max(session_age)
    }

    fn mark_shed(&self, raw_ip: IpAddr, now: Instant) {
        let ip_bucket = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let mut presence = self.presence.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = presence.get_mut(&ip_bucket) {
            entry.shed_at = Some(now);
        }
    }

    /// At least `INBOUND_PRESSURE_NUM / INBOUND_PRESSURE_DEN` of the pool is held by
    /// established sessions.
    fn under_pressure(&self) -> bool {
        let used = self.established.load(Ordering::Acquire);
        used * INBOUND_PRESSURE_DEN >= self.capacity * INBOUND_PRESSURE_NUM
    }

    /// Claim the pool's one shed per `PRESSURE_SHED_INTERVAL`: idle sessions are dropped one at
    /// a time, and shedding stops as soon as the pressure is gone.
    fn try_claim_shed(&self, now: Instant) -> bool {
        let mut last = self.last_shed.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|at| now.saturating_duration_since(at) < PRESSURE_SHED_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }
}

/// What the accept loop knows about an inbound connection.
#[derive(Default)]
struct InboundConn {
    /// The node-wide permit pool this connection occupies.
    pool: Option<Arc<InboundPool>>,
    /// True when the inbound connection completed a PQ TLS 1.3 handshake (`0x16`).
    is_encrypted: bool,
    /// Verified Ed25519 public key from the peer's mutual-TLS client certificate, if presented.
    peer_tls_pubkey: Option<[u8; 32]>,
}

/// Everything `peer_loop` needs to know about the session it runs.
struct PeerSessionCtx {
    is_inbound: bool,
    slot: PeerSlotGuard,
    on_probation: bool,
    inbound_pool: Option<Arc<InboundPool>>,
}

/// Slots reserved for a peer session before it starts.
struct SessionGuards {
    _conn: ConnectedPeerGuard,
    slot: PeerSlotGuard,
    on_probation: bool,
    inbound_pool: Option<Arc<InboundPool>>,
}

/// Uncached BEP-52 leaf-hash computes a session has been answered for but not yet charged to
/// the upload limiters. The reply goes out first (a storage challenge's per-block deadline
/// starts at its `HashRequest`); the cost is charged to the session's later uploads once the
/// debt is `HASH_DEBT_GRACE` old, and in full before a compute that would take the session past
/// `HASH_DEBT_MAX_COMPUTES` unpaid computes. Over a session's life at most
/// `HASH_DEBT_MAX_COMPUTES` computes go uncharged, so the long-run rate stays bounded.
#[derive(Default)]
struct HashComputeDebt {
    owed: usize,
    computes: u32,
    oldest: Option<Instant>,
}

impl HashComputeDebt {
    /// Bytes to charge before computing another uncached piece.
    fn due_before_compute(&mut self) -> usize {
        if self.computes >= HASH_DEBT_MAX_COMPUTES {
            self.take()
        } else {
            0
        }
    }

    fn record(&mut self, cost: usize, now: Instant) {
        self.owed = self.owed.saturating_add(cost);
        self.computes = self.computes.saturating_add(1);
        self.oldest.get_or_insert(now);
    }

    /// Bytes to add to the charge of an upload made at `now`.
    fn due_with_upload(&mut self, now: Instant) -> usize {
        if self
            .oldest
            .is_some_and(|at| now.saturating_duration_since(at) >= HASH_DEBT_GRACE)
        {
            self.take()
        } else {
            0
        }
    }

    fn take(&mut self) -> usize {
        self.computes = 0;
        self.oldest = None;
        std::mem::take(&mut self.owed)
    }
}

/// A peer counts toward the split of the upload rate while it asked for data this recently.
const ACTIVE_UPLOADER_WINDOW: Duration = Duration::from_secs(5);

/// Sessions of one swarm that asked for data within [`ACTIVE_UPLOADER_WINDOW`]. The upload rate
/// is split among these only: a connected peer that requests nothing (idle, or parked on a
/// slot) takes no share, so idle connections cannot slow the peers that do download.
#[derive(Default)]
struct ActiveUploaders {
    last_request: HashMap<u64, Instant>,
}

impl ActiveUploaders {
    /// Note that `session_id` is asking for data now and return how many sessions, it
    /// included, asked within the window. Linear in the swarm's sessions, which are capped.
    fn touch(&mut self, session_id: u64, now: Instant) -> usize {
        self.last_request.insert(session_id, now);
        self.last_request
            .retain(|_, at| now.saturating_duration_since(*at) < ACTIVE_UPLOADER_WINDOW);
        self.last_request.len()
    }

    /// Return the current active uploader count (including `session_id` if not already counted)
    /// WITHOUT registering `session_id` in the window, so rejected metadata/hash requests or
    /// non-data control probes cannot dilute honest leechers' upload share.
    fn active_count_without_touch(&mut self, session_id: u64, now: Instant) -> usize {
        self.last_request
            .retain(|_, at| now.saturating_duration_since(*at) < ACTIVE_UPLOADER_WINDOW);
        let base = self.last_request.len();
        if self.last_request.contains_key(&session_id) {
            base.max(1)
        } else {
            base.saturating_add(1)
        }
    }
}

/// Token bucket for [`UNPAID_HASH_COMPUTES_PER_SEC`] / [`UNPAID_HASH_COMPUTES_BURST`].
struct UnpaidComputeAllowance {
    tokens: f64,
    last: Instant,
}

impl UnpaidComputeAllowance {
    fn new(now: Instant) -> Self {
        Self {
            tokens: UNPAID_HASH_COMPUTES_BURST,
            last: now,
        }
    }

    fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens =
            (self.tokens + elapsed * UNPAID_HASH_COMPUTES_PER_SEC).min(UNPAID_HASH_COMPUTES_BURST);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-source rate limit for `pipe_id` seeder identity proofs (each one costs an Ed25519
/// signature with the node identity key). Fixed one-minute window per normalized address
/// bucket. The table is bounded, but it never fails closed: when it is full of live windows
/// the oldest window is forgotten (signing is cheap; refusing unseen sources would refuse the
/// control plane's verifier during a flood of proof requests from many addresses).
#[derive(Default)]
struct SeederProofLimiter {
    windows: HashMap<IpAddr, (Instant, u32)>,
}

impl SeederProofLimiter {
    fn allow(&mut self, raw_ip: IpAddr, now: Instant) -> bool {
        if raw_ip.is_loopback() {
            return true;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        if let Some(entry) = self.windows.get_mut(&ip) {
            if now.saturating_duration_since(entry.0) >= SEEDER_PROOF_RATE_WINDOW {
                *entry = (now, 1);
                return true;
            }
            if entry.1 >= MAX_SEEDER_PROOFS_PER_IP_PER_WINDOW {
                return false;
            }
            entry.1 += 1;
            return true;
        }
        if self.windows.len() >= MAX_SEEDER_PROOF_TRACKED_IPS {
            self.windows.retain(|_, (start, _)| {
                now.saturating_duration_since(*start) < SEEDER_PROOF_RATE_WINDOW
            });
            if self.windows.len() >= MAX_SEEDER_PROOF_TRACKED_IPS {
                let oldest = self
                    .windows
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.windows.remove(&k);
                }
            }
        }
        self.windows.insert(ip, (now, 1));
        true
    }
}

/// State shared by every swarm of one `SwarmNode`.
#[derive(Default)]
struct NodeShared {
    /// Node identity key used to answer `pipe_id` seeder identity proofs. Unset for CLI pull
    /// clients and tests, which then neither advertise nor answer the extension.
    identity_key: std::sync::OnceLock<Arc<SigningKey>>,
    proof_limiter: std::sync::Mutex<SeederProofLimiter>,
    /// Established peer sessions across every swarm of the node (fair-share scaling of the
    /// pressure-shedding threshold).
    sessions: Arc<AtomicUsize>,
}

impl NodeShared {
    fn identity_key(&self) -> Option<Arc<SigningKey>> {
        self.identity_key.get().cloned()
    }

    fn allow_seeder_proof(&self, raw_ip: IpAddr) -> bool {
        self.proof_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow(raw_ip, Instant::now())
    }
}

#[derive(Clone, Debug)]
pub struct SwarmConfig {
    pub allow_webseed: bool,
    pub allow_insecure_loopback_webseed: bool,
    pub webseed_grace: Duration,
    pub webseed_concurrency: usize,
    pub webseed_lease: Option<WebSeedLease>,
    pub max_peers_per_swarm: usize,
    pub prefer_utp: bool,
    /// Peer wire encryption policy (`Plaintext`, `Prefer` PQ TLS 1.3 with plaintext fallback, or
    /// `Require` PQ TLS 1.3 only).
    pub peer_encryption: PeerEncryptionMode,
    /// Optional mutual-TLS Ed25519 peer allowlist for private/team swarms. When non-empty, only
    /// PQ TLS 1.3 peers whose verified Ed25519 certificate pubkey is in this set may connect.
    pub allowed_peer_pubkeys: HashSet<[u8; 32]>,
    /// Open existing weights strictly read-only without creating files or `.pipe-bt-resume.json`
    /// inside the source directory (used by `pipe bt share --foreground`).
    pub read_only_seed: bool,
}

impl Default for SwarmConfig {
    fn default() -> Self {
        Self {
            allow_webseed: true,
            allow_insecure_loopback_webseed: false,
            webseed_grace: Duration::from_millis(1200),
            webseed_concurrency: 4,
            webseed_lease: None,
            max_peers_per_swarm: 32,
            prefer_utp: false,
            peer_encryption: PeerEncryptionMode::Plaintext,
            allowed_peer_pubkeys: HashSet::new(),
            read_only_seed: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SwarmStats {
    pub name: String,
    pub infohash_v2: Option<String>,
    pub infohash_v1: Option<String>,
    pub total_pieces: usize,
    pub wanted_pieces: usize,
    pub have_pieces: usize,
    pub bytes_verified: u64,
    pub bytes_wanted: u64,
    pub complete: bool,
    pub connected_peers: usize,
    pub encrypted_peers: usize,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub bytes_from_p2p: u64,
    pub bytes_from_webseed: u64,
    pub ttfb_ms: Option<u32>,
    pub peers_connected_max: usize,
    pub webseed_rate_limited: bool,
}

/// O(1) per-IP inbound TCP/uTP handshake rate limiter protecting `dispatch_inbound` against
/// rapid connect-and-close handshake storms from non-loopback IPs.
#[derive(Default)]
struct InboundHandshakeLimiter {
    rates: HashMap<IpAddr, (Instant, u32)>,
    order: VecDeque<IpAddr>,
}

impl InboundHandshakeLimiter {
    fn allow(&mut self, raw_ip: IpAddr, now: Instant) -> bool {
        if raw_ip.is_loopback() {
            return true;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        if let Some(entry) = self.rates.get_mut(&ip) {
            if now.saturating_duration_since(entry.0) >= Duration::from_secs(1) {
                *entry = (now, 1);
            } else {
                entry.1 = entry.1.saturating_add(1);
            }
            return entry.1 <= MAX_INBOUND_HANDSHAKES_PER_IP_PER_SEC;
        }
        while self.rates.len() >= MAX_INBOUND_HANDSHAKE_TRACKED_IPS {
            if let Some(old) = self.order.pop_front() {
                self.rates.remove(&old);
            } else {
                self.rates.clear();
                break;
            }
        }
        self.rates.insert(ip, (now, 1));
        self.order.push_back(ip);
        true
    }
}

/// Bounded FIFO cache of handshake-verified peers for outbound PEX gossip.
/// Unverified PEX candidates are never inserted here until a real BitTorrent handshake succeeds,
/// and non-loopback peers are capped to 1 listening address per normalized IP (`/48` for IPv6)
/// so one host opening many ephemeral connections cannot poison outbound peer discovery.
#[derive(Default)]
struct VerifiedPeerCache {
    set: HashSet<SocketAddr>,
    order: VecDeque<SocketAddr>,
    by_ip: HashMap<IpAddr, SocketAddr>,
}

impl VerifiedPeerCache {
    fn insert(&mut self, addr: SocketAddr) {
        if addr.port() == 0 {
            return;
        }
        if !addr.ip().is_loopback() {
            let norm_ip = crate::webseed::normalize_rate_limit_ip(addr.ip());
            if let Some(&prev) = self.by_ip.get(&norm_ip) {
                if prev == addr {
                    return;
                }
                self.set.remove(&prev);
            }
            self.by_ip.insert(norm_ip, addr);
        }
        if !self.set.insert(addr) {
            return;
        }
        self.order.push_back(addr);
        while self.set.len() > MAX_KNOWN_PEERS_PER_SWARM {
            if let Some(evicted) = self.order.pop_front() {
                if self.set.remove(&evicted) && !evicted.ip().is_loopback() {
                    let norm_ip = crate::webseed::normalize_rate_limit_ip(evicted.ip());
                    if self.by_ip.get(&norm_ip).copied() == Some(evicted) {
                        self.by_ip.remove(&norm_ip);
                    }
                }
            } else {
                break;
            }
        }
        if self.order.len() > MAX_KNOWN_PEERS_PER_SWARM * 2 {
            self.order.retain(|a| self.set.contains(a));
        }
    }

    fn as_set(&self) -> &HashSet<SocketAddr> {
        &self.set
    }
}

struct PartialPiece {
    data: Vec<u8>,
    received: Vec<bool>,
    requested: Vec<Option<Instant>>,
    /// Per-block contributor tracking so a malicious peer poisoning 1 block of a non-BEP-52 piece
    /// cannot frame and disconnect an honest peer that finishes the remaining blocks.
    block_sources: Vec<Option<SocketAddr>>,
    /// PeerRegistry session ID of the peer that contributed each block, used to credit
    /// `PeerRegistry::note_transfer` strictly AFTER cryptographic verification.
    block_sessions: Vec<Option<u64>>,
    /// Whether each block's byte length has already been credited to `bytes_downloaded` and its
    /// contributor's `PeerRegistry` download window (prevents double-crediting across Merkle leaf
    /// verification and full-piece commit).
    block_credited: Vec<bool>,
    last_progress: Instant,
    /// Timestamp when the first unverified block arrived (caps trickle Sybil pinning).
    first_unverified_block_at: Option<Instant>,
    /// Normalized IP of the peer that opened this piece (caps unverified slots per IP).
    started_by_ip: Option<IpAddr>,
    /// Verified BEP-52 16 KiB block SHA-256 hashes (fetched via HashRequest from v2 peers)
    /// for instant per-block corruption isolation mid-piece.
    block_hashes: Option<Vec<[u8; 32]>>,
    /// Already-computed SHA-256 hashes for received 16 KiB blocks so `verify_and_write_with_leaves`
    /// folds the BEP-52 Merkle root directly without hashing the payload a second time.
    computed_leaf_hashes: Vec<Option<[u8; 32]>>,
    hash_requested_at: Option<Instant>,
}

const MAX_UNVERIFIED_IN_FLIGHT_PER_IP: usize = 2;
const UNVERIFIED_PIECE_MAX_LIFETIME: Duration = Duration::from_secs(120);
/// After a block pick for a peer found nothing, the least time before the next one.
const EMPTY_PICK_MIN_GAP: Duration = Duration::from_millis(100);
/// ... and the most, when nothing about the peer changed meanwhile.
const EMPTY_PICK_RECHECK: Duration = Duration::from_secs(1);

/// When a session whose last pick came back empty picks again on its own: `EMPTY_PICK_MIN_GAP`
/// after it if the peer gained a piece or blocks were released since (`pick_dirty`), otherwise
/// `EMPTY_PICK_RECHECK` after it.
fn empty_pick_due(empty_at: Instant, pick_dirty: bool) -> Instant {
    empty_at
        + if pick_dirty {
            EMPTY_PICK_MIN_GAP
        } else {
            EMPTY_PICK_RECHECK
        }
}

/// Whether a pick has room with `in_flight` of the peer's `cap` blocks outstanding: below the
/// cap, and at most half full unless nothing waits to be read (`inbox_empty`). The pick wake
/// timer asks with `inbox_empty = false`, so whenever it fires the pick runs, clears the
/// throttle, and the timer cannot fire again at once.
fn pick_pipeline_has_room(in_flight: usize, cap: usize, inbox_empty: bool) -> bool {
    in_flight < cap && (in_flight <= cap / 2 || inbox_empty)
}
/// Choke-to-unchoke flips a peer may make in `CHOKE_FLIP_WINDOW` before it is disconnected.
/// Every unchoke runs a pick under the swarm-wide storage and picker locks, so a peer flipping
/// at will could keep them busy for every other peer. Honest clients re-decide chokes every 10
/// to 30 seconds.
const MAX_UNCHOKES_PER_WINDOW: u32 = 20;
const CHOKE_FLIP_WINDOW: Duration = Duration::from_secs(10);
/// HashRequests in one second that disconnect a peer. Requests past a class allowance are
/// rejected or dropped before any storage work, so one costs about what a block request does
/// (allowed at `MAX_BLOCK_REQUESTS_PER_PEER_PER_SEC`), and a low bound protects little while it
/// cuts off honest clients: a released client asks for leaf hashes once per piece with no
/// budget of its own (about 500 requests a second for 256 KiB pieces at 1 Gbit/s), and a
/// seeder busy writing reads a backlog of them in one burst.
const MAX_HASH_REQUESTS_FLOOD_DISCONNECT: u32 = 8192;
const HASH_REJECT_WIRE_BYTES: usize = 53;

impl PartialPiece {
    #[cfg(test)]
    fn new(payload_len: usize) -> Self {
        Self::new_for_ip(payload_len, None)
    }

    fn new_for_ip(payload_len: usize, started_by_ip: Option<IpAddr>) -> Self {
        let blocks = payload_len.div_ceil(BLOCK_SIZE);
        Self {
            data: vec![0u8; payload_len],
            received: vec![false; blocks],
            requested: vec![None; blocks],
            block_sources: vec![None; blocks],
            block_sessions: vec![None; blocks],
            block_credited: vec![false; blocks],
            last_progress: Instant::now(),
            first_unverified_block_at: None,
            started_by_ip,
            block_hashes: None,
            computed_leaf_hashes: vec![None; blocks],
            hash_requested_at: None,
        }
    }

    /// True when this piece has no verified BEP-52 leaf hashes and at most one normalized IP
    /// has contributed blocks to it (candidate for eviction if stalled and starving other peers).
    fn is_single_ip_unverified(&self) -> bool {
        if self.block_hashes.is_some() {
            return false;
        }
        let mut sole_ip: Option<IpAddr> = self.started_by_ip;
        for src in self.block_sources.iter().flatten() {
            let norm = crate::webseed::normalize_rate_limit_ip(src.ip());
            match sole_ip {
                None => sole_ip = Some(norm),
                Some(prev) if prev == norm => {}
                Some(_) => return false,
            }
        }
        true
    }

    /// Retroactively verify all already-received blocks against newly verified BEP-52 leaf hashes.
    /// Clears any poisoned blocks so they can be re-requested cleanly and returns
    /// `(culprits, verified_peers)` so honest contributors receive verified-progress credit.
    #[cfg(test)]
    fn install_and_retroverify_hashes(
        &mut self,
        leaves: Vec<[u8; 32]>,
    ) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
        let (culprits, verified_peers, _, _) =
            self.install_and_retroverify_hashes_with_credits(leaves);
        (culprits, verified_peers)
    }

    /// Same as [`Self::install_and_retroverify_hashes`], also returning newly verified download
    /// bytes per `PeerRegistry` session ID and the total newly verified bytes.
    fn install_and_retroverify_hashes_with_credits(
        &mut self,
        leaves: Vec<[u8; 32]>,
    ) -> (Vec<SocketAddr>, Vec<SocketAddr>, HashMap<u64, u64>, u64) {
        let mut culprits = Vec::new();
        let mut verified_peers = Vec::new();
        let mut credited_by_session: HashMap<u64, u64> = HashMap::new();
        let mut credited_total = 0u64;
        for b_idx in 0..self.received.len() {
            if !self.received[b_idx] {
                continue;
            }
            let Some(expected) = leaves.get(b_idx) else {
                continue;
            };
            let start = b_idx * BLOCK_SIZE;
            let end = (start + BLOCK_SIZE).min(self.data.len());
            let actual = self.computed_leaf_hashes[b_idx]
                .unwrap_or_else(|| crate::merkle::sha256_bytes(&self.data[start..end]));
            if actual != *expected {
                self.received[b_idx] = false;
                self.requested[b_idx] = None;
                self.computed_leaf_hashes[b_idx] = None;
                self.block_sessions[b_idx] = None;
                self.block_credited[b_idx] = false;
                if let Some(bad_peer) = self.block_sources[b_idx].take() {
                    if !culprits.contains(&bad_peer) {
                        culprits.push(bad_peer);
                    }
                }
            } else {
                self.computed_leaf_hashes[b_idx] = Some(actual);
                if let Some(good_peer) = self.block_sources[b_idx] {
                    if !verified_peers.contains(&good_peer) {
                        verified_peers.push(good_peer);
                    }
                }
                if !self.block_credited[b_idx] {
                    let blk_len = (end - start) as u64;
                    self.block_credited[b_idx] = true;
                    credited_total = credited_total.saturating_add(blk_len);
                    if let Some(sid) = self.block_sessions[b_idx] {
                        *credited_by_session.entry(sid).or_insert(0) += blk_len;
                    }
                }
            }
        }
        self.block_hashes = Some(leaves);
        (
            culprits,
            verified_peers,
            credited_by_session,
            credited_total,
        )
    }

    fn is_complete(&self) -> bool {
        self.received.iter().all(|&r| r)
    }

    fn has_received_any(&self) -> bool {
        self.received.iter().any(|&r| r)
    }

    fn has_active_request(&self, now: Instant, req_timeout: Duration) -> bool {
        self.requested
            .iter()
            .any(|opt| opt.is_some_and(|t| now.duration_since(t) < req_timeout))
    }

    fn can_request_hashes(&self, now: Instant) -> bool {
        self.block_hashes.is_none()
            && self.received.len() > 1
            && self
                .hash_requested_at
                .is_none_or(|t| now.saturating_duration_since(t) >= HASH_REQUEST_RETRY_TIMEOUT)
    }
}

const ENDGAME_MAX_REMAINING_PIECES: usize = 4;
const ENDGAME_MAX_DUPLICATE_BLOCKS_PER_PEER: usize = 4;
const RECENTLY_CANCELLED_TTL: Duration = Duration::from_secs(15);
const WEBSEED_CLAIM_STALE_AFTER: Duration = Duration::from_secs(30);

struct PickerState {
    in_flight_p2p: HashMap<u32, PartialPiece>,
    in_flight_webseed: HashMap<u32, Instant>,
    pending_write_pieces: HashSet<u32>,
    peer_availability: Vec<u32>,
    corruption_strikes: HashMap<SocketAddr, u32>,
    endgame_active: bool,
}

impl PickerState {
    fn new(piece_count: usize) -> Self {
        Self {
            in_flight_p2p: HashMap::new(),
            in_flight_webseed: HashMap::new(),
            pending_write_pieces: HashSet::new(),
            peer_availability: vec![0; piece_count],
            corruption_strikes: HashMap::new(),
            endgame_active: false,
        }
    }

    fn webseed_claim_fresh(&self, idx: u32, now: Instant) -> bool {
        self.in_flight_webseed.get(&idx).is_some_and(|claimed_at| {
            now.saturating_duration_since(*claimed_at) < WEBSEED_CLAIM_STALE_AFTER
        })
    }

    /// Returns true when the swarm is in BitTorrent Endgame Mode: at most
    /// `ENDGAME_MAX_REMAINING_PIECES` wanted pieces remain unverified, and every remaining
    /// missing block across those pieces has already been requested from at least one peer.
    fn is_endgame(&self, storage: &TorrentStorage) -> bool {
        let mut remaining_pieces = 0usize;
        for idx in 0..storage.piece_count() as u32 {
            if !storage.is_wanted(idx)
                || storage.have_piece(idx)
                || self.pending_write_pieces.contains(&idx)
            {
                continue;
            }
            remaining_pieces += 1;
            if remaining_pieces > ENDGAME_MAX_REMAINING_PIECES {
                return false;
            }
            let Some(partial) = self.in_flight_p2p.get(&idx) else {
                return false;
            };
            for b_idx in 0..partial.received.len() {
                if !partial.received[b_idx] && partial.requested[b_idx].is_none() {
                    return false;
                }
            }
        }
        remaining_pieces > 0
    }

    fn in_flight_piece_cap(piece_length: usize) -> usize {
        let by_budget = MAX_IN_FLIGHT_P2P_BYTES / piece_length.max(1);
        // For huge OpenFace v1.1 piece lengths (> 64 MiB, up to 256 MiB), keep in-flight RAM
        // strictly bounded to `MAX_IN_FLIGHT_P2P_BYTES` (256 MiB) instead of inflating to 1 GiB.
        if piece_length > 64 * 1024 * 1024 {
            return by_budget.clamp(1, MAX_IN_FLIGHT_P2P_PIECES);
        }
        by_budget.clamp(MIN_IN_FLIGHT_P2P_PIECES, MAX_IN_FLIGHT_P2P_PIECES)
    }

    /// Reclaim zero-progress abandoned `PartialPiece` buffers AND stalled partial pieces that
    /// received no new block for `stall_timeout`, so a malicious peer sending 1 garbage block per
    /// slot cannot permanently pin `in_flight_p2p` and deadlock P2P downloads.
    fn prune_abandoned_pieces(
        &mut self,
        now: Instant,
        req_timeout: Duration,
        stall_timeout: Duration,
    ) {
        self.in_flight_p2p.retain(|_, partial| {
            if partial.has_received_any() {
                if partial.block_hashes.is_none()
                    && partial.first_unverified_block_at.is_some_and(|first| {
                        now.saturating_duration_since(first) >= UNVERIFIED_PIECE_MAX_LIFETIME
                    })
                {
                    return false;
                }
                now.saturating_duration_since(partial.last_progress) < stall_timeout
            } else {
                partial.has_active_request(now, req_timeout)
            }
        });
    }

    /// Record multi-peer piece-hash failure strikes against every contributor and return the
    /// current strike count for `finisher`.
    #[cfg(test)]
    fn record_multi_peer_corruption(
        &mut self,
        contributors: &HashSet<SocketAddr>,
        finisher: SocketAddr,
    ) -> u32 {
        let _ = self.record_multi_peer_corruption_offenders(contributors);
        self.corruption_strikes.get(&finisher).copied().unwrap_or(0)
    }

    /// Record multi-peer piece-hash failure strikes against every contributor and return ALL
    /// contributors that have now reached `MULTI_PEER_CORRUPTION_DISCONNECT_STRIKES`.
    fn record_multi_peer_corruption_offenders(
        &mut self,
        contributors: &HashSet<SocketAddr>,
    ) -> Vec<SocketAddr> {
        if self.corruption_strikes.len() >= MAX_CORRUPTION_STRIKE_ENTRIES {
            self.corruption_strikes.clear();
        }
        let mut offenders = Vec::new();
        for &peer in contributors {
            let entry = self.corruption_strikes.entry(peer).or_insert(0);
            *entry = entry.saturating_add(1);
            if *entry >= MULTI_PEER_CORRUPTION_DISCONNECT_STRIKES {
                offenders.push(peer);
            }
        }
        offenders
    }

    /// Release a set of `(piece_idx, block_idx)` reservations held by a peer (on choke/disconnect)
    /// and immediately free any zero-progress piece with no remaining requests.
    fn release_peer_blocks(&mut self, blocks: impl IntoIterator<Item = (u32, usize)>) {
        let mut touched = Vec::new();
        for (idx, b_idx) in blocks {
            if let Some(partial) = self.in_flight_p2p.get_mut(&idx) {
                if b_idx < partial.requested.len() {
                    partial.requested[b_idx] = None;
                }
                if partial.block_hashes.is_none() {
                    partial.hash_requested_at = None;
                }
                touched.push(idx);
            }
        }
        for idx in touched {
            let empty_and_idle = self
                .in_flight_p2p
                .get(&idx)
                .is_some_and(|p| !p.has_received_any() && !p.requested.iter().any(Option::is_some));
            if empty_and_idle {
                self.in_flight_p2p.remove(&idx);
            }
        }
    }

    /// Pick up to `max_blocks` next `(piece_idx, begin, len)` requests for a peer whose bitfield
    /// is `peer_has`. Prefers finishing in-flight partial pieces first, then rarest-first, and
    /// switches into BitTorrent Endgame Mode (racing duplicate tail blocks across distinct peers
    /// without duplicating on the same peer) once only a few fully-requested pieces remain.
    #[cfg(test)]
    fn pick_blocks_for_peer<V>(
        &mut self,
        storage: &TorrentStorage,
        peer_has: &[bool],
        already_in_flight_on_peer: &HashMap<(u32, usize), V>,
        max_blocks: usize,
    ) -> Vec<(u32, u32, u32)> {
        self.pick_blocks_for_peer_from_ip(
            storage,
            peer_has,
            already_in_flight_on_peer,
            max_blocks,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
    }

    fn pick_blocks_for_peer_from_ip<V>(
        &mut self,
        storage: &TorrentStorage,
        peer_has: &[bool],
        already_in_flight_on_peer: &HashMap<(u32, usize), V>,
        max_blocks: usize,
        peer_ip: IpAddr,
    ) -> Vec<(u32, u32, u32)> {
        let now = Instant::now();
        let req_timeout = Duration::from_secs(6);
        self.prune_abandoned_pieces(now, req_timeout, PARTIAL_PIECE_STALL_TIMEOUT);
        let mut out = Vec::new();
        let peer_norm_ip =
            (!peer_ip.is_loopback()).then(|| crate::webseed::normalize_rate_limit_ip(peer_ip));

        // 1. Continue existing in-flight P2P pieces that this peer holds
        for (&piece_idx, partial) in self.in_flight_p2p.iter_mut() {
            if out.len() >= max_blocks {
                return out;
            }
            if storage.have_piece(piece_idx)
                || !peer_has.get(piece_idx as usize).copied().unwrap_or(false)
            {
                continue;
            }
            let total_len = partial.data.len();
            for b_idx in 0..partial.received.len() {
                if out.len() >= max_blocks {
                    return out;
                }
                if partial.received[b_idx]
                    || already_in_flight_on_peer.contains_key(&(piece_idx, b_idx))
                {
                    continue;
                }
                let stale =
                    partial.requested[b_idx].is_none_or(|t| now.duration_since(t) >= req_timeout);
                if stale {
                    partial.requested[b_idx] = Some(now);
                    let begin = (b_idx * BLOCK_SIZE) as u32;
                    let len = (total_len - b_idx * BLOCK_SIZE).min(BLOCK_SIZE) as u32;
                    out.push((piece_idx, begin, len));
                }
            }
        }

        // 2. Start new pieces in rarest-first order (bounded by memory cap against remote OOM).
        //    If `in_flight_p2p` is full of stalled single-IP unverified pieces that this peer
        //    cannot help finish, evict the oldest stalled unverified piece so honest partial
        //    seeders are never starved by a zero-data Sybil.
        let max_in_flight = Self::in_flight_piece_cap(storage.meta().piece_length as usize);
        if out.is_empty() && self.in_flight_p2p.len() >= max_in_flight {
            let evict_candidate = self
                .in_flight_p2p
                .iter()
                .filter(|(&idx, p)| {
                    !peer_has.get(idx as usize).copied().unwrap_or(false)
                        && p.is_single_ip_unverified()
                        && now.saturating_duration_since(p.last_progress) >= Duration::from_secs(10)
                })
                .min_by_key(|(_, p)| p.last_progress)
                .map(|(&idx, _)| idx);
            if let Some(evict_idx) = evict_candidate {
                self.in_flight_p2p.remove(&evict_idx);
            }
        }

        let mut peer_unverified_opened = peer_norm_ip.map_or(0usize, |nip| {
            self.in_flight_p2p
                .values()
                .filter(|p| p.block_hashes.is_none() && p.started_by_ip == Some(nip))
                .count()
        });

        if self.in_flight_p2p.len() < max_in_flight && out.len() < max_blocks {
            let mut candidates: Vec<(u32, u32)> = (0..storage.piece_count() as u32)
                .filter(|&idx| {
                    storage.is_wanted(idx)
                        && !storage.have_piece(idx)
                        && !self.in_flight_p2p.contains_key(&idx)
                        && !self.webseed_claim_fresh(idx, now)
                        && !self.pending_write_pieces.contains(&idx)
                        && peer_has.get(idx as usize).copied().unwrap_or(false)
                })
                .map(|idx| (self.peer_availability[idx as usize], idx))
                .collect();
            candidates.sort_by_key(|&(avail, idx)| (avail, idx));

            for (_, piece_idx) in candidates {
                if out.len() >= max_blocks || self.in_flight_p2p.len() >= max_in_flight {
                    break;
                }
                if peer_norm_ip.is_some()
                    && peer_unverified_opened >= MAX_UNVERIFIED_IN_FLIGHT_PER_IP
                {
                    break;
                }
                let payload_len = storage.pieces()[piece_idx as usize].payload_length as usize;
                let mut partial = PartialPiece::new_for_ip(payload_len, peer_norm_ip);
                for b_idx in 0..partial.received.len() {
                    if out.len() >= max_blocks {
                        break;
                    }
                    partial.requested[b_idx] = Some(now);
                    let begin = (b_idx * BLOCK_SIZE) as u32;
                    let len = (payload_len - b_idx * BLOCK_SIZE).min(BLOCK_SIZE) as u32;
                    out.push((piece_idx, begin, len));
                }
                self.in_flight_p2p.insert(piece_idx, partial);
                peer_unverified_opened += 1;
            }
        }

        if self.endgame_active && !self.is_endgame(storage) {
            self.endgame_active = false;
        }
        // 3. Endgame Mode: when no unrequested/stale blocks remain and only a handful of tail
        //    pieces are left, race duplicate requests across distinct unchoked peers so a single
        //    slow straggler cannot stall shard completion. Sibling peers receive `Cancel` as soon
        //    as any peer delivers the block.
        if out.is_empty() && self.is_endgame(storage) {
            let dup_cap = max_blocks.min(ENDGAME_MAX_DUPLICATE_BLOCKS_PER_PEER);
            let mut keys: Vec<u32> = self.in_flight_p2p.keys().copied().collect();
            keys.sort_unstable();
            'endgame: for piece_idx in keys {
                if storage.have_piece(piece_idx)
                    || !peer_has.get(piece_idx as usize).copied().unwrap_or(false)
                {
                    continue;
                }
                if let Some(partial) = self.in_flight_p2p.get(&piece_idx) {
                    let total_len = partial.data.len();
                    for (b_idx, &received) in partial.received.iter().enumerate() {
                        if out.len() >= dup_cap {
                            break 'endgame;
                        }
                        if received || already_in_flight_on_peer.contains_key(&(piece_idx, b_idx)) {
                            continue;
                        }
                        let begin = (b_idx * BLOCK_SIZE) as u32;
                        let len = (total_len - b_idx * BLOCK_SIZE).min(BLOCK_SIZE) as u32;
                        out.push((piece_idx, begin, len));
                    }
                }
            }
            if !out.is_empty() {
                self.endgame_active = true;
            }
        }

        out
    }

    /// Claim consecutive missing pieces of one file, up to `max_bytes` (at least one piece), that
    /// no other WebSeed worker or P2P download holds, for one WebSeed range request. When no
    /// such piece is left, help finish a stalled P2P piece, one at a time
    /// ([`Self::claim_webseed_piece`]).
    fn claim_webseed_run(&mut self, storage: &TorrentStorage, max_bytes: u64) -> Vec<u32> {
        let now = Instant::now();
        let unclaimed = |picker: &Self, idx: u32| {
            storage.is_wanted(idx)
                && !storage.have_piece(idx)
                && !picker.in_flight_webseed.contains_key(&idx)
                && !picker.in_flight_p2p.contains_key(&idx)
                && !picker.pending_write_pieces.contains(&idx)
        };
        let pieces = storage.pieces();
        if let Some(first) = (0..pieces.len() as u32).find(|&idx| unclaimed(self, idx)) {
            let mut run = vec![first];
            let mut bytes = u64::from(pieces[first as usize].payload_length);
            let mut next = first + 1;
            while let Some(info) = pieces.get(next as usize) {
                let fits = bytes + u64::from(info.payload_length) <= max_bytes;
                if !fits
                    || !unclaimed(self, next)
                    || !webseed_run_continues(&pieces[next as usize - 1], info)
                {
                    break;
                }
                bytes += u64::from(info.payload_length);
                run.push(next);
                next += 1;
            }
            for &idx in &run {
                self.in_flight_webseed.insert(idx, now);
            }
            return run;
        }
        self.claim_webseed_piece(storage).into_iter().collect()
    }

    /// Claim the next missing piece not currently owned by another WebSeed worker or active P2P piece.
    fn claim_webseed_piece(&mut self, storage: &TorrentStorage) -> Option<u32> {
        let now = Instant::now();
        // First prefer completely unclaimed pieces; if none, help finish stalled P2P pieces.
        for idx in 0..storage.piece_count() as u32 {
            if storage.is_wanted(idx)
                && !storage.have_piece(idx)
                && !self.in_flight_webseed.contains_key(&idx)
                && !self.in_flight_p2p.contains_key(&idx)
                && !self.pending_write_pieces.contains(&idx)
            {
                self.in_flight_webseed.insert(idx, now);
                return Some(idx);
            }
        }
        for idx in 0..storage.piece_count() as u32 {
            if storage.is_wanted(idx)
                && !storage.have_piece(idx)
                && !self.in_flight_webseed.contains_key(&idx)
                && !self.pending_write_pieces.contains(&idx)
            {
                self.in_flight_webseed.insert(idx, now);
                return Some(idx);
            }
        }
        None
    }
}

/// Bytes a WebSeed worker's next run may ask for: [`WEBSEED_RUN_TARGET_BYTES`], less when the
/// download limit (`limit_bps`, 0 for none), shared by `workers`, would not deliver every
/// worker's run in [`WEBSEED_RUN_SECS_AT_LIMIT`], and halved for each failed request in a row
/// (`failures`, for a slow link with no limit set). A run is still at least one piece.
#[cfg(test)]
fn webseed_run_budget(limit_bps: u64, workers: usize, failures: u32) -> u64 {
    webseed_run_budget_with_target(WEBSEED_RUN_TARGET_BYTES, limit_bps, workers, failures)
}

fn webseed_run_budget_with_target(
    target_bytes: u64,
    limit_bps: u64,
    workers: usize,
    failures: u32,
) -> u64 {
    let mut budget = target_bytes;
    if limit_bps > 0 {
        budget =
            budget.min(limit_bps.saturating_mul(WEBSEED_RUN_SECS_AT_LIMIT) / workers.max(1) as u64);
    }
    budget >> failures.min(16)
}

/// `next` starts in the same file exactly where `prev` ends, so one Range request covers both.
fn webseed_run_continues(prev: &PieceInfo, next: &PieceInfo) -> bool {
    match (prev.slices.as_slice(), next.slices.as_slice()) {
        ([(prev_file, prev_off, 0, prev_len)], [(next_file, next_off, 0, _)]) => {
            prev_file == next_file && prev_off + u64::from(*prev_len) == *next_off
        }
        _ => false,
    }
}

/// What became of one WebSeed piece handed to [`TorrentSwarm::store_webseed_piece`].
enum WebSeedStore {
    /// Verified and written (or already present); the torrent is not complete yet.
    Stored,
    /// Verified and written, and the torrent is now complete.
    Complete,
    /// Not stored: it failed verification (the source is charged) or could not be written.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerKickTarget {
    Addr(SocketAddr),
    NormalizedIp(IpAddr),
    /// One specific session (a `PeerRegistry` id): eviction of the lowest-value peer.
    Session(u64),
}

impl PeerKickTarget {
    fn matches(self, addr: SocketAddr, session_id: u64) -> bool {
        match self {
            PeerKickTarget::Addr(a) => a == addr,
            PeerKickTarget::NormalizedIp(ip) => {
                !addr.ip().is_loopback() && crate::webseed::normalize_rate_limit_ip(addr.ip()) == ip
            }
            PeerKickTarget::Session(id) => id == session_id,
        }
    }
}

#[derive(Clone)]
struct HolepunchPeerHandle {
    session_id: u64,
    remote_ext_id: u8,
    punch_addr: SocketAddr,
    tx: mpsc::Sender<HolepunchMessage>,
}

static NEXT_SWARM_INSTANCE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Active torrent swarm managing storage, peers, trackers, and WebSeeds.
pub struct Swarm {
    instance_id: u64,
    meta: TorrentMeta,
    storage: Arc<Mutex<TorrentStorage>>,
    picker: Arc<Mutex<PickerState>>,
    peer_id: [u8; 20],
    local_tcp_port: u16,
    advertised_port: Arc<std::sync::atomic::AtomicU16>,
    upload_limiter: Arc<RateLimiter>,
    download_limiter: Arc<RateLimiter>,
    have_tx: broadcast::Sender<u32>,
    block_received_tx: broadcast::Sender<(u32, u32, u32)>,
    complete_notify: Arc<Notify>,
    want_version: watch::Sender<u64>,
    active_webseed_workers: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    peer_kick_tx: broadcast::Sender<PeerKickTarget>,
    connected_peers: Arc<AtomicUsize>,
    encrypted_peers: Arc<AtomicUsize>,
    active_peer_addrs: Arc<Mutex<HashSet<SocketAddr>>>,
    peer_slots: Arc<std::sync::Mutex<PeerRegistry>>,
    holepunch_peers: Arc<std::sync::Mutex<HashMap<SocketAddr, HolepunchPeerHandle>>>,
    holepunch_relay_window: Arc<std::sync::Mutex<(Instant, u32)>>,
    node_shared: Arc<NodeShared>,
    node_tls: Arc<std::sync::RwLock<PeerTlsMaterial>>,
    banned_ips: Arc<std::sync::Mutex<HashMap<IpAddr, Instant>>>,
    peer_last_verified_dl: Arc<std::sync::Mutex<HashMap<SocketAddr, Instant>>>,
    active_io_jobs: Arc<AtomicUsize>,
    io_drain_notify: Arc<Notify>,
    known_peers: Arc<Mutex<VerifiedPeerCache>>,
    dial_sem: Arc<Semaphore>,
    pex_dial_sem: Arc<Semaphore>,
    leaf_hash_sem: Arc<Semaphore>,
    unpaid_hash_computes: Arc<std::sync::Mutex<UnpaidComputeAllowance>>,
    active_uploaders: Arc<std::sync::Mutex<ActiveUploaders>>,
    piece_write_sem: Arc<Semaphore>,
    created_at: Instant,
    first_byte_elapsed_ms: Arc<AtomicU64>,
    peers_connected_max: Arc<AtomicUsize>,
    bytes_uploaded: Arc<AtomicU64>,
    bytes_downloaded: Arc<AtomicU64>,
    bytes_from_p2p: Arc<AtomicU64>,
    bytes_from_webseed: Arc<AtomicU64>,
    direct_bt_pieces_verified: Arc<AtomicU64>,
    has_leaf_verified_pieces: Arc<AtomicBool>,
    webseed_rate_limited: Arc<AtomicBool>,
    webseed_disabled_urls: Arc<std::sync::Mutex<HashMap<String, u32>>>,
    /// Per-mirror transient error cooldown `(consecutive_failures, cooldown_until)` so a dead or
    /// rate-limited primary mirror does not stall every piece run before falling over to healthy
    /// secondary WebSeed mirrors.
    webseed_url_cooldown: Arc<std::sync::Mutex<HashMap<String, (u32, Instant)>>>,
    config: SwarmConfig,
    utp: Arc<UtpSocket>,
    udp_mux: Arc<UdpMux>,
    http_client: Client,
    webseed_client: WebSeedClient,
}

impl Swarm {
    /// Per-peer upload ceiling for `session_id`, which is asking for data now (`0` = none).
    ///
    /// The node's upload rate is split among the peers that asked for data within
    /// [`ACTIVE_UPLOADER_WINDOW`], never among all connected ones, so idle connections take no
    /// share. With `work_conserving`, the ceiling only applies while the node's upload limiter
    /// is contended: splitting capacity nobody else is using would only slow the peers that want
    /// it, and would let peers that request a block now and then shrink everyone's share.
    /// Pacing of disk and CPU work (uncached hash computes) passes `false`.
    fn upload_share_bps(&self, session_id: u64, work_conserving: bool, mark_active: bool) -> u64 {
        let now = Instant::now();
        let active = {
            let mut guard = self
                .active_uploaders
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if mark_active {
                guard.touch(session_id, now)
            } else {
                guard.active_count_without_touch(session_id, now)
            }
        };
        if work_conserving && !self.upload_limiter.is_contended() {
            return 0;
        }
        compute_peer_fair_upload_bps(self.upload_limiter.rate_bps(), active)
    }

    fn is_ip_banned(&self, raw_ip: IpAddr) -> bool {
        let canon_ip = crate::udp_mux::canonicalize_udp_addr(SocketAddr::new(raw_ip, 0)).ip();
        if canon_ip.is_loopback() {
            return false;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(canon_ip);
        let mut map = self.banned_ips.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&until) = map.get(&ip) {
            if Instant::now() < until {
                return true;
            }
            map.remove(&ip);
        }
        false
    }

    fn ban_and_kick_peer(&self, addr: SocketAddr) {
        let addr = crate::udp_mux::canonicalize_udp_addr(addr);
        if !addr.ip().is_loopback() {
            let ip = crate::webseed::normalize_rate_limit_ip(addr.ip());
            let now = Instant::now();
            let mut map = self.banned_ips.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_BANNED_IPS && !map.contains_key(&ip) {
                map.retain(|_, until| *until > now);
                if map.len() >= MAX_BANNED_IPS {
                    if let Some(oldest) = map.iter().min_by_key(|(_, u)| **u).map(|(k, _)| *k) {
                        map.remove(&oldest);
                    }
                }
            }
            map.insert(ip, now + PEER_BAN_DURATION);
            // Kick ALL sibling connections from the banned IP/subnet immediately.
            let _ = self.peer_kick_tx.send(PeerKickTarget::NormalizedIp(ip));
        } else {
            let _ = self.peer_kick_tx.send(PeerKickTarget::Addr(addr));
        }
    }
    pub fn meta(&self) -> &TorrentMeta {
        &self.meta
    }

    /// Read a verified chunk (`1..=65536` bytes) of `meta.files[file_index]` starting at `offset`.
    /// Returns `Ok(None)` if any required piece is not yet complete/verified locally, or `Err` if
    /// `file_index` or `[offset, offset + length)` is out of bounds.
    pub async fn read_file_chunk(
        &self,
        file_index: usize,
        offset: u64,
        length: u32,
    ) -> Result<Option<Vec<u8>>> {
        if length == 0 || length > 64 * 1024 {
            return Err(BtError::Protocol("chunk length must be 1..=65536".into()));
        }
        let file = self
            .meta
            .files
            .get(file_index)
            .ok_or_else(|| BtError::Protocol("invalid file_index".into()))?;
        let end = offset
            .checked_add(u64::from(length))
            .ok_or_else(|| BtError::Protocol("file chunk offset overflow".into()))?;
        if end > file.length {
            return Err(BtError::Protocol("file chunk exceeds file length".into()));
        }
        let piece_len = self.meta.piece_length;
        if piece_len == 0 {
            return Err(BtError::Protocol("zero piece length".into()));
        }

        // Plan 1 or 2 piece-block reads under the storage lock, then execute blocking I/O off-lock.
        let mut jobs = Vec::with_capacity(2);
        {
            let st = self.storage.lock().await;
            let mut cur_off = offset;
            let mut rem = length;
            while rem > 0 {
                let piece_in_file = (cur_off / piece_len) as u32;
                let global_piece = file.first_piece.saturating_add(piece_in_file);
                if !st.have_piece(global_piece) {
                    return Ok(None);
                }
                let in_piece_off = (cur_off % piece_len) as u32;
                let avail_in_piece = (piece_len - u64::from(in_piece_off))
                    .min(u64::from(rem))
                    .min(16 * 1024) as u32;
                jobs.push(st.prepare_read_block(global_piece, in_piece_off, avail_in_piece)?);
                cur_off += u64::from(avail_in_piece);
                rem -= avail_in_piece;
            }
        }
        let io_guard = self.enter_io_job();
        let total = length as usize;
        let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let _io_guard = io_guard;
            let mut out = Vec::with_capacity(total);
            for job in jobs {
                out.extend_from_slice(&job.execute()?);
            }
            Ok(out)
        })
        .await
        .map_err(|e| BtError::Protocol(format!("file chunk read task failed: {e}")))??;
        Ok(Some(data))
    }

    /// Batched variant of [`Self::read_file_chunk`] for high-throughput WebRTC chunk serving:
    /// plans all chunk reads under a single `storage` lock acquisition and executes all disk reads
    /// in a single `spawn_blocking` hop instead of one lock + thread hop per chunk.
    pub async fn read_file_chunks_batch(
        &self,
        reqs: &[(usize, u64, u32)],
    ) -> Vec<Result<Option<Vec<u8>>>> {
        let piece_len = self.meta.piece_length;
        enum Plan {
            Jobs(usize, Vec<crate::storage::BlockReadJob>),
            Missing,
            Err(String),
        }
        let mut plans = Vec::with_capacity(reqs.len());
        {
            let st = self.storage.lock().await;
            for &(file_index, offset, length) in reqs {
                if length == 0 || length > 64 * 1024 || piece_len == 0 {
                    plans.push(Plan::Err("chunk length must be 1..=65536".into()));
                    continue;
                }
                let Some(file) = self.meta.files.get(file_index) else {
                    plans.push(Plan::Err("invalid file_index".into()));
                    continue;
                };
                let Some(end) = offset.checked_add(u64::from(length)) else {
                    plans.push(Plan::Err("file chunk offset overflow".into()));
                    continue;
                };
                if end > file.length {
                    plans.push(Plan::Err("file chunk exceeds file length".into()));
                    continue;
                }
                let mut jobs = Vec::with_capacity(4);
                let mut cur_off = offset;
                let mut rem = length;
                let mut missing = false;
                let mut err_msg: Option<String> = None;
                while rem > 0 {
                    let piece_in_file = (cur_off / piece_len) as u32;
                    let global_piece = file.first_piece.saturating_add(piece_in_file);
                    if !st.have_piece(global_piece) {
                        missing = true;
                        break;
                    }
                    let in_piece_off = (cur_off % piece_len) as u32;
                    let avail_in_piece = (piece_len - u64::from(in_piece_off))
                        .min(u64::from(rem))
                        .min(32 * 1024) as u32;
                    match st.prepare_read_block(global_piece, in_piece_off, avail_in_piece) {
                        Ok(job) => jobs.push(job),
                        Err(e) => {
                            err_msg = Some(e.to_string());
                            break;
                        }
                    }
                    cur_off += u64::from(avail_in_piece);
                    rem -= avail_in_piece;
                }
                if let Some(msg) = err_msg {
                    plans.push(Plan::Err(msg));
                } else if missing {
                    plans.push(Plan::Missing);
                } else {
                    plans.push(Plan::Jobs(length as usize, jobs));
                }
            }
        }

        let io_guard = self.enter_io_job();
        match tokio::task::spawn_blocking(move || {
            let _io_guard = io_guard;
            plans
                .into_iter()
                .map(|plan| match plan {
                    Plan::Missing => Ok(None),
                    Plan::Err(msg) => Err(BtError::Protocol(msg)),
                    Plan::Jobs(total, jobs) => {
                        let mut out = Vec::with_capacity(total);
                        for job in jobs {
                            out.extend_from_slice(&job.execute()?);
                        }
                        Ok(Some(out))
                    }
                })
                .collect()
        })
        .await
        {
            Ok(results) => results,
            Err(e) => (0..reqs.len())
                .map(|_| Err(BtError::Protocol(format!("batch chunk read panicked: {e}"))))
                .collect(),
        }
    }

    /// Return `(piece_index, file_index, offset_in_file, payload_length)` for every wanted,
    /// not-yet-verified piece whose bytes map cleanly onto a single file slice (BEP-47/BEP-52
    /// aligned archives). Used by the WebRTC P2P pull/rebalance client fallback.
    pub async fn missing_wanted_pieces(&self) -> Vec<(u32, usize, u64, u32)> {
        let st = self.storage.lock().await;
        let mut out = Vec::new();
        for p in st.pieces() {
            if !st.is_wanted(p.index) || st.have_piece(p.index) || p.payload_length == 0 {
                continue;
            }
            if p.slices.len() == 1 && p.slices[0].2 == 0 && p.slices[0].3 == p.payload_length {
                let (file_index, offset_in_file, _, len) = p.slices[0];
                out.push((p.index, file_index, offset_in_file, len));
            }
        }
        out
    }

    /// Cryptographically verify and commit a complete piece downloaded via an auxiliary P2P
    /// transport (such as WebRTC DataChannels). Returns `Ok(true)` if the piece was newly stored,
    /// `Ok(false)` if already present, or `Err(BtError::Integrity)` if verification fails.
    pub async fn write_verified_external_piece(
        &self,
        piece_idx: u32,
        data: Vec<u8>,
    ) -> Result<bool> {
        let len = data.len() as u64;
        let write_job = {
            let st = self.storage.lock().await;
            if st.have_piece(piece_idx) {
                return Ok(false);
            }
            st.prepare_write_piece(piece_idx)?
        };
        let io_guard = self.enter_io_job();
        tokio::task::spawn_blocking(move || {
            let _io_guard = io_guard;
            write_job.verify_and_write(&data)
        })
        .await
        .map_err(|e| BtError::Protocol(format!("external piece write worker panicked: {e}")))??;

        let was_new = {
            let mut st = self.storage.lock().await;
            st.commit_written_piece(piece_idx)
        };
        if was_new {
            self.note_downloaded_bytes(len, false);
            let _ = self.have_tx.send(piece_idx);
        }
        // Release `picker` before locking `storage` to preserve global lock ordering.
        {
            let mut picker = self.picker.lock().await;
            picker.in_flight_webseed.remove(&piece_idx);
            picker.in_flight_p2p.remove(&piece_idx);
        }
        let (is_done, resume_job) = {
            let st = self.storage.lock().await;
            if st.is_complete() {
                let job = if self.config.read_only_seed {
                    None
                } else {
                    st.prepare_save_fast_resume().ok()
                };
                (true, job)
            } else {
                (false, None)
            }
        };
        if is_done {
            if let Some(job) = resume_job {
                let io_guard = self.enter_io_job();
                let _ = tokio::task::spawn_blocking(move || {
                    let _io_guard = io_guard;
                    job.execute()
                })
                .await;
            }
            self.complete_notify.notify_waiters();
        }
        Ok(was_new)
    }

    /// Answer an outbound BEP-52 Proof-of-Storage challenge for a verified piece held on disk:
    /// returns `(block_bytes, leaf_and_uncle_hashes_bytes)` or `Ok(None)` if the piece is missing.
    #[allow(clippy::too_many_arguments)]
    pub async fn answer_bep52_challenge(
        &self,
        global_piece_index: u32,
        block_index_in_piece: u32,
        block_length: u32,
        need_leaf_hashes: bool,
        pieces_root: &[u8; 32],
        leaf_index: u32,
        req_len: u32,
        proof_layers: u32,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        if block_length == 0 || block_length as usize > BLOCK_SIZE {
            return Err(BtError::Protocol("invalid challenge block length".into()));
        }
        let begin = block_index_in_piece
            .checked_mul(BLOCK_SIZE as u32)
            .ok_or_else(|| BtError::Protocol("challenge block offset overflow".into()))?;
        let (read_job, hash_work) = {
            let mut st = self.storage.lock().await;
            if !st.have_piece(global_piece_index) {
                return Ok(None);
            }
            let rj = st.prepare_read_block(global_piece_index, begin, block_length)?;
            let hw = if need_leaf_hashes {
                Some(st.prepare_hash_request(pieces_root, 0, leaf_index, req_len, proof_layers)?)
            } else {
                None
            };
            (rj, hw)
        };
        let io_guard = self.enter_io_job();
        let block = tokio::task::spawn_blocking(move || {
            let _io_guard = io_guard;
            read_job.execute()
        })
        .await
        .map_err(|e| BtError::Protocol(format!("challenge block read panicked: {e}")))??;

        let hashes = match hash_work {
            None => Vec::new(),
            Some(HashRequestWork::Ready(bytes)) => bytes,
            Some(HashRequestWork::ComputePiece(job)) => {
                let io_guard = self.enter_io_job();
                let job_run = job.clone();
                let leaves = tokio::task::spawn_blocking(move || {
                    let _io_guard = io_guard;
                    job_run.compute_leaves()
                })
                .await
                .map_err(|e| BtError::Protocol(format!("challenge leaf hash panicked: {e}")))??;
                let mut st = self.storage.lock().await;
                st.finish_hash_request(job, leaves)?
            }
        };
        Ok(Some((block, hashes)))
    }

    /// Prepare a full re-hash of the pieces this swarm holds on disk; see
    /// [`crate::storage::ScrubJob`].
    pub async fn prepare_scrub(&self) -> Result<crate::storage::ScrubJob> {
        self.storage.lock().await.prepare_scrub()
    }

    /// Track an off-lock blocking storage job (such as a periodic `ScrubJob`) so
    /// `shutdown_and_drain` waits for its file handles to close before directory mutation/removal.
    pub(crate) fn enter_io_job(&self) -> IoJobGuard {
        IoJobGuard::enter(self.active_io_jobs.clone(), self.io_drain_notify.clone())
    }

    /// Stop serving the pieces a scrub found damaged; clears `have` bits under `storage.lock()`
    /// and runs the blocking fingerprint check + `sync_data` + fast-resume save in `spawn_blocking`.
    pub async fn forget_damaged_pieces(
        &self,
        outcome: &crate::storage::ScrubOutcome,
    ) -> Result<bool> {
        let Some(job) = self
            .storage
            .lock()
            .await
            .prepare_forget_damaged_pieces(outcome)?
        else {
            return Ok(false);
        };
        let io_guard = self.enter_io_job();
        tokio::task::spawn_blocking(move || {
            let _io_guard = io_guard;
            job.execute_checked()
        })
        .await
        .map_err(|e| BtError::Protocol(format!("fast-resume save task failed: {e}")))?
    }

    pub fn wire_infohash(&self) -> [u8; 20] {
        self.meta.wire_infohash()
    }

    pub fn all_wire_infohashes(&self) -> Vec<[u8; 20]> {
        self.meta.all_wire_infohashes()
    }

    pub fn webseed_lease_outcome(&self) -> Option<crate::webseed::WebSeedLeaseOutcome> {
        self.webseed_client.lease_outcome()
    }

    /// Dynamically rotate or clear the WebSeed Turbo lease on a long-lived swarm (e.g. `hf_proxy`),
    /// scaling up workers when a fresh lease is attached or letting excess workers scale down when
    /// cleared.
    pub async fn update_webseed_lease(self: &Arc<Self>, next: Option<WebSeedLease>) {
        let has_next = next.is_some();
        let scoped = next.map(|l| {
            if let Some(ih2) = self.meta.infohash_v2_hex() {
                l.with_infohash_v2(ih2)
            } else {
                l
            }
        });
        if self.webseed_client.update_lease(scoped)
            && has_next
            && !*self.shutdown_tx.borrow()
            && !self.storage.lock().await.is_complete()
        {
            self.spawn_webseed_workers();
        }
    }

    fn note_downloaded_bytes(&self, bytes: u64, from_webseed: bool) {
        if bytes == 0 {
            return;
        }
        self.bytes_downloaded.fetch_add(bytes, Ordering::Relaxed);
        if from_webseed {
            self.bytes_from_webseed.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.bytes_from_p2p.fetch_add(bytes, Ordering::Relaxed);
        }
        if self.first_byte_elapsed_ms.load(Ordering::Relaxed) == 0 {
            let elapsed = self
                .created_at
                .elapsed()
                .as_millis()
                .clamp(1, u128::from(u32::MAX)) as u64;
            let _ = self.first_byte_elapsed_ms.compare_exchange(
                0,
                elapsed,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    pub async fn stats(&self) -> SwarmStats {
        let storage = self.storage.lock().await;
        let first_ms = self.first_byte_elapsed_ms.load(Ordering::Relaxed);
        SwarmStats {
            name: self.meta.name.clone(),
            infohash_v2: self.meta.infohash_v2_hex(),
            infohash_v1: self.meta.infohash_v1_hex(),
            total_pieces: storage.piece_count(),
            wanted_pieces: storage.wanted_count(),
            have_pieces: storage.have_count(),
            bytes_verified: storage.bytes_verified(),
            bytes_wanted: storage.bytes_wanted(),
            complete: storage.is_complete(),
            connected_peers: self.connected_peers.load(Ordering::Relaxed),
            encrypted_peers: self.encrypted_peers.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            bytes_from_p2p: self.bytes_from_p2p.load(Ordering::Relaxed),
            bytes_from_webseed: self.bytes_from_webseed.load(Ordering::Relaxed),
            ttfb_ms: (first_ms > 0).then(|| first_ms.min(u64::from(u32::MAX)) as u32),
            peers_connected_max: self.peers_connected_max.load(Ordering::Relaxed),
            webseed_rate_limited: self.webseed_rate_limited.load(Ordering::Relaxed),
        }
    }

    /// Lock-free check for whether WebSeed requests have hit rate limits / exhaustion.
    pub fn is_webseed_rate_limited(&self) -> bool {
        self.webseed_rate_limited.load(Ordering::Relaxed)
    }

    /// Add candidate peer addresses (from DHT, trackers, PEX, or static tests) and dial them
    /// within strict concurrency bounds. Reserves `active_peer_addrs` and a `dial_sem` permit
    /// synchronously before spawning so PEX spam cannot trigger task-spawn storms or eclipse all
    /// `max_peers_per_swarm` slots with dead dials.
    pub async fn add_peers(self: &Arc<Self>, peers: impl IntoIterator<Item = SocketAddr>) {
        self.add_peers_with_source(peers, false).await;
    }

    async fn add_peers_with_source(
        self: &Arc<Self>,
        peers: impl IntoIterator<Item = SocketAddr>,
        from_pex: bool,
    ) {
        if *self.shutdown_tx.borrow() {
            return;
        }
        // A full swarm normally stops dialling. While still downloading, one probe dial per call
        // is allowed when a connected peer is giving us (next to) nothing: if the candidate
        // turns out to be a live peer of this torrent, it is admitted on probation and, if it
        // stays, takes the slot of that lowest-value peer (`PeerRegistry::promote`). Never for PEX-sourced candidates (a connected peer must not
        // be able to trigger evictions by gossiping addresses), never when seeding.
        let mut probe_dials = 0usize;
        if self.connected_peers.load(Ordering::Relaxed) >= self.config.max_peers_per_swarm {
            if from_pex || self.storage.lock().await.is_complete() {
                return;
            }
            let has_victim = self.eviction_policy(false, false).is_some_and(|policy| {
                self.peer_slots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .has_victim(Instant::now(), policy)
            });
            if !has_victim {
                return;
            }
            probe_dials = 1;
        }
        // Round-robin across normalized IPs (exempting loopback) and enforce per-IP dial caps
        // so a single malicious responder flooding 200 ports on one IP/prefix cannot exhaust all
        // `dial_sem` slots and drop honest peers later in the slice.
        let mut seen = HashSet::new();
        let mut by_ip: HashMap<IpAddr, VecDeque<SocketAddr>> = HashMap::new();
        let mut ip_order: Vec<IpAddr> = Vec::new();
        for raw_addr in peers {
            let addr = crate::udp_mux::canonicalize_udp_addr(raw_addr);
            if addr.port() == 0 || !seen.insert(addr) || self.is_ip_banned(addr.ip()) {
                continue;
            }
            let bucket = if addr.ip().is_loopback() {
                addr.ip()
            } else {
                crate::webseed::normalize_rate_limit_ip(addr.ip())
            };
            let q = by_ip.entry(bucket).or_insert_with(|| {
                ip_order.push(bucket);
                VecDeque::new()
            });
            if addr.ip().is_loopback() || q.len() < MAX_PEERS_PER_IP_PER_SWARM {
                q.push_back(addr);
            }
        }
        let mut ordered_peers: Vec<SocketAddr> = Vec::new();
        loop {
            let mut progressed = false;
            for ip in &ip_order {
                if let Some(addr) = by_ip.get_mut(ip).and_then(VecDeque::pop_front) {
                    ordered_peers.push(addr);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }

        let mut to_dial: Vec<(
            SocketAddr,
            tokio::sync::OwnedSemaphorePermit,
            Option<tokio::sync::OwnedSemaphorePermit>,
        )> = Vec::new();
        {
            let mut active = self.active_peer_addrs.lock().await;
            let mut active_by_ip: HashMap<IpAddr, usize> = HashMap::new();
            let mut active_by_prefix: HashMap<IpAddr, usize> = HashMap::new();
            // Per-/24 dial cap: public IPv4 only, like the per-swarm slot cap it mirrors.
            let capped_prefix = |ip: IpAddr| {
                (!crate::webseed::is_non_public_ip(ip))
                    .then(|| peer_prefix_group(ip))
                    .flatten()
            };
            for a in active.iter() {
                if !a.ip().is_loopback() {
                    let b = crate::webseed::normalize_rate_limit_ip(a.ip());
                    *active_by_ip.entry(b).or_insert(0) += 1;
                }
                if let Some(g) = capped_prefix(a.ip()) {
                    *active_by_prefix.entry(g).or_insert(0) += 1;
                }
            }
            for addr in ordered_peers {
                if active.contains(&addr) {
                    continue;
                }
                let over_capacity = active.len() >= self.config.max_peers_per_swarm
                    || self.connected_peers.load(Ordering::Relaxed)
                        >= self.config.max_peers_per_swarm;
                if over_capacity && probe_dials == 0 {
                    continue;
                }
                let norm = (!addr.ip().is_loopback())
                    .then(|| crate::webseed::normalize_rate_limit_ip(addr.ip()));
                if let Some(b) = norm {
                    if active_by_ip.get(&b).copied().unwrap_or(0) >= MAX_PEERS_PER_IP_PER_SWARM {
                        continue;
                    }
                }
                let prefix = capped_prefix(addr.ip());
                if let Some(g) = prefix {
                    if active_by_prefix.get(&g).copied().unwrap_or(0)
                        >= MAX_PEERS_PER_PREFIX_PER_SWARM
                    {
                        continue;
                    }
                }
                let pex_permit = if from_pex {
                    match self.pex_dial_sem.clone().try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => break,
                    }
                } else {
                    None
                };
                let Ok(permit) = self.dial_sem.clone().try_acquire_owned() else {
                    break;
                };
                active.insert(addr);
                if let Some(b) = norm {
                    *active_by_ip.entry(b).or_insert(0) += 1;
                }
                if let Some(g) = prefix {
                    *active_by_prefix.entry(g).or_insert(0) += 1;
                }
                if over_capacity {
                    probe_dials -= 1;
                }
                to_dial.push((addr, permit, pex_permit));
            }
        }
        for (addr, permit, pex_permit) in to_dial {
            let swarm = self.clone();
            tokio::spawn(async move {
                swarm.dial_peer(addr, permit, pex_permit).await;
            });
        }
    }

    /// Send a BEP-55 `ut_holepunch` rendezvous request to a connected relay peer asking it to
    /// coordinate simultaneous uTP NAT hole-punching with `target_addr`.
    pub async fn request_holepunch(
        &self,
        relay_addr: SocketAddr,
        target_addr: SocketAddr,
    ) -> Result<()> {
        if self.meta.is_private {
            return Err(BtError::Protocol(
                "BEP-55 ut_holepunch is disabled for BEP-27 private torrents".into(),
            ));
        }
        if target_addr.port() == 0 {
            return Err(BtError::Protocol(
                "invalid port 0 in holepunch target".into(),
            ));
        }
        let tx = {
            let map = self
                .holepunch_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(handle) = map.get(&relay_addr) else {
                return Err(BtError::Protocol(format!(
                    "relay peer {relay_addr} is not connected to this swarm"
                )));
            };
            if handle.remote_ext_id == 0 {
                return Err(BtError::Protocol(format!(
                    "relay peer {relay_addr} does not advertise ut_holepunch"
                )));
            }
            handle.tx.clone()
        };
        tx.try_send(HolepunchMessage::Rendezvous(target_addr))
            .map_err(|_| BtError::Protocol("relay peer holepunch queue full or closed".into()))
    }

    fn allow_holepunch_relay(&self) -> bool {
        let mut w = self
            .holepunch_relay_window
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if w.0.elapsed() >= Duration::from_secs(60) {
            *w = (Instant::now(), 0);
        }
        if w.1 >= MAX_HOLEPUNCH_RELAYS_PER_SWARM_PER_MIN {
            return false;
        }
        w.1 += 1;
        true
    }

    /// Initiate a direct uTP hole-punching dial in response to a BEP-55 `Connect` message.
    fn dial_utp_holepunch(
        self: &Arc<Self>,
        raw_peer_addr: SocketAddr,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let swarm = self.clone();
        Box::pin(async move {
            let peer_addr = crate::udp_mux::canonicalize_udp_addr(raw_peer_addr);
            if *swarm.shutdown_tx.borrow()
                || swarm.is_ip_banned(peer_addr.ip())
                || swarm.requires_encrypted_peers()
                || swarm.connected_peers.load(Ordering::Acquire) >= swarm.config.max_peers_per_swarm
            {
                return;
            }
            if peer_addr.port() == 0 {
                return;
            }
            let Ok(dial_permit) = swarm.dial_sem.clone().try_acquire_owned() else {
                return;
            };
            let Ok(pex_permit) = swarm.pex_dial_sem.clone().try_acquire_owned() else {
                return;
            };
            {
                let mut active = swarm.active_peer_addrs.lock().await;
                if active.len() >= swarm.config.max_peers_per_swarm || active.contains(&peer_addr) {
                    return;
                }
                if !peer_addr.ip().is_loopback() {
                    let bucket = rate_bucket(peer_addr.ip());
                    let prefix = capped_prefix(peer_addr.ip());
                    let mut same_ip = 0usize;
                    let mut same_prefix = 0usize;
                    for existing in active.iter() {
                        if bucket.is_some() && rate_bucket(existing.ip()) == bucket {
                            same_ip += 1;
                        }
                        if prefix.is_some() && capped_prefix(existing.ip()) == prefix {
                            same_prefix += 1;
                        }
                    }
                    if same_ip >= MAX_PEERS_PER_IP_PER_SWARM
                        || same_prefix >= MAX_PEERS_PER_PREFIX_PER_SWARM
                    {
                        return;
                    }
                }
                active.insert(peer_addr);
            }
            tokio::spawn(async move {
                let res = match swarm.utp.connect(peer_addr, Duration::from_secs(5)).await {
                    Ok(stream) => {
                        drop(dial_permit);
                        drop(pex_permit);
                        swarm.run_outbound_stream(stream, peer_addr, false).await
                    }
                    Err(e) => {
                        drop(dial_permit);
                        drop(pex_permit);
                        Err(e)
                    }
                };
                let _ = res;
                swarm.active_peer_addrs.lock().await.remove(&peer_addr);
            });
        })
    }

    pub(crate) fn local_tcp_port(&self) -> u16 {
        self.local_tcp_port
    }

    pub(crate) fn advertised_tcp_port(&self) -> u16 {
        let p = self.advertised_port.load(Ordering::Relaxed);
        if p != 0 {
            p
        } else {
            self.local_tcp_port
        }
    }

    pub(crate) fn udp_mux(&self) -> &Arc<UdpMux> {
        &self.udp_mux
    }

    pub(crate) fn connected_peer_count(&self) -> usize {
        self.connected_peers.load(Ordering::Acquire)
    }

    pub(crate) fn direct_bt_pieces_verified(&self) -> u64 {
        self.direct_bt_pieces_verified.load(Ordering::Acquire)
    }

    /// Initiate a direct simultaneous uTP hole-punch dial (e.g. triggered by in-band `0x10`
    /// WebRTC direct-upgrade coordination so NATed Pipe nodes punch UDP pinholes simultaneously).
    pub(crate) fn dial_utp_holepunch_addr(self: &Arc<Self>, raw_peer_addr: SocketAddr) {
        let swarm = self.clone();
        tokio::spawn(async move {
            swarm.dial_utp_holepunch(raw_peer_addr).await;
        });
    }

    /// Happy-Eyeballs direct NAT upgrade coordinated over an open `pipe-bt-v1` WebRTC channel:
    /// races Direct TCP (PQ TLS 1.3, ~8–10 Gbps) and simultaneous uTP NAT hole-punching in
    /// parallel so uTP `ST_SYN` opens NAT UDP pinholes at `t=0ms` while preferring TCP whenever
    /// reachable (same-LAN, UPnP/NAT-PMP/PCP, or public IP).
    pub(crate) fn dial_direct_nat_upgrade(
        self: &Arc<Self>,
        raw_tcp_addrs: Vec<SocketAddr>,
        raw_utp_addrs: Vec<SocketAddr>,
    ) {
        let swarm = self.clone();
        tokio::spawn(async move {
            if *swarm.shutdown_tx.borrow()
                || swarm.connected_peers.load(Ordering::Acquire) >= swarm.config.max_peers_per_swarm
            {
                return;
            }
            let tcp_addrs: Vec<SocketAddr> = raw_tcp_addrs
                .into_iter()
                .map(crate::udp_mux::canonicalize_udp_addr)
                .filter(|a| a.port() != 0 && !swarm.is_ip_banned(a.ip()))
                .collect();
            let utp_addrs: Vec<SocketAddr> = if swarm.requires_encrypted_peers() {
                Vec::new()
            } else {
                raw_utp_addrs
                    .into_iter()
                    .map(crate::udp_mux::canonicalize_udp_addr)
                    .filter(|a| a.port() != 0 && !swarm.is_ip_banned(a.ip()))
                    .collect()
            };
            let Some(&guard_addr) = tcp_addrs.first().or_else(|| utp_addrs.first()) else {
                return;
            };
            let Ok(dial_permit) = swarm.dial_sem.clone().try_acquire_owned() else {
                return;
            };
            {
                let mut active = swarm.active_peer_addrs.lock().await;
                if active.len() >= swarm.config.max_peers_per_swarm
                    || tcp_addrs.iter().any(|a| active.contains(a))
                    || utp_addrs.iter().any(|a| active.contains(a))
                {
                    return;
                }
                if !guard_addr.ip().is_loopback() {
                    let bucket = rate_bucket(guard_addr.ip());
                    let prefix = capped_prefix(guard_addr.ip());
                    let mut same_ip = 0usize;
                    let mut same_prefix = 0usize;
                    for existing in active.iter() {
                        if bucket.is_some() && rate_bucket(existing.ip()) == bucket {
                            same_ip += 1;
                        }
                        if prefix.is_some() && capped_prefix(existing.ip()) == prefix {
                            same_prefix += 1;
                        }
                    }
                    if same_ip >= MAX_PEERS_PER_IP_PER_SWARM
                        || same_prefix >= MAX_PEERS_PER_PREFIX_PER_SWARM
                    {
                        return;
                    }
                }
                active.insert(guard_addr);
            }

            enum DirectWin {
                Tls(SocketAddr, Box<tokio_rustls::client::TlsStream<TcpStream>>),
                PlainTcp(SocketAddr, TcpStream),
                Utp(SocketAddr, crate::utp::UtpStream),
            }

            let mut tcp_set: tokio::task::JoinSet<Option<DirectWin>> = tokio::task::JoinSet::new();
            for addr in tcp_addrs {
                let sw_c = swarm.clone();
                tcp_set.spawn(async move {
                    if sw_c.config.peer_encryption != PeerEncryptionMode::Plaintext {
                        if let Ok(tls) = connect_tcp_pq_tls_with_material(
                            addr,
                            Duration::from_millis(2500),
                            &sw_c.node_tls,
                            &sw_c.config.allowed_peer_pubkeys,
                        )
                        .await
                        {
                            return Some(DirectWin::Tls(addr, Box::new(tls)));
                        }
                        if sw_c.requires_encrypted_peers() {
                            return None;
                        }
                    }
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_millis(2000), TcpStream::connect(addr))
                            .await
                    {
                        configure_peer_tcp_stream(&stream);
                        return Some(DirectWin::PlainTcp(addr, stream));
                    }
                    None
                });
            }

            let mut utp_set: tokio::task::JoinSet<Option<DirectWin>> = tokio::task::JoinSet::new();
            let mut utp_pending = Some(utp_addrs);
            // Give Direct TCP (PQ TLS 1.3, ~8–10 Gbps) a brief 50ms head start synchronized with
            // the seeder before launching simultaneous uTP hole-punching, so reachable TCP peers
            // get a clean uncontended TCP stream while firewalled dual-NAT peers punch uTP together.
            let mut utp_launch_at = if tcp_set.is_empty() {
                None
            } else {
                Some(tokio::time::Instant::now() + Duration::from_millis(50))
            };
            if utp_launch_at.is_none() {
                if let Some(addrs) = utp_pending.take() {
                    for addr in addrs {
                        let utp_c = swarm.utp.clone();
                        utp_set.spawn(async move {
                            utp_c
                                .connect(addr, Duration::from_secs(4))
                                .await
                                .ok()
                                .map(|s| DirectWin::Utp(addr, s))
                        });
                    }
                }
            }

            let mut winner: Option<DirectWin> = None;
            let mut utp_fallback: Option<DirectWin> = None;
            let mut tcp_grace_deadline: Option<tokio::time::Instant> = None;

            loop {
                if tcp_set.is_empty() && utp_set.is_empty() && utp_pending.is_none() {
                    break;
                }
                let utp_start_sleep = async {
                    if let Some(d) = utp_launch_at {
                        tokio::time::sleep_until(d).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                let grace_sleep = async {
                    if let Some(d) = tcp_grace_deadline {
                        tokio::time::sleep_until(d).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    Some(res) = tcp_set.join_next(), if !tcp_set.is_empty() => {
                        if let Ok(Some(win)) = res {
                            winner = Some(win);
                            break;
                        }
                        if tcp_set.is_empty() {
                            if utp_fallback.is_some() {
                                winner = utp_fallback.take();
                                break;
                            }
                            // TCP failed fast (e.g. ECONNREFUSED): punch uTP immediately!
                            utp_launch_at = None;
                            if let Some(addrs) = utp_pending.take() {
                                for addr in addrs {
                                    let utp_c = swarm.utp.clone();
                                    utp_set.spawn(async move {
                                        utp_c
                                            .connect(addr, Duration::from_secs(4))
                                            .await
                                            .ok()
                                            .map(|s| DirectWin::Utp(addr, s))
                                    });
                                }
                            }
                        }
                    }
                    _ = utp_start_sleep => {
                        utp_launch_at = None;
                        if let Some(addrs) = utp_pending.take() {
                            for addr in addrs {
                                let utp_c = swarm.utp.clone();
                                utp_set.spawn(async move {
                                    utp_c
                                        .connect(addr, Duration::from_secs(4))
                                        .await
                                        .ok()
                                        .map(|s| DirectWin::Utp(addr, s))
                                });
                            }
                        }
                    }
                    Some(res) = utp_set.join_next(), if !utp_set.is_empty() && utp_fallback.is_none() => {
                        if let Ok(Some(win)) = res {
                            if tcp_set.is_empty() {
                                winner = Some(win);
                                break;
                            }
                            // Give in-flight TCP PQ TLS 1.3 a brief 80ms grace window so TCP
                            // still wins whenever reachable; otherwise switch to uTP immediately.
                            utp_fallback = Some(win);
                            tcp_grace_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                        }
                    }
                    _ = grace_sleep => {
                        winner = utp_fallback.take();
                        break;
                    }
                }
            }
            tcp_set.abort_all();
            utp_set.abort_all();
            drop(dial_permit);

            if let Some(win) = winner {
                let _ = match win {
                    DirectWin::Tls(addr, stream) => {
                        swarm.run_outbound_stream(*stream, addr, true).await
                    }
                    DirectWin::PlainTcp(addr, stream) => {
                        swarm.run_outbound_stream(stream, addr, false).await
                    }
                    DirectWin::Utp(addr, stream) => {
                        swarm.run_outbound_stream(stream, addr, false).await
                    }
                };
            }
            swarm.active_peer_addrs.lock().await.remove(&guard_addr);
        });
    }

    /// Best-effort automatic BEP-55 fallback when a PEX-learned peer fails direct TCP+uTP connect.
    fn try_auto_holepunch_via_any_relay(&self, target_addr: SocketAddr) {
        if self.meta.is_private || target_addr.port() == 0 {
            return;
        }
        let relay_tx = {
            let map = self
                .holepunch_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.values()
                .find(|h| h.remote_ext_id > 0 && h.punch_addr != target_addr)
                .map(|h| h.tx.clone())
        };
        if let Some(tx) = relay_tx {
            let _ = tx.try_send(HolepunchMessage::Rendezvous(target_addr));
        }
    }

    /// Subscribe to this swarm's shutdown watch channel so auxiliary background tasks (e.g.
    /// `hf_proxy` periodic peer rediscovery) terminate cleanly when the swarm shuts down.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Returns `true` while at least one wanted piece has not yet been verified on disk.
    pub async fn has_uncompleted_wanted(&self) -> bool {
        !self.storage.lock().await.is_complete()
    }

    /// Wait until all wanted pieces are downloaded and cryptographically verified.
    pub async fn wait_complete(&self) {
        loop {
            let notified = self.complete_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.storage.lock().await.is_complete() {
                return;
            }
            notified.await;
        }
    }

    /// Dynamically add `rel_path` to this swarm's wanted set so concurrent shard requests share
    /// one active swarm session, waking connected peers and (re)starting WebSeed workers if idle.
    pub async fn want_file(self: &Arc<Self>, rel_path: &str) -> Result<bool> {
        let needs_download = self.storage.lock().await.want_file(rel_path)?;
        if needs_download {
            self.picker.lock().await.endgame_active = false;
            self.want_version.send_modify(|v| *v = v.wrapping_add(1));
            self.spawn_webseed_workers();
        }
        Ok(needs_download)
    }

    /// Returns `true` when every piece covering `rel_path` is already verified in storage.
    pub async fn file_pieces_complete(&self, rel_path: &str) -> bool {
        self.storage.lock().await.file_pieces_complete(rel_path)
    }

    /// Wait until every piece covering `rel_path` is downloaded and cryptographically verified
    /// (waking immediately when `rel_path`'s last piece lands, even if other shards are still in flight).
    pub async fn wait_file_complete(&self, rel_path: &str) -> Result<()> {
        let mut have_rx = self.have_tx.subscribe();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        loop {
            let notified = self.complete_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.storage.lock().await.file_pieces_complete(rel_path) {
                return Ok(());
            }
            if *shutdown_rx.borrow() {
                return Err(BtError::Protocol("swarm shut down".into()));
            }
            tokio::select! {
                _ = have_rx.recv() => {}
                _ = notified => {}
                _ = wait_shutdown(&mut shutdown_rx) => {
                    return Err(BtError::Protocol("swarm shut down".into()));
                }
            }
        }
    }

    /// Announce to all trackers in the torrent metadata and immediately dial discovered peers.
    pub async fn announce_trackers(self: &Arc<Self>, event: TrackerEvent) -> Vec<SocketAddr> {
        if *self.shutdown_tx.borrow() {
            return Vec::new();
        }
        let (left, downloaded, uploaded) = {
            let st = self.storage.lock().await;
            // Always compute `left` against full torrent `total_bytes` so partial/slice seeders
            // never misreport `left=0` (full seeder) to trackers.
            let left = self.meta.total_bytes.saturating_sub(st.bytes_verified());
            (
                left,
                self.bytes_downloaded.load(Ordering::Relaxed),
                self.bytes_uploaded.load(Ordering::Relaxed),
            )
        };
        let mut announce_hashes = vec![self.meta.wire_infohash()];
        if let Some(v2) = self.meta.infohash_v2 {
            let mut v2_trunc = [0u8; 20];
            v2_trunc.copy_from_slice(&v2[..20]);
            if !announce_hashes.contains(&v2_trunc) {
                announce_hashes.push(v2_trunc);
            }
        }
        let mut tasks = Vec::with_capacity(announce_hashes.len() * self.meta.trackers.len());
        for info_hash in announce_hashes {
            let req = AnnounceRequest {
                info_hash,
                peer_id: self.peer_id,
                port: self.advertised_port(),
                uploaded,
                downloaded,
                left,
                event,
            };
            for url in &self.meta.trackers {
                let req_c = req.clone();
                let url_ref = url.as_str();
                tasks.push(async move {
                    tracker::announce_with_options(
                        url_ref,
                        &req_c,
                        Some(&self.udp_mux),
                        &self.http_client,
                        Duration::from_secs(5),
                        self.config.allow_insecure_loopback_webseed,
                    )
                    .await
                });
            }
        }
        let mut discovered = Vec::new();
        for resp in futures_util::future::join_all(tasks)
            .await
            .into_iter()
            .flatten()
        {
            discovered.extend(resp.peers);
        }
        if !discovered.is_empty() && !*self.shutdown_tx.borrow() {
            self.add_peers(discovered.iter().copied()).await;
        }
        discovered
    }

    /// Verify and write one piece a WebSeed returned, then release this worker's claim on it.
    async fn store_webseed_piece(
        self: &Arc<Self>,
        piece_idx: u32,
        bytes: Vec<u8>,
        source_url: &str,
    ) -> WebSeedStore {
        let len = bytes.len() as u64;
        let write_job = {
            let st = self.storage.lock().await;
            st.prepare_write_piece(piece_idx)
        };
        let wrote = match write_job {
            Ok(job) => {
                let io_guard =
                    IoJobGuard::enter(self.active_io_jobs.clone(), self.io_drain_notify.clone());
                match tokio::task::spawn_blocking(move || {
                    let _io_guard = io_guard;
                    job.verify_and_write(&bytes)
                })
                .await
                {
                    Ok(Ok(())) => {
                        let mut st = self.storage.lock().await;
                        Ok(st.commit_written_piece(piece_idx))
                    }
                    Ok(Err(e)) => Err(e),
                    Err(e) => Err(BtError::Protocol(format!(
                        "piece write worker panicked: {e}"
                    ))),
                }
            }
            Err(e) => Err(e),
        };
        match wrote {
            Ok(was_new) => {
                self.webseed_disabled_urls
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(source_url);
                self.webseed_url_cooldown
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(source_url);
                if was_new {
                    self.note_downloaded_bytes(len, true);
                    let _ = self.have_tx.send(piece_idx);
                }
                // SECURITY/CONCURRENCY: Always release `picker` BEFORE locking `storage` (every
                // other call site locks `storage` -> `picker`) to eliminate AB-BA async mutex
                // deadlocks between WebSeed and P2P tasks.
                {
                    let mut picker = self.picker.lock().await;
                    picker.in_flight_webseed.remove(&piece_idx);
                    picker.in_flight_p2p.remove(&piece_idx);
                }
                let (is_done, resume_job) = {
                    let st = self.storage.lock().await;
                    if st.is_complete() {
                        let job = if self.config.read_only_seed {
                            None
                        } else {
                            st.prepare_save_fast_resume().ok()
                        };
                        (true, job)
                    } else {
                        (false, None)
                    }
                };
                if is_done {
                    if let Some(job) = resume_job {
                        let io_guard = IoJobGuard::enter(
                            self.active_io_jobs.clone(),
                            self.io_drain_notify.clone(),
                        );
                        let _ = tokio::task::spawn_blocking(move || {
                            let _io_guard = io_guard;
                            job.execute()
                        })
                        .await;
                    }
                    WebSeedStore::Complete
                } else {
                    WebSeedStore::Stored
                }
            }
            Err(BtError::Integrity(_)) => {
                // Only penalize a WebSeed URL on genuine cryptographic integrity mismatches —
                // NEVER on local disk/IO errors (`ENOSPC`/`EMFILE`).
                let mut map = self
                    .webseed_disabled_urls
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let fails = map.entry(source_url.to_owned()).or_insert(0);
                *fails = fails.saturating_add(1);
                WebSeedStore::Failed
            }
            Err(_) => WebSeedStore::Failed,
        }
    }

    /// Spawn background WebSeed workers if WebSeeds are present and enabled, topping up active
    /// concurrency to `worker_count` (so `want_file()` expansions while 1 worker is still alive
    fn target_webseed_workers(&self) -> usize {
        if self.webseed_client.is_lease_disabled() {
            // Once a lease is disabled (401/402), strictly cap to free-tier concurrency (<= 4)
            // so workers and spawner always agree on the exact target count without respawning.
            self.config.webseed_concurrency.clamp(1, 4)
        } else {
            self.webseed_client
                .active_lease_max_concurrency()
                .unwrap_or(self.config.webseed_concurrency)
                .clamp(1, 32)
        }
    }

    /// restore full parallelism instead of stalling at 1 worker).
    fn spawn_webseed_workers(self: &Arc<Self>) {
        if !self.config.allow_webseed || self.meta.webseeds.is_empty() {
            return;
        }
        let worker_count = self.target_webseed_workers();
        let mut spawn_count = 0usize;
        let _ =
            self.active_webseed_workers
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    if cur >= worker_count {
                        spawn_count = 0;
                        None
                    } else {
                        spawn_count = worker_count - cur;
                        Some(worker_count)
                    }
                });
        if spawn_count == 0 {
            return;
        }
        struct WebseedWorkerGuard {
            counter: Arc<AtomicUsize>,
            released: bool,
        }
        impl WebseedWorkerGuard {
            fn new(counter: Arc<AtomicUsize>) -> Self {
                Self {
                    counter,
                    released: false,
                }
            }
            /// Atomically release this worker slot if active concurrency currently exceeds `cap`.
            fn try_release_if_above(&mut self, cap: usize) -> bool {
                if self.released {
                    return true;
                }
                if self
                    .counter
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        (cur > cap).then_some(cur - 1)
                    })
                    .is_ok()
                {
                    self.released = true;
                    true
                } else {
                    false
                }
            }
        }
        impl Drop for WebseedWorkerGuard {
            fn drop(&mut self) {
                if !self.released {
                    self.counter.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        for _ in 0..spawn_count {
            let swarm = self.clone();
            let guard = WebseedWorkerGuard::new(self.active_webseed_workers.clone());
            tokio::spawn(async move {
                let mut worker_guard = Some(guard);
                let mut shutdown_rx = swarm.shutdown_tx.subscribe();
                if *shutdown_rx.borrow() {
                    return;
                }
                if !swarm.config.webseed_grace.is_zero() {
                    tokio::select! {
                        _ = tokio::time::sleep(swarm.config.webseed_grace) => {}
                        _ = wait_shutdown(&mut shutdown_rx) => return,
                    }
                }
                // Failed requests in a row, each halving the next run (see `webseed_run_budget`).
                let mut failures_in_row: u32 = 0;
                loop {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                    let live_cap = swarm.target_webseed_workers();
                    if worker_guard
                        .as_mut()
                        .is_some_and(|g| g.try_release_if_above(live_cap))
                    {
                        // Drop excess Turbo concurrency cleanly after lease exhaustion (HTTP 402)
                        // or dynamic lease clear, releasing the worker slot and re-checking
                        // completion so concurrent `want_file()` expansions cannot suffer a lost wakeup.
                        drop(worker_guard.take());
                        if !*shutdown_rx.borrow() && !swarm.storage.lock().await.is_complete() {
                            swarm.spawn_webseed_workers();
                        }
                        return;
                    }
                    if swarm.storage.lock().await.is_complete() {
                        swarm.complete_notify.notify_waiters();
                        // Release worker count BEFORE re-checking `is_complete()` so a concurrent
                        // `want_file()` expanding the wanted set can never suffer a lost wakeup.
                        drop(worker_guard.take());
                        if !*shutdown_rx.borrow() && !swarm.storage.lock().await.is_complete() {
                            swarm.spawn_webseed_workers();
                        }
                        return;
                    }
                    // Lock order: `storage`, then `picker`, as everywhere else.
                    let run = {
                        let st = swarm.storage.lock().await;
                        let budget = if swarm.webseed_client.is_single_piece_only()
                            && !swarm.webseed_client.is_lease_disabled()
                        {
                            // Step down to single-piece requests to drain remaining tail bytes of
                            // a Paid Turbo lease without triggering 402 on 16 MiB coalesced runs.
                            1
                        } else {
                            let mut target_bytes =
                                if swarm.webseed_client.has_active_boost_or_turbo_lease() {
                                    let base = WEBSEED_RUN_TARGET_BYTES_TURBO;
                                    match swarm.webseed_client.observed_lease_remaining_bytes() {
                                        Some(rem) => base.min(rem.max(1)),
                                        None => base,
                                    }
                                } else {
                                    WEBSEED_RUN_TARGET_BYTES
                                };
                            // Clamp worker claim size using the first active (non-disabled,
                            // non-cooling-down) WebSeed mirror's learned range cap (falling back
                            // to the first non-disabled mirror if all are cooling down), so an
                            // uncontacted fallback mirror never disables cap clamping on the
                            // active primary mirror and a broken/disabled mirror never poisons
                            // healthy ones.
                            let enabled_max_cap = {
                                let disabled_map = swarm
                                    .webseed_disabled_urls
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                let cooldown_map = swarm
                                    .webseed_url_cooldown
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                let now = Instant::now();
                                let mut primary_active: Option<&String> = None;
                                let mut first_enabled: Option<&String> = None;
                                for u in &swarm.meta.webseeds {
                                    if disabled_map.get(u).copied().unwrap_or(0)
                                        >= MAX_WEBSEED_CONSECUTIVE_VERIFY_FAILS
                                    {
                                        continue;
                                    }
                                    if first_enabled.is_none() {
                                        first_enabled = Some(u);
                                    }
                                    let cooling_down =
                                        cooldown_map.get(u).is_some_and(|&(_, until)| until > now);
                                    if !cooling_down {
                                        primary_active = Some(u);
                                        break;
                                    }
                                }
                                primary_active
                                    .or(first_enabled)
                                    .and_then(|u| swarm.webseed_client.learned_max_range_bytes(u))
                                    .filter(|&cap| cap > 0)
                            };
                            if let Some(learned_cap) = enabled_max_cap {
                                target_bytes = target_bytes.min(learned_cap.max(1));
                            }
                            webseed_run_budget_with_target(
                                target_bytes,
                                swarm.download_limiter.rate_bps(),
                                live_cap,
                                failures_in_row,
                            )
                        };
                        let claimed = swarm.picker.lock().await.claim_webseed_run(&st, budget);
                        claimed
                            .iter()
                            .map(|&idx| st.pieces()[idx as usize].clone())
                            .collect::<Vec<PieceInfo>>()
                    };
                    if run.is_empty() {
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                            _ = wait_shutdown(&mut shutdown_rx) => return,
                        }
                    }

                    // Pieces still claimed by this worker: each verified piece is committed and
                    // released incrementally as chunks stream off the HTTP Range response.
                    let mut remaining_run = run;
                    let mut any_stored = false;
                    let mut hit_rate_limit = false;
                    let mut hit_lease_ended = false;
                    let mut hit_lease_stepdown = false;
                    let has_healthy_mirror = {
                        let disabled_map = swarm
                            .webseed_disabled_urls
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let cooldown_map = swarm
                            .webseed_url_cooldown
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let now = Instant::now();
                        swarm.meta.webseeds.iter().any(|u| {
                            disabled_map.get(u).copied().unwrap_or(0)
                                < MAX_WEBSEED_CONSECUTIVE_VERIFY_FAILS
                                && !cooldown_map.get(u).is_some_and(|&(_, until)| until > now)
                        })
                    };
                    for ws_url in &swarm.meta.webseeds {
                        if *shutdown_rx.borrow() || remaining_run.is_empty() {
                            break;
                        }
                        let disabled = swarm
                            .webseed_disabled_urls
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(ws_url)
                            .copied()
                            .unwrap_or(0)
                            >= MAX_WEBSEED_CONSECUTIVE_VERIFY_FAILS;
                        if disabled {
                            continue;
                        }
                        if has_healthy_mirror {
                            let cooling_down = swarm
                                .webseed_url_cooldown
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(ws_url)
                                .is_some_and(|&(_, until)| until > Instant::now());
                            if cooling_down {
                                continue;
                            }
                        }
                        let stored_in_attempt =
                            Arc::new(std::sync::Mutex::new(HashSet::<u32>::new()));
                        let torrent_completed = Arc::new(AtomicBool::new(false));
                        let stored_cb = stored_in_attempt.clone();
                        let complete_cb = torrent_completed.clone();
                        let swarm_cb = swarm.clone();
                        let ws_url_owned = ws_url.clone();
                        let fetch_res = tokio::select! {
                            _ = wait_shutdown(&mut shutdown_rx) => {
                                let mut picker = swarm.picker.lock().await;
                                for info in &remaining_run {
                                    picker.in_flight_webseed.remove(&info.index);
                                }
                                return;
                            }
                            res = swarm.webseed_client.fetch_piece_run_streaming(
                                ws_url,
                                &swarm.meta,
                                &remaining_run,
                                &swarm.download_limiter,
                                move |piece_idx, piece_bytes| {
                                    let stored_c = stored_cb.clone();
                                    let complete_c = complete_cb.clone();
                                    let sw_c = swarm_cb.clone();
                                    let url_c = ws_url_owned.clone();
                                    async move {
                                        match sw_c
                                            .store_webseed_piece(piece_idx, piece_bytes, &url_c)
                                            .await
                                        {
                                            WebSeedStore::Complete => {
                                                stored_c
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .insert(piece_idx);
                                                complete_c.store(true, Ordering::Release);
                                                false
                                            }
                                            WebSeedStore::Stored => {
                                                stored_c
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .insert(piece_idx);
                                                true
                                            }
                                            // Stop streaming immediately on a corrupt/failed piece
                                            // so `remaining_run` never develops non-contiguous holes.
                                            WebSeedStore::Failed => false,
                                        }
                                    }
                                },
                            ) => res,
                        };
                        let any_stored_this_url = {
                            let newly_stored =
                                stored_in_attempt.lock().unwrap_or_else(|e| e.into_inner());
                            if !newly_stored.is_empty() {
                                any_stored = true;
                                remaining_run.retain(|p| !newly_stored.contains(&p.index));
                                true
                            } else {
                                false
                            }
                        };
                        if torrent_completed.load(Ordering::Acquire) {
                            // Release any unclaimed tail pieces in `remaining_run` so future
                            // `want_file()` expansions (e.g. `hf_proxy`) never deadlock on leaked
                            // `in_flight_webseed` entries.
                            if !remaining_run.is_empty() {
                                let mut picker = swarm.picker.lock().await;
                                for info in &remaining_run {
                                    picker.in_flight_webseed.remove(&info.index);
                                }
                            }
                            swarm.complete_notify.notify_waiters();
                            drop(worker_guard.take());
                            if !*shutdown_rx.borrow() && !swarm.storage.lock().await.is_complete() {
                                swarm.spawn_webseed_workers();
                            }
                            return;
                        }
                        let record_mirror_cooldown = |url: &str| {
                            let mut cmap = swarm
                                .webseed_url_cooldown
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            let entry = cmap.entry(url.to_owned()).or_insert((0, Instant::now()));
                            entry.0 = entry.0.saturating_add(1).min(8);
                            let secs = 5u64
                                .saturating_mul(1u64 << (entry.0.saturating_sub(1).min(4)))
                                .min(60);
                            entry.1 = Instant::now() + Duration::from_secs(secs);
                        };
                        match fetch_res {
                            Ok(()) => {
                                if any_stored_this_url {
                                    swarm
                                        .webseed_url_cooldown
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(ws_url);
                                }
                                if remaining_run.is_empty() {
                                    break;
                                }
                            }
                            Err(BtError::WebSeed(msg)) if msg.starts_with("rate_limited:") => {
                                hit_rate_limit = true;
                                swarm.webseed_rate_limited.store(true, Ordering::Relaxed);
                                if !any_stored_this_url {
                                    record_mirror_cooldown(ws_url);
                                }
                            }
                            Err(BtError::WebSeed(msg))
                                if msg.starts_with("lease_run_too_large:") =>
                            {
                                hit_lease_stepdown = true;
                            }
                            Err(BtError::WebSeed(msg))
                                if msg.starts_with("lease_exhausted:")
                                    || msg.starts_with("lease_expired:") =>
                            {
                                hit_lease_ended = true;
                                swarm.webseed_client.disable_lease();
                                swarm.webseed_rate_limited.store(true, Ordering::Relaxed);
                            }
                            Err(_) => {
                                if !any_stored_this_url {
                                    record_mirror_cooldown(ws_url);
                                }
                            }
                        }
                    }

                    if *shutdown_rx.borrow() {
                        if !remaining_run.is_empty() {
                            let mut picker = swarm.picker.lock().await;
                            for info in &remaining_run {
                                picker.in_flight_webseed.remove(&info.index);
                            }
                        }
                        return;
                    }
                    if any_stored {
                        failures_in_row = failures_in_row.saturating_sub(1);
                    } else if !hit_rate_limit && !hit_lease_ended && !hit_lease_stepdown {
                        failures_in_row = (failures_in_row + 1).min(16);
                    }
                    if remaining_run.is_empty() {
                        continue;
                    }
                    // Release claims on failure and back off politely (longer when HTTP 429 throttled)
                    {
                        let mut picker = swarm.picker.lock().await;
                        for info in &remaining_run {
                            picker.in_flight_webseed.remove(&info.index);
                        }
                    }
                    if hit_lease_ended
                        && worker_guard
                            .as_mut()
                            .is_some_and(|g| g.try_release_if_above(swarm.target_webseed_workers()))
                    {
                        drop(worker_guard.take());
                        if !*shutdown_rx.borrow() && !swarm.storage.lock().await.is_complete() {
                            swarm.spawn_webseed_workers();
                        }
                        return;
                    }
                    let backoff = if hit_rate_limit {
                        Duration::from_secs(3)
                    } else if hit_lease_stepdown {
                        Duration::from_millis(50)
                    } else if hit_lease_ended {
                        Duration::from_millis(250)
                    } else {
                        Duration::from_secs(1)
                    };
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = wait_shutdown(&mut shutdown_rx) => return,
                    }
                }
            });
        }
    }

    async fn connect_tcp_pq_tls(
        &self,
        addr: SocketAddr,
    ) -> std::result::Result<tokio_rustls::client::TlsStream<TcpStream>, PqTlsConnectError> {
        connect_tcp_pq_tls_with_material(
            addr,
            Duration::from_secs(4),
            &self.node_tls,
            &self.config.allowed_peer_pubkeys,
        )
        .await
    }

    fn requires_encrypted_peers(&self) -> bool {
        self.config.peer_encryption == PeerEncryptionMode::Require
            || !self.config.allowed_peer_pubkeys.is_empty()
    }

    fn dial_peer(
        self: Arc<Self>,
        addr: SocketAddr,
        dial_permit: tokio::sync::OwnedSemaphorePermit,
        pex_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            if *self.shutdown_tx.borrow() {
                drop(dial_permit);
                drop(pex_permit);
                self.active_peer_addrs.lock().await.remove(&addr);
                return;
            }
            let was_pex = pex_permit.is_some();
            let require_tls = self.requires_encrypted_peers();
            // Release dial concurrency permits once transport connect + handshake finishes
            // so established peer sessions never starve future outbound dials.
            let res = if require_tls {
                match self.connect_tcp_pq_tls(addr).await {
                    Ok(stream) => {
                        drop(dial_permit);
                        drop(pex_permit);
                        self.run_outbound_stream(stream, addr, true).await
                    }
                    Err(e) => {
                        drop(dial_permit);
                        drop(pex_permit);
                        Err(e.into_bt_error())
                    }
                }
            } else if self.config.prefer_utp {
                match self.utp.connect(addr, Duration::from_secs(4)).await {
                    Ok(stream) => {
                        drop(dial_permit);
                        drop(pex_permit);
                        self.run_outbound_stream(stream, addr, false).await
                    }
                    Err(_) if *self.shutdown_tx.borrow() => {
                        drop(dial_permit);
                        drop(pex_permit);
                        Ok(())
                    }
                    Err(_) => {
                        let tls_attempt =
                            if self.config.peer_encryption == PeerEncryptionMode::Prefer {
                                Some(self.connect_tcp_pq_tls(addr).await)
                            } else {
                                None
                            };
                        match tls_attempt {
                            Some(Ok(stream)) => {
                                drop(dial_permit);
                                drop(pex_permit);
                                self.run_outbound_stream(stream, addr, true).await
                            }
                            Some(Err(PqTlsConnectError::TcpConnect(_))) => {
                                drop(dial_permit);
                                drop(pex_permit);
                                if was_pex && !*self.shutdown_tx.borrow() {
                                    self.try_auto_holepunch_via_any_relay(addr);
                                }
                                Err(BtError::Protocol("connect failed".into()))
                            }
                            None | Some(Err(PqTlsConnectError::TlsHandshake(_))) => {
                                if *self.shutdown_tx.borrow() {
                                    drop(dial_permit);
                                    drop(pex_permit);
                                    Ok(())
                                } else {
                                    match tokio::time::timeout(
                                        Duration::from_secs(4),
                                        TcpStream::connect(addr),
                                    )
                                    .await
                                    {
                                        Ok(Ok(stream)) => {
                                            configure_peer_tcp_stream(&stream);
                                            drop(dial_permit);
                                            drop(pex_permit);
                                            self.run_outbound_stream(stream, addr, false).await
                                        }
                                        _ => {
                                            drop(dial_permit);
                                            drop(pex_permit);
                                            if was_pex && !*self.shutdown_tx.borrow() {
                                                self.try_auto_holepunch_via_any_relay(addr);
                                            }
                                            Err(BtError::Protocol("connect failed".into()))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if self.config.peer_encryption == PeerEncryptionMode::Prefer {
                // Opportunistic PQ TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD) first to defeat ISP
                // BitTorrent DPI throttling, seamlessly falling back to plaintext TCP/uTP for
                // standard third-party BitTorrent clients.
                match self.connect_tcp_pq_tls(addr).await {
                    Ok(stream) => {
                        drop(dial_permit);
                        drop(pex_permit);
                        self.run_outbound_stream(stream, addr, true).await
                    }
                    Err(_) if *self.shutdown_tx.borrow() => {
                        drop(dial_permit);
                        drop(pex_permit);
                        Ok(())
                    }
                    Err(PqTlsConnectError::TlsHandshake(_)) => {
                        match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr))
                            .await
                        {
                            Ok(Ok(stream)) => {
                                configure_peer_tcp_stream(&stream);
                                drop(dial_permit);
                                drop(pex_permit);
                                self.run_outbound_stream(stream, addr, false).await
                            }
                            _ if *self.shutdown_tx.borrow() => {
                                drop(dial_permit);
                                drop(pex_permit);
                                Ok(())
                            }
                            _ => match self.utp.connect(addr, Duration::from_secs(4)).await {
                                Ok(stream) => {
                                    drop(dial_permit);
                                    drop(pex_permit);
                                    self.run_outbound_stream(stream, addr, false).await
                                }
                                Err(e) => {
                                    drop(dial_permit);
                                    drop(pex_permit);
                                    if was_pex && !*self.shutdown_tx.borrow() {
                                        self.try_auto_holepunch_via_any_relay(addr);
                                    }
                                    Err(e)
                                }
                            },
                        }
                    }
                    Err(PqTlsConnectError::TcpConnect(_)) => {
                        match self.utp.connect(addr, Duration::from_secs(4)).await {
                            Ok(stream) => {
                                drop(dial_permit);
                                drop(pex_permit);
                                self.run_outbound_stream(stream, addr, false).await
                            }
                            Err(e) => {
                                drop(dial_permit);
                                drop(pex_permit);
                                if was_pex && !*self.shutdown_tx.borrow() {
                                    self.try_auto_holepunch_via_any_relay(addr);
                                }
                                Err(e)
                            }
                        }
                    }
                }
            } else {
                match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        configure_peer_tcp_stream(&stream);
                        drop(dial_permit);
                        drop(pex_permit);
                        self.run_outbound_stream(stream, addr, false).await
                    }
                    _ if *self.shutdown_tx.borrow() => {
                        drop(dial_permit);
                        drop(pex_permit);
                        Ok(())
                    }
                    _ => match self.utp.connect(addr, Duration::from_secs(4)).await {
                        Ok(stream) => {
                            drop(dial_permit);
                            drop(pex_permit);
                            self.run_outbound_stream(stream, addr, false).await
                        }
                        Err(e) => {
                            drop(dial_permit);
                            drop(pex_permit);
                            if was_pex && !*self.shutdown_tx.borrow() {
                                self.try_auto_holepunch_via_any_relay(addr);
                            }
                            Err(e)
                        }
                    },
                }
            };
            let _ = res;
            self.active_peer_addrs.lock().await.remove(&addr);
        })
    }

    async fn run_outbound_stream_with_hash<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: &Arc<Self>,
        mut stream: S,
        addr: SocketAddr,
        is_encrypted: bool,
        info_hash: [u8; 20],
    ) -> std::result::Result<Result<()>, BtError> {
        if *self.shutdown_tx.borrow() {
            return Ok(Ok(()));
        }
        let _enc_guard =
            is_encrypted.then(|| ConnectedPeerGuard::enter(self.encrypted_peers.clone()));
        let our_hs = Handshake::new(info_hash, self.peer_id, self.meta.infohash_v2.is_some());
        write_handshake_bounded(&mut stream, &our_hs).await?;
        let peer_hs =
            match tokio::time::timeout(Duration::from_secs(5), read_handshake(&mut stream)).await {
                Ok(Ok(hs)) => hs,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(BtError::Protocol("handshake timeout".into())),
            };
        if peer_hs.peer_id == self.peer_id {
            return Ok(Err(BtError::Protocol("self-connection".into())));
        }
        if peer_hs.info_hash != our_hs.info_hash {
            return Err(BtError::Protocol("mismatched info_hash".into()));
        }
        if self.is_ip_banned(addr.ip()) {
            return Ok(Ok(()));
        }
        let Some(guards) = self.acquire_peer_slot(addr, false).await else {
            return Ok(Ok(()));
        };
        Ok(self
            .run_peer_session(stream, addr, peer_hs, false, guards)
            .await)
    }

    async fn run_outbound_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: &Arc<Self>,
        stream: S,
        addr: SocketAddr,
        is_encrypted: bool,
    ) -> Result<()> {
        let hashes = self.meta.all_wire_infohashes();
        let primary = hashes[0];
        match self
            .run_outbound_stream_with_hash(stream, addr, is_encrypted, primary)
            .await
        {
            Ok(session_res) => session_res,
            Err(first_err) => {
                // On BEP-52 hybrid torrents, v2-only peers reject handshakes carrying `infohash_v1`.
                // Retry once over a fresh connection using truncated `infohash_v2[..20]`, except on
                // handshake timeouts (where the peer is unresponsive rather than rejecting v1).
                let Some(&v2_trunc) = hashes.get(1) else {
                    return Err(first_err);
                };
                if matches!(&first_err, BtError::Protocol(m) if m.contains("timeout"))
                    || self.is_ip_banned(addr.ip())
                    || *self.shutdown_tx.borrow()
                {
                    return Err(first_err);
                }
                let Ok(dial_permit) = self.dial_sem.clone().try_acquire_owned() else {
                    return Err(first_err);
                };
                if is_encrypted {
                    let retry_stream = match self.connect_tcp_pq_tls(addr).await {
                        Ok(s) => s,
                        Err(_) => return Err(first_err),
                    };
                    drop(dial_permit);
                    match self
                        .run_outbound_stream_with_hash(retry_stream, addr, true, v2_trunc)
                        .await
                    {
                        Ok(res) => res,
                        Err(e) => Err(e),
                    }
                } else if self.config.prefer_utp {
                    if let Ok(retry_stream) = self.utp.connect(addr, Duration::from_secs(4)).await {
                        drop(dial_permit);
                        match self
                            .run_outbound_stream_with_hash(retry_stream, addr, false, v2_trunc)
                            .await
                        {
                            Ok(res) => res,
                            Err(e) => Err(e),
                        }
                    } else if let Ok(Ok(retry_stream)) =
                        tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await
                    {
                        drop(dial_permit);
                        configure_peer_tcp_stream(&retry_stream);
                        match self
                            .run_outbound_stream_with_hash(retry_stream, addr, false, v2_trunc)
                            .await
                        {
                            Ok(res) => res,
                            Err(e) => Err(e),
                        }
                    } else {
                        Err(first_err)
                    }
                } else if let Ok(Ok(retry_stream)) =
                    tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await
                {
                    drop(dial_permit);
                    configure_peer_tcp_stream(&retry_stream);
                    match self
                        .run_outbound_stream_with_hash(retry_stream, addr, false, v2_trunc)
                        .await
                    {
                        Ok(res) => res,
                        Err(e) => Err(e),
                    }
                } else if let Ok(retry_stream) =
                    self.utp.connect(addr, Duration::from_secs(4)).await
                {
                    drop(dial_permit);
                    match self
                        .run_outbound_stream_with_hash(retry_stream, addr, false, v2_trunc)
                        .await
                    {
                        Ok(res) => res,
                        Err(e) => Err(e),
                    }
                } else {
                    Err(first_err)
                }
            }
        }
    }

    /// Window bytes from which a peer counts as transferring at a healthy rate: normally
    /// `EVICT_HEALTHY_WINDOW_BYTES`, less when our own rate limit cannot give every connected
    /// peer that much (a throttled seeder must not classify all of its leechers as slow).
    fn healthy_window_bytes(&self, seeding: bool) -> u64 {
        let rate = if seeding {
            self.upload_limiter.rate_bps()
        } else {
            self.download_limiter.rate_bps()
        };
        if rate == 0 {
            return EVICT_HEALTHY_WINDOW_BYTES;
        }
        let peers = self.connected_peers.load(Ordering::Relaxed).max(1) as u64;
        let fair_window = rate.saturating_mul(PEER_VALUE_WINDOW.as_secs()) / peers;
        EVICT_HEALTHY_WINDOW_BYTES
            .min(fair_window / 2)
            .max(EVICT_IDLE_WINDOW_BYTES * 2)
    }

    /// Caps on regular sessions: the swarm, and the inbound share of it while downloading.
    fn slot_limits(&self, seeding: bool) -> SlotLimits {
        let max_peers = self.config.max_peers_per_swarm;
        SlotLimits {
            max_peers,
            max_inbound: if seeding {
                max_peers
            } else {
                (max_peers / 2).max(4)
            },
        }
    }

    /// Who may be evicted for a probation session (`None`: nobody, it waits for a free slot).
    ///
    /// * Seeding: slots exist to serve, so an inbound newcomer may displace any peer the policy
    ///   allows (idle and trickling peers first, never the top half by recent download rate).
    ///   Outbound dials of a seeder never evict anybody.
    /// * Leeching: a peer that is giving us data is worth more than a stranger, so only peers
    ///   giving us (next to) nothing are displaced.
    fn eviction_policy(&self, seeding: bool, is_inbound: bool) -> Option<EvictionPolicy> {
        if seeding && !is_inbound {
            return None;
        }
        Some(EvictionPolicy {
            seeding,
            max_tier: if seeding {
                EvictTier::Healthy
            } else {
                EvictTier::Idle
            },
            healthy_window_bytes: self.healthy_window_bytes(seeding),
        })
    }

    /// Reserve a slot for a peer that completed the BitTorrent handshake, before our handshake
    /// is written (inbound) and before any session runs. Never waits: a newcomer that does not
    /// fit under the caps of a full swarm is admitted on probation (see `PeerRegistry`) and
    /// served at once, and nobody is evicted for it unless it stays.
    async fn acquire_peer_slot(&self, addr: SocketAddr, is_inbound: bool) -> Option<SessionGuards> {
        let seeding = self.storage.lock().await.is_complete();
        let (slot, on_probation, displaced) = PeerSlotGuard::admit(
            &self.peer_slots,
            addr,
            is_inbound,
            self.eviction_policy(seeding, is_inbound).is_some(),
            self.slot_limits(seeding),
        )?;
        if let Some(id) = displaced {
            let _ = self.peer_kick_tx.send(PeerKickTarget::Session(id));
        }
        Some(SessionGuards {
            _conn: {
                let g = ConnectedPeerGuard::enter(self.connected_peers.clone());
                let cur = self.connected_peers.load(Ordering::Relaxed);
                self.peers_connected_max.fetch_max(cur, Ordering::Relaxed);
                g
            },
            slot,
            on_probation,
            inbound_pool: None,
        })
    }

    /// Progress-tick settlement of a probation session (see `PeerRegistry::promote`). Returns
    /// whether the session is still on probation, or an error to disconnect it with.
    async fn settle_probation(&self, slot: &PeerSlotGuard, is_inbound: bool) -> Result<bool> {
        let seeding = self.storage.lock().await.is_complete();
        match slot.promote(
            self.slot_limits(seeding),
            self.eviction_policy(seeding, is_inbound),
        ) {
            Promotion::Regular => Ok(false),
            Promotion::Evicted(victim) => {
                let _ = self.peer_kick_tx.send(PeerKickTarget::Session(victim));
                Ok(false)
            }
            Promotion::Waiting => Ok(true),
            Promotion::Expired => Err(BtError::Protocol(
                "swarm full: no slot became available during probation".into(),
            )),
        }
    }

    async fn run_inbound_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: &Arc<Self>,
        mut stream: S,
        addr: SocketAddr,
        peer_hs: Handshake,
        conn: InboundConn,
    ) -> Result<()> {
        if peer_hs.peer_id == self.peer_id || self.is_ip_banned(addr.ip()) {
            return Ok(());
        }
        if self.requires_encrypted_peers() && !conn.is_encrypted {
            return Err(BtError::Protocol(
                "swarm requires PQ TLS 1.3 encrypted peers".into(),
            ));
        }
        if !self.config.allowed_peer_pubkeys.is_empty()
            && !conn
                .peer_tls_pubkey
                .is_some_and(|pk| self.config.allowed_peer_pubkeys.contains(&pk))
        {
            return Err(BtError::Protocol(
                "inbound peer TLS Ed25519 identity not in allowed_peer_pubkeys".into(),
            ));
        }
        let _enc_guard = conn
            .is_encrypted
            .then(|| ConnectedPeerGuard::enter(self.encrypted_peers.clone()));
        // Reserve the slot BEFORE writing our handshake; refused peers get no handshake.
        let Some(mut guards) = self.acquire_peer_slot(addr, true).await else {
            return Ok(());
        };
        // Echo `peer_hs.info_hash` so hybrid swarms support both v1 and BEP-52 truncated-v2 peers.
        let our_hs = Handshake::new(
            peer_hs.info_hash,
            self.peer_id,
            self.meta.infohash_v2.is_some(),
        );
        write_handshake_bounded(&mut stream, &our_hs).await?;
        guards.inbound_pool = conn.pool;
        self.run_peer_session(stream, addr, peer_hs, true, guards)
            .await
    }

    async fn run_peer_session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: &Arc<Self>,
        stream: S,
        addr: SocketAddr,
        peer_hs: Handshake,
        is_inbound: bool,
        guards: SessionGuards,
    ) -> Result<()> {
        // Subscribe to `peer_kick_tx` BEFORE checking `is_ip_banned` so a concurrent ban on a
        // sibling connection mid-handshake can NEVER race past this session unnoticed.
        let kick_rx = self.peer_kick_tx.subscribe();
        if self.is_ip_banned(addr.ip()) || guards.slot.is_evicted() {
            return Ok(());
        }
        let SessionGuards {
            _conn,
            slot,
            on_probation,
            inbound_pool,
        } = guards;
        let _node_session = ConnectedPeerGuard::enter(self.node_shared.sessions.clone());
        let _established = inbound_pool
            .as_ref()
            .map(|pool| pool.enter_session_for(addr.ip(), Instant::now()));
        // Record outbound-dialed listening addresses immediately; inbound peers are recorded
        // only once they advertise a valid listening port `p` in their BEP-10 extension handshake
        // (never poisoning PEX with ephemeral inbound source ports).
        if !is_inbound {
            self.known_peers.lock().await.insert(addr);
        }
        let ctx = PeerSessionCtx {
            is_inbound,
            slot,
            on_probation,
            inbound_pool,
        };
        self.peer_loop(stream, addr, peer_hs, ctx, kick_rx).await
    }

    async fn wait_for_kick(
        &self,
        kick_rx: &mut broadcast::Receiver<PeerKickTarget>,
        addr: SocketAddr,
        session_id: u64,
    ) {
        loop {
            match kick_rx.recv().await {
                Ok(kicked_target) if kicked_target.matches(addr, session_id) => break,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if self.is_ip_banned(addr.ip()) {
                        break;
                    }
                    continue;
                }
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Closed) => {
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    async fn peer_loop<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: &Arc<Self>,
        stream: S,
        addr: SocketAddr,
        peer_hs: Handshake,
        ctx: PeerSessionCtx,
        mut kick_rx: broadcast::Receiver<PeerKickTarget>,
    ) -> Result<()> {
        let PeerSessionCtx {
            is_inbound,
            slot,
            mut on_probation,
            inbound_pool,
        } = ctx;
        let session_id = slot.id;
        // `pipe_id` seeder identity proof: offered only on public torrents that have a v2
        // (SHA-256) infohash, and only when the node identity key is available.
        let seeder_proof: Option<(Arc<SigningKey>, String)> = if self.meta.is_private {
            None
        } else {
            self.node_shared
                .identity_key()
                .zip(self.meta.infohash_v2_hex())
        };
        let mut seeder_proofs_answered: u32 = 0;
        let mut seeder_proof_messages: u32 = 0;
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::with_capacity(PEER_READER_BUF_BYTES, reader);
        type QueuedPeerMsg = (
            Result<PeerMessage>,
            Option<tokio::sync::OwnedSemaphorePermit>,
        );
        let (msg_tx, mut msg_rx) = mpsc::channel::<QueuedPeerMsg>(PEER_MSG_CHANNEL_CAP);
        let msg_budget = Arc::new(Semaphore::new(PEER_MSG_CHANNEL_BYTES));
        let reader_budget = msg_budget.clone();
        let block_pool = BlockBufPool::new();
        let reader_pool = block_pool.clone();
        let _reader_guard = AbortOnDrop(tokio::spawn(async move {
            loop {
                let res = match tokio::time::timeout(
                    PEER_IDLE_TIMEOUT,
                    read_message_pooled(&mut reader, Some(&reader_pool)),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(BtError::Protocol("peer idle timeout".into())),
                };
                let is_err = res.is_err();
                let permit = match &res {
                    Ok(msg) => {
                        let cost = msg.approx_bytes().clamp(1, PEER_MSG_CHANNEL_BYTES) as u32;
                        match reader_budget.clone().acquire_many_owned(cost).await {
                            Ok(p) => Some(p),
                            Err(_) => break,
                        }
                    }
                    Err(_) => None,
                };
                if msg_tx.send((res, permit)).await.is_err() || is_err {
                    break;
                }
            }
        }));

        let mut want_rx = self.want_version.subscribe();
        let piece_count = self.storage.lock().await.piece_count();
        let mut peer_has = vec![false; piece_count];
        let mut peer_choking = true;
        let mut am_interested = false;
        // Block picking scans every piece under the swarm-wide `storage` and `picker` locks.
        // After a scan finds nothing to ask this peer for, don't scan again on every message it
        // sends (a peer that unchokes us and then streams keep-alives would otherwise keep both
        // locks busy). Pick again at once after progress the peer cannot fake (`pick_progress`:
        // we finished a piece, which frees the unfinished-piece caps; or fewer of our requests
        // to it are outstanding); after `EMPTY_PICK_MIN_GAP` if the peer gained a piece or
        // unchoked us (`pick_dirty`, messages it can send at will); else after
        // `EMPTY_PICK_RECHECK` (blocks other peers held may have been released).
        let mut pick_dirty = true;
        let mut pick_progress = false;
        let mut empty_pick_at: Option<Instant> = None;
        let mut empty_pick_in_flight = 0usize;
        let mut unchoke_window_start = Instant::now();
        let mut unchoke_window_count = 0u32;
        let mut received_bitfield = false;
        let mut received_non_ext_msg = false;
        let mut peer_ext = crate::peer_wire::ExtHandshake::default();
        let mut peer_in_flight: HashMap<(u32, usize), (u32, Instant)> = HashMap::new();
        let mut recently_cancelled: HashMap<(u32, usize), Instant> = HashMap::new();
        let mut recently_cancelled_order: VecDeque<(u32, usize)> = VecDeque::new();
        let mut pending_hash_reqs: HashMap<([u8; 32], u32), (u32, Instant)> = HashMap::new();
        let mut peer_leaf_chunks: HashMap<u32, BTreeMap<usize, Vec<[u8; 32]>>> = HashMap::new();
        let mut unsolicited_pieces: u32 = 0;
        let session_started = Instant::now();
        // Milliseconds since `session_started` of the most recent cryptographically verified
        // block (BEP-52 Merkle leaf) or verified piece contributed by this peer.
        let last_verified_dl_ms = Arc::new(AtomicU64::new(0));
        let mut last_block_rx = session_started;
        let mut snub_tracker = PeerSnubTracker::new(session_started);
        let mut peer_pipeline_cap: usize = INITIAL_IN_FLIGHT_BLOCKS_PER_PEER;
        let mut peer_measured_rate_target: Option<usize> = None;
        let mut blocks_rx_in_window: usize = 0;
        let mut last_useful_upload = Instant::now();
        let mut leaf_hash_req_window_start = Instant::now();
        let mut leaf_hash_req_window_count: u32 = 0;
        let mut sent_leaf_hash_window_start = Instant::now();
        let mut sent_leaf_hash_window_count: u32 = 0;
        let mut uncached_leaf_compute_window_start = Instant::now();
        let mut uncached_leaf_compute_window_count: u32 = 0;
        let mut layer_hash_req_window_start = Instant::now();
        let mut layer_hash_req_window_count: u32 = 0;
        let mut hash_req_total_window_start = Instant::now();
        let mut hash_req_total_window_count: u32 = 0;
        let mut block_req_window_start = Instant::now();
        let mut block_req_window_count: u32 = 0;
        let mut tiny_block_req_window_count: u32 = 0;
        let mut meta_req_window_start = Instant::now();
        let mut meta_req_window_count: u32 = 0;
        let mut inbound_hashes_window_start = Instant::now();
        let mut inbound_hashes_window_count: u32 = 0;
        let mut last_pex_received: Option<Instant> = None;
        let mut hp_window_start = Instant::now();
        let mut hp_window_count: u32 = 0;
        let (hp_tx, mut hp_rx) = mpsc::channel::<HolepunchMessage>(16);
        let mut peer_punch_addr = addr;
        let mut received_ext_handshake = false;
        struct HolepunchRegGuard {
            map: Arc<std::sync::Mutex<HashMap<SocketAddr, HolepunchPeerHandle>>>,
            session_id: u64,
        }
        impl Drop for HolepunchRegGuard {
            fn drop(&mut self) {
                let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
                m.retain(|_, h| h.session_id != self.session_id);
            }
        }
        let _hp_reg_guard = HolepunchRegGuard {
            map: self.holepunch_peers.clone(),
            session_id,
        };
        {
            let mut m = self
                .holepunch_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            m.insert(
                addr,
                HolepunchPeerHandle {
                    session_id,
                    remote_ext_id: 0,
                    punch_addr: addr,
                    tx: hp_tx.clone(),
                },
            );
        }
        let mut repeat_blocks = PeerRepeatBlockTracker::default();
        let peer_upload_limiter = RateLimiter::new(0);

        let mut have_rx = self.have_tx.subscribe();
        let mut block_rx = self.block_received_tx.subscribe();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        // Socket writes give up on swarm shutdown and as soon as this session loses its slot.
        let mut stop = PeerStop {
            shutdown: self.shutdown_tx.subscribe(),
            evicted: slot.evicted.clone(),
        };
        let mut hash_debt = HashComputeDebt::default();
        if *shutdown_rx.borrow() || self.is_ip_banned(addr.ip()) || slot.is_evicted() {
            return Ok(());
        }

        // Send initial Bitfield (if we have any pieces), Extension Handshake, and Unchoke
        // with bounded write timeouts so a TCP zero-window Slowloris peer cannot stall the task.
        let initial_bf = {
            let st = self.storage.lock().await;
            (st.have_count() > 0).then(|| st.bitfield_bytes())
        };
        if let Some(bf) = initial_bf {
            write_message_bounded(&mut writer, &PeerMessage::Bitfield(bf), &mut stop).await?;
        }
        if peer_hs.supports_extensions() {
            let ext_payload = encode_ext_handshake_with_pipe_id(
                Some(self.meta.raw_info.len()),
                self.advertised_port(),
                !self.meta.is_private,
                seeder_proof.is_some(),
            );
            write_message_bounded(
                &mut writer,
                &PeerMessage::Extended {
                    ext_id: EXT_ID_HANDSHAKE,
                    payload: ext_payload,
                },
                &mut stop,
            )
            .await?;
        }
        write_message_bounded(&mut writer, &PeerMessage::Unchoke, &mut stop).await?;
        let mut progress_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(2),
            Duration::from_secs(2),
        );
        let mut keepalive_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(45),
            Duration::from_secs(45),
        );
        let mut pex_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(60),
        );

        let mut pending_msg: Option<QueuedPeerMsg> = None;
        let mut upload_wire_buf: Vec<u8> = Vec::new();
        let loop_res: Result<()> = 'peer: loop {
            // Queue pipelined block requests if unchoked and interested, ramping per-peer
            // pipeline depth dynamically from 16 blocks (256 KiB) up to 256 blocks (4 MiB) based
            // on observed delivery throughput so slow honest seeders (<273 KiB/s) never accumulate
            // 4 MiB of stale queued requests that expire before reaching the wire.
            if !self.config.read_only_seed
                && !peer_choking
                && am_interested
                && pick_pipeline_has_room(
                    peer_in_flight.len(),
                    peer_pipeline_cap,
                    pending_msg.is_none() && msg_rx.is_empty(),
                )
                && empty_pick_at.is_none_or(|at| {
                    pick_progress
                        || peer_in_flight.len() < empty_pick_in_flight
                        || Instant::now() >= empty_pick_due(at, pick_dirty)
                })
            {
                let want = peer_pipeline_cap - peer_in_flight.len();
                let (blocks, hash_reqs, still_needed) = {
                    let st = self.storage.lock().await;
                    let mut picker = self.picker.lock().await;
                    let blocks = picker.pick_blocks_for_peer_from_ip(
                        &st,
                        &peer_has,
                        &peer_in_flight,
                        want,
                        addr.ip(),
                    );
                    let still_needed = !blocks.is_empty()
                        || !peer_in_flight.is_empty()
                        || (!st.is_complete()
                            && peer_has.iter().enumerate().any(|(i, &has)| {
                                has && st.is_wanted(i as u32) && !st.have_piece(i as u32)
                            }));
                    let mut hash_reqs: Vec<PeerMessage> = Vec::new();
                    if peer_hs.supports_v2() && !blocks.is_empty() {
                        let now = Instant::now();
                        if now.saturating_duration_since(sent_leaf_hash_window_start)
                            >= Duration::from_secs(1)
                        {
                            sent_leaf_hash_window_start = now;
                            sent_leaf_hash_window_count = 0;
                        }
                        for &(index, _, _) in &blocks {
                            if let Some(partial) = picker.in_flight_p2p.get_mut(&index) {
                                if !partial.can_request_hashes(now) {
                                    continue;
                                }
                                let Some(pinfo) = st.pieces().get(index as usize) else {
                                    continue;
                                };
                                let Some(&(file_idx, _, _, _)) = pinfo.slices.first() else {
                                    continue;
                                };
                                let Some(tf) = st.meta().files.get(file_idx) else {
                                    continue;
                                };
                                let Some(root) = tf.pieces_root else {
                                    continue;
                                };
                                let Some(local_piece) = index.checked_sub(tf.first_piece) else {
                                    continue;
                                };
                                let bpp = (st.meta().piece_length / BLOCK_SIZE as u64) as u32;
                                let total_leaves = if tf.length <= st.meta().piece_length {
                                    partial.received.len().next_power_of_two() as u32
                                } else {
                                    bpp
                                };
                                let messages = total_leaves.div_ceil(MAX_BEP52_HASH_CHUNK);
                                if sent_leaf_hash_window_count.saturating_add(messages)
                                    > LEAF_HASH_REQUESTS_SENT_PER_PEER_PER_SEC
                                {
                                    continue;
                                }
                                sent_leaf_hash_window_count += messages;
                                partial.hash_requested_at = Some(now);
                                let mut off = 0u32;
                                while off < total_leaves {
                                    let chunk = (total_leaves - off).min(MAX_BEP52_HASH_CHUNK);
                                    hash_reqs.push(PeerMessage::HashRequest {
                                        pieces_root: root,
                                        base_layer: 0,
                                        index: local_piece * bpp + off,
                                        length: chunk,
                                        proof_layers: 0,
                                    });
                                    off = off.saturating_add(chunk);
                                }
                            }
                        }
                    }
                    (blocks, hash_reqs, still_needed)
                };
                pick_dirty = false;
                pick_progress = false;
                if !still_needed && am_interested {
                    am_interested = false;
                    empty_pick_at = None;
                    empty_pick_in_flight = 0;
                    if let Err(e) =
                        write_message_bounded(&mut writer, &PeerMessage::NotInterested, &mut stop)
                            .await
                    {
                        break 'peer Err(e);
                    }
                } else {
                    empty_pick_at = blocks.is_empty().then(Instant::now);
                    empty_pick_in_flight = peer_in_flight.len();
                }
                if !blocks.is_empty() || !hash_reqs.is_empty() {
                    let mut burst = Vec::with_capacity(hash_reqs.len() * 53 + blocks.len() * 17);
                    for hr in &hash_reqs {
                        hr.encode_into(&mut burst);
                    }
                    for &(index, begin, length) in &blocks {
                        PeerMessage::Request {
                            index,
                            begin,
                            length,
                        }
                        .encode_into(&mut burst);
                    }
                    if let Err(e) = write_bytes_bounded(&mut writer, &burst, &mut stop).await {
                        let mut picker = self.picker.lock().await;
                        for (index, begin, _) in blocks {
                            if let Some(partial) = picker.in_flight_p2p.get_mut(&index) {
                                let b_idx = begin as usize / BLOCK_SIZE;
                                if b_idx < partial.requested.len() {
                                    partial.requested[b_idx] = None;
                                }
                            }
                        }
                        break 'peer Err(e);
                    }
                    let sent_at = Instant::now();
                    for hr in &hash_reqs {
                        if let PeerMessage::HashRequest {
                            pieces_root,
                            base_layer: 0,
                            index,
                            length,
                            ..
                        } = *hr
                        {
                            if pending_hash_reqs.len() >= 128 {
                                pending_hash_reqs.retain(|_, (_, ts)| {
                                    sent_at.saturating_duration_since(*ts) < Duration::from_secs(30)
                                });
                            }
                            pending_hash_reqs.insert((pieces_root, index), (length, sent_at));
                        }
                    }
                    for (index, begin, length) in blocks {
                        peer_in_flight
                            .insert((index, begin as usize / BLOCK_SIZE), (length, sent_at));
                    }
                }
            }

            // When a throttled pick becomes due, wake for it instead of waiting for the next
            // message or progress tick. Armed only when that pick will run (and so clear the
            // throttle), never while a fuller pipeline or a choke would skip it.
            let pick_wake = empty_pick_at
                .filter(|_| {
                    !peer_choking
                        && am_interested
                        && pick_pipeline_has_room(peer_in_flight.len(), peer_pipeline_cap, false)
                })
                .map(|at| tokio::time::Instant::from_std(empty_pick_due(at, pick_dirty)));
            let incoming_msg = tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => break Ok(()),

                _ = slot.evicted.wait() => break Err(evicted_error()),

                Some(hp_out) = hp_rx.recv() => {
                    if let Some(remote_id) = peer_ext.ut_holepunch {
                        if let Err(e) = write_message_bounded(
                            &mut writer,
                            &PeerMessage::Extended {
                                ext_id: remote_id,
                                payload: hp_out.encode(),
                            },
                            &mut stop,
                        )
                        .await
                        {
                            break Err(e);
                        }
                    }
                    None
                }

                Ok(()) = want_rx.changed() => {
                    if !self.config.read_only_seed {
                        let now_interested = {
                            let st = self.storage.lock().await;
                            (0..st.piece_count()).any(|i| {
                                st.is_wanted(i as u32)
                                    && !st.have_piece(i as u32)
                                    && peer_has.get(i).copied().unwrap_or(false)
                            })
                        };
                        if now_interested && !am_interested {
                            am_interested = true;
                            if let Err(e) = write_message_bounded(
                                &mut writer,
                                &PeerMessage::Interested,
                                &mut stop,
                            )
                            .await
                            {
                                break Err(e);
                            }
                        }
                        pick_dirty = true;
                        empty_pick_at = None;
                    }
                    None
                }

                kick_res = kick_rx.recv() => {
                    match kick_res {
                        Ok(PeerKickTarget::Session(id)) if id == session_id => {
                            break Err(evicted_error());
                        }
                        Ok(kicked_target) if kicked_target.matches(addr, session_id) => {
                            break Err(BtError::Integrity(
                                "disconnected after supplying corrupted block".into(),
                            ));
                        }
                        Err(broadcast::error::RecvError::Lagged(_))
                            if self.is_ip_banned(addr.ip()) =>
                        {
                            break Err(BtError::Integrity(
                                "disconnected after IP ban (kick broadcast lagged)".into(),
                            ));
                        }
                        _ => {}
                    }
                    None
                }

                _ = progress_tick.tick() => {
                    if self.is_ip_banned(addr.ip()) {
                        break Err(BtError::Integrity(
                            "disconnected after IP ban".into(),
                        ));
                    }
                    // Covers a lagged kick broadcast: the registry flag is authoritative.
                    if slot.is_evicted() {
                        break Err(evicted_error());
                    }
                    // A probation session takes a regular slot as soon as one is free, or
                    // once it has stayed long enough, the slot of the lowest-value peer.
                    if on_probation {
                        match self.settle_probation(&slot, is_inbound).await {
                            Ok(still) => on_probation = still,
                            Err(e) => break Err(e),
                        }
                    }
                    let now = Instant::now();
                    recently_cancelled.retain(|_, ts| now.saturating_duration_since(*ts) < RECENTLY_CANCELLED_TTL);
                    recently_cancelled_order.retain(|k| recently_cancelled.contains_key(k));
                    pending_hash_reqs.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(30));
                    if peer_leaf_chunks.len() > 32 {
                        peer_leaf_chunks.clear();
                    }
                    // Adapt per-peer pipeline cap every 2s tick from delivered block rate:
                    // target ~4s of wire pipeline (strictly below the 6s block request timeout so
                    // steady moderate-speed peers never trigger duplicate re-requests from sibling
                    // peers while fast LAN/WAN links still saturate up to 512 blocks).
                    if blocks_rx_in_window > 0 {
                        let target = (blocks_rx_in_window.saturating_mul(2))
                            .clamp(INITIAL_IN_FLIGHT_BLOCKS_PER_PEER, MAX_IN_FLIGHT_BLOCKS_PER_PEER);
                        peer_measured_rate_target = Some(target);
                        peer_pipeline_cap = target.max(peer_pipeline_cap / 2).clamp(
                            INITIAL_IN_FLIGHT_BLOCKS_PER_PEER,
                            MAX_IN_FLIGHT_BLOCKS_PER_PEER,
                        );
                        blocks_rx_in_window = 0;
                    } else if !peer_in_flight.is_empty() {
                        peer_pipeline_cap = (peer_pipeline_cap / 2)
                            .max(INITIAL_IN_FLIGHT_BLOCKS_PER_PEER);
                    }
                    // Reap timed-out in-flight requests AND emit BEP-3 `Cancel` frames so
                    // honest slow seeders stop transmitting reaped blocks instead of triggering
                    // unsolicited-piece disconnects after `RECENTLY_CANCELLED_TTL`.
                    let expired_with_len: Vec<((u32, usize), u32)> = peer_in_flight
                        .iter()
                        .filter(|(_, (_, ts))| now.saturating_duration_since(*ts) >= PEER_IN_FLIGHT_TIMEOUT)
                        .map(|(&k, &(len, _))| (k, len))
                        .collect();
                    let had_expired = !expired_with_len.is_empty();
                    if had_expired {
                        let mut cancel_wire = Vec::with_capacity(expired_with_len.len() * 17);
                        let mut expired_keys = Vec::with_capacity(expired_with_len.len());
                        for ((idx, b_idx), len) in expired_with_len {
                            peer_in_flight.remove(&(idx, b_idx));
                            record_recently_cancelled(
                                &mut recently_cancelled,
                                &mut recently_cancelled_order,
                                (idx, b_idx),
                                now,
                                RECENTLY_CANCELLED_TTL,
                            );
                            PeerMessage::Cancel {
                                index: idx,
                                begin: (b_idx * BLOCK_SIZE) as u32,
                                length: len,
                            }
                            .encode_into(&mut cancel_wire);
                            expired_keys.push((idx, b_idx));
                        }
                        self.picker.lock().await.release_peer_blocks(expired_keys);
                        if !cancel_wire.is_empty()
                            && write_bytes_bounded(&mut writer, &cancel_wire, &mut stop)
                                .await
                                .is_err()
                        {
                            break Err(BtError::Protocol(
                                "failed to send Cancel for timed-out blocks".into(),
                            ));
                        }
                    }
                    let is_complete = self.storage.lock().await.is_complete();
                    let shared_verified = self
                        .peer_last_verified_dl
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&addr)
                        .copied();
                    let local_verified = session_started
                        + Duration::from_millis(last_verified_dl_ms.load(Ordering::Relaxed));
                    let last_useful_download = match shared_verified {
                        Some(ts) if ts > local_verified => ts,
                        _ => local_verified,
                    };
                    // Evict snubbed download peers that accumulate >= 25s (or piece grace
                    // while actively streaming blocks) of unchoked+interested waiting without
                    // delivering verified data. Accumulates 0s while choked so honest seeders
                    // on optimistic-unchoke cycles are never falsely evicted, while silent
                    // peers, Choke/Unchoke oscillators, and unverified burst peers are
                    // deterministically evicted.
                    let piece_grace_secs = (self.meta.piece_length / (128 * 1024))
                        .clamp(PEER_SNUB_DISCONNECT_TIMEOUT.as_secs(), 120);
                    let unverified_grace = Duration::from_secs(piece_grace_secs);
                    if snub_tracker.on_progress_tick(
                        now,
                        last_useful_download,
                        last_block_rx,
                        is_complete,
                        peer_choking,
                        am_interested,
                        !peer_in_flight.is_empty() || had_expired,
                        unverified_grace,
                    ) {
                        break Err(BtError::Protocol(
                            "disconnecting snubbed peer delivering no verified blocks".into(),
                        ));
                    }
                    if am_interested
                        && peer_in_flight.is_empty()
                        && (is_complete || !self.peer_has_needed(&peer_has).await)
                    {
                        am_interested = false;
                        empty_pick_at = None;
                        empty_pick_in_flight = 0;
                        if let Err(e) = write_message_bounded(
                            &mut writer,
                            &PeerMessage::NotInterested,
                            &mut stop,
                        )
                        .await
                        {
                            break Err(e);
                        }
                    }
                    // Evict idle KeepAlive-only peers on busy seeders or downloaders (>=75% full)
                    // so Sybils staying choked/uninterested cannot hold slots forever.
                    let connected = self.connected_peers.load(Ordering::Relaxed);
                    let high_water = (self.config.max_peers_per_swarm * 3) / 4;
                    if connected >= high_water.max(4) {
                        if is_complete
                            && now.saturating_duration_since(last_useful_upload) >= SEEDER_IDLE_EVICT_TIMEOUT
                        {
                            break Err(BtError::Protocol(
                                "evicting idle KeepAlive peer on busy seeder".into(),
                            ));
                        }
                        if !is_complete
                            && (peer_choking || !am_interested)
                            && now.saturating_duration_since(session_started) >= DOWNLOADER_IDLE_EVICT_TIMEOUT
                            && now.saturating_duration_since(last_useful_download) >= DOWNLOADER_IDLE_EVICT_TIMEOUT
                            && now.saturating_duration_since(last_useful_upload) >= DOWNLOADER_IDLE_EVICT_TIMEOUT
                        {
                            break Err(BtError::Protocol(
                                "evicting idle choked/uninterested peer on busy downloader".into(),
                            ));
                        }
                    }
                    // Node-wide pressure: when established sessions hold >= 75% of the
                    // inbound pool this session belongs to, shed (one at a time) inbound
                    // sessions that have done nothing useful for minutes, however empty
                    // their own swarm is, so a handful of addresses parking keep-alive (or
                    // one-block-every-25-s) sessions across swarms cannot pin the node's
                    // inbound capacity. "Useful" scales with the node's fair share.
                    if let Some(pool) = inbound_pool.as_ref() {
                        let min_useful = pressure_min_useful_bytes(
                            self.upload_limiter.rate_bps(),
                            self.download_limiter.rate_bps(),
                            self.node_shared.sessions.load(Ordering::Relaxed),
                        );
                        if pressure_idle_evictable(
                            pool.under_pressure(),
                            pool.presence_age(addr.ip(), now, session_started),
                            slot.recent_transfer(now, PRESSURE_IDLE_EVICT_TIMEOUT),
                            min_useful,
                        ) && pool.try_claim_shed(now)
                        {
                            pool.mark_shed(addr.ip(), now);
                            break Err(BtError::Protocol(
                                "evicting idle inbound peer: node-wide inbound permit pool under pressure".into(),
                            ));
                        }
                    }
                    None
                }

                block_res = block_rx.recv() => {
                    match block_res {
                        Ok((c_idx, c_begin, c_len)) => {
                            let b_idx = c_begin as usize / BLOCK_SIZE;
                            if peer_in_flight.remove(&(c_idx, b_idx)).is_some() {
                                record_recently_cancelled(
                                    &mut recently_cancelled,
                                    &mut recently_cancelled_order,
                                    (c_idx, b_idx),
                                    Instant::now(),
                                    RECENTLY_CANCELLED_TTL,
                                );
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Cancel {
                                        index: c_idx,
                                        begin: c_begin,
                                        length: c_len,
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break 'peer Err(e);
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            // Reconcile `peer_in_flight` against already-completed pieces so
                            // broadcast lag never leaves stale in-flight requests uncancelled.
                            let stale: Vec<(u32, usize, u32)> = {
                                let st = self.storage.lock().await;
                                peer_in_flight
                                    .iter()
                                    .filter(|(&(p_idx, _), _)| st.have_piece(p_idx))
                                    .map(|(&(p_idx, b_idx), &(len, _))| (p_idx, b_idx, len))
                                    .collect()
                            };
                            let now_lag = Instant::now();
                            for (p_idx, b_idx, c_len) in stale {
                                peer_in_flight.remove(&(p_idx, b_idx));
                                record_recently_cancelled(
                                    &mut recently_cancelled,
                                    &mut recently_cancelled_order,
                                    (p_idx, b_idx),
                                    now_lag,
                                    RECENTLY_CANCELLED_TTL,
                                );
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Cancel {
                                        index: p_idx,
                                        begin: (b_idx * BLOCK_SIZE) as u32,
                                        length: c_len,
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break 'peer Err(e);
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {}
                    }
                    None
                }

                have_res = have_rx.recv() => {
                    match have_res {
                        Ok(new_piece) => {
                            // Frees the unfinished-piece caps; at once only where our own
                            // requests to this peer were waiting on them.
                            if empty_pick_in_flight > 0 {
                                pick_progress = true;
                            } else {
                                pick_dirty = true;
                            }
                            let cancelled_for_piece: Vec<(usize, u32)> = peer_in_flight
                                .iter()
                                .filter(|(&(p_idx, _), _)| p_idx == new_piece)
                                .map(|(&(_, b_idx), &(len, _))| (b_idx, len))
                                .collect();
                            peer_in_flight.retain(|&(p_idx, _), _| p_idx != new_piece);
                            for (b_idx, c_len) in cancelled_for_piece {
                                record_recently_cancelled(
                                    &mut recently_cancelled,
                                    &mut recently_cancelled_order,
                                    (new_piece, b_idx),
                                    Instant::now(),
                                    RECENTLY_CANCELLED_TTL,
                                );
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Cancel {
                                        index: new_piece,
                                        begin: (b_idx * BLOCK_SIZE) as u32,
                                        length: c_len,
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break 'peer Err(e);
                                }
                            }
                            if let Err(e) = write_message_bounded(&mut writer, &PeerMessage::Have(new_piece), &mut stop).await {
                                break Err(e);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let stale: Vec<(u32, usize, u32)> = {
                                let st = self.storage.lock().await;
                                peer_in_flight
                                    .iter()
                                    .filter(|(&(p_idx, _), _)| st.have_piece(p_idx))
                                    .map(|(&(p_idx, b_idx), &(len, _))| (p_idx, b_idx, len))
                                    .collect()
                            };
                            let now_lag = Instant::now();
                            for (p_idx, b_idx, c_len) in stale {
                                peer_in_flight.remove(&(p_idx, b_idx));
                                record_recently_cancelled(
                                    &mut recently_cancelled,
                                    &mut recently_cancelled_order,
                                    (p_idx, b_idx),
                                    now_lag,
                                    RECENTLY_CANCELLED_TTL,
                                );
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Cancel {
                                        index: p_idx,
                                        begin: (b_idx * BLOCK_SIZE) as u32,
                                        length: c_len,
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break 'peer Err(e);
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {}
                    }
                    None
                }

                _ = keepalive_tick.tick() => {
                    if let Err(e) = write_message_bounded(&mut writer, &PeerMessage::KeepAlive, &mut stop).await {
                        break Err(e);
                    }
                    None
                }

                _ = pex_tick.tick() => {
                    if !self.meta.is_private {
                        if let Some(pex_id) = peer_ext.ut_pex {
                            // SECURITY: Never leak private/LAN/loopback/CGNAT peers to public peers
                            // over outbound PEX (and never echo the remote peer's own address back).
                            let peers = {
                                let known = self.known_peers.lock().await;
                                select_outbound_pex_peers(known.as_set(), addr)
                            };
                            if !peers.is_empty() {
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Extended {
                                        ext_id: pex_id,
                                        payload: encode_pex(&peers),
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break Err(e);
                                }
                            }
                        }
                    }
                    None
                }

                _ = tokio::time::sleep_until(
                    pick_wake.unwrap_or_else(tokio::time::Instant::now)
                ), if pick_wake.is_some() => None,

                _ = std::future::ready(()), if pending_msg.is_some() => pending_msg.take(),

                maybe_msg = msg_rx.recv(), if pending_msg.is_none() => {
                    match maybe_msg {
                        Some(m) => Some(m),
                        None => break Ok(()),
                    }
                }
            };

            let Some((msg_res, _msg_budget_permit)) = incoming_msg else {
                continue;
            };
            let msg = match msg_res {
                Ok(m) => m,
                Err(e) => break Err(e),
            };
            if !matches!(
                msg,
                PeerMessage::KeepAlive | PeerMessage::Bitfield(_) | PeerMessage::Extended { .. }
            ) {
                received_non_ext_msg = true;
            }
            match msg {
                PeerMessage::KeepAlive => {}
                PeerMessage::Choke => {
                    peer_choking = true;
                    if !peer_in_flight.is_empty() {
                        let now_choke = Instant::now();
                        let released: Vec<(u32, usize)> =
                            peer_in_flight.drain().map(|(k, _)| k).collect();
                        for &k in &released {
                            record_recently_cancelled(
                                &mut recently_cancelled,
                                &mut recently_cancelled_order,
                                k,
                                now_choke,
                                RECENTLY_CANCELLED_TTL,
                            );
                        }
                        self.picker.lock().await.release_peer_blocks(released);
                    }
                }
                PeerMessage::Unchoke => {
                    if peer_choking {
                        if unchoke_window_start.elapsed() >= CHOKE_FLIP_WINDOW {
                            unchoke_window_start = Instant::now();
                            unchoke_window_count = 0;
                        }
                        unchoke_window_count += 1;
                        if unchoke_window_count > MAX_UNCHOKES_PER_WINDOW {
                            break 'peer Err(BtError::Protocol(
                                "disconnecting peer flipping its choke state".into(),
                            ));
                        }
                        pick_dirty = true;
                    }
                    peer_choking = false;
                }
                PeerMessage::Interested
                | PeerMessage::NotInterested
                | PeerMessage::Cancel { .. }
                | PeerMessage::Port(_) => {}
                PeerMessage::Have(idx) => {
                    let i = idx as usize;
                    if i < piece_count && !peer_has[i] {
                        peer_has[i] = true;
                        pick_dirty = true;
                        self.picker.lock().await.peer_availability[i] += 1;
                        if !self.config.read_only_seed && !am_interested {
                            let need_this_piece = {
                                let st = self.storage.lock().await;
                                st.is_wanted(idx) && !st.have_piece(idx)
                            };
                            if need_this_piece {
                                am_interested = true;
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Interested,
                                    &mut stop,
                                )
                                .await
                                {
                                    break Err(e);
                                }
                            }
                        }
                    }
                }
                PeerMessage::Bitfield(bf) => {
                    let expected_bf_len = piece_count.div_ceil(8);
                    let spare_bits_set = if piece_count % 8 != 0 {
                        let spare_mask = (1u8 << (8 - (piece_count % 8))) - 1;
                        bf.last().is_some_and(|b| (b & spare_mask) != 0)
                    } else {
                        false
                    };
                    if received_bitfield
                        || received_non_ext_msg
                        || bf.len() != expected_bf_len
                        || spare_bits_set
                    {
                        break Err(BtError::Protocol(
                            "duplicate, misplaced, or malformed BEP-3 Bitfield".into(),
                        ));
                    }
                    received_bitfield = true;
                    {
                        let mut picker = self.picker.lock().await;
                        for (i, has) in peer_has.iter_mut().enumerate().take(piece_count) {
                            if bitfield_has(&bf, i) && !*has {
                                *has = true;
                                pick_dirty = true;
                                picker.peer_availability[i] += 1;
                            }
                        }
                    }
                    if !self.config.read_only_seed
                        && !am_interested
                        && self.peer_has_needed(&peer_has).await
                    {
                        am_interested = true;
                        if let Err(e) =
                            write_message_bounded(&mut writer, &PeerMessage::Interested, &mut stop)
                                .await
                        {
                            break Err(e);
                        }
                    }
                }
                PeerMessage::Request {
                    index,
                    begin,
                    length,
                } => {
                    // Drain up to MAX_UPLOAD_REQUEST_BATCH / MAX_UPLOAD_BATCH_BYTES immediately
                    // queued Request frames so pipelined peers batch disk reads + wire writes
                    // without letting a single peer stage 8 MiB per batch or hold locks/quota.
                    let mut req_batch = Vec::with_capacity(MAX_UPLOAD_REQUEST_BATCH);
                    let mut batch_bytes = length as usize;
                    req_batch.push((index, begin, length));
                    while req_batch.len() < MAX_UPLOAD_REQUEST_BATCH
                        && batch_bytes < MAX_UPLOAD_BATCH_BYTES
                    {
                        match msg_rx.try_recv() {
                            Ok((
                                Ok(PeerMessage::Request {
                                    index: ri,
                                    begin: rb,
                                    length: rl,
                                }),
                                p,
                            )) => {
                                if batch_bytes.saturating_add(rl as usize) > MAX_UPLOAD_BATCH_BYTES
                                {
                                    pending_msg = Some((
                                        Ok(PeerMessage::Request {
                                            index: ri,
                                            begin: rb,
                                            length: rl,
                                        }),
                                        p,
                                    ));
                                    break;
                                }
                                batch_bytes = batch_bytes.saturating_add(rl as usize);
                                req_batch.push((ri, rb, rl));
                            }
                            Ok(other) => {
                                pending_msg = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }

                    let now_req = Instant::now();
                    let mut accepted: Vec<(u32, u32, u32, bool)> =
                        Vec::with_capacity(req_batch.len());
                    for (r_idx, r_begin, r_len) in req_batch {
                        if now_req.saturating_duration_since(block_req_window_start)
                            >= Duration::from_secs(1)
                        {
                            block_req_window_start = now_req;
                            block_req_window_count = 0;
                            tiny_block_req_window_count = 0;
                        }
                        block_req_window_count = block_req_window_count.saturating_add(1);
                        if block_req_window_count > MAX_BLOCK_REQUESTS_PER_PEER_PER_SEC {
                            continue;
                        }
                        if !repeat_blocks.record_and_check((r_idx, r_begin, r_len), now_req) {
                            break 'peer Err(BtError::Protocol(
                                "peer repeatedly spammed identical block request".into(),
                            ));
                        }
                        let is_tiny = r_len < MIN_NORMAL_BLOCK_REQUEST_BYTES;
                        if is_tiny {
                            tiny_block_req_window_count =
                                tiny_block_req_window_count.saturating_add(1);
                            if tiny_block_req_window_count
                                > MAX_TINY_BLOCK_REQUESTS_PER_PEER_PER_SEC
                            {
                                continue;
                            }
                        }
                        accepted.push((r_idx, r_begin, r_len, is_tiny));
                    }

                    let read_jobs: Vec<(u32, u32, crate::storage::BlockReadJob)> =
                        if accepted.is_empty() {
                            Vec::new()
                        } else {
                            let st = self.storage.lock().await;
                            let mut jobs = Vec::with_capacity(accepted.len());
                            for (r_idx, r_begin, r_len, is_tiny) in accepted {
                                let abusive_tiny = is_tiny
                                    && (!r_begin.is_multiple_of(MIN_NORMAL_BLOCK_REQUEST_BYTES)
                                        || !st.is_piece_tail_request(r_idx, r_begin, r_len));
                                if !abusive_tiny {
                                    if let Ok(job) = st.prepare_read_block(r_idx, r_begin, r_len) {
                                        jobs.push((r_idx, r_begin, job));
                                    }
                                }
                            }
                            jobs
                        };

                    if !read_jobs.is_empty() {
                        let planned_charge: usize = read_jobs
                            .iter()
                            .map(|(_, _, j)| {
                                j.length().max(MIN_NORMAL_BLOCK_REQUEST_BYTES as usize)
                            })
                            .sum();
                        let fair_bps = self.upload_share_bps(session_id, true, true);
                        peer_upload_limiter.set_rate_bps(fair_bps);
                        // Leaf-hash computes answered more than HASH_DEBT_GRACE ago are paid
                        // for now, by this peer's uploads.
                        let hash_debt_due = hash_debt.due_with_upload(Instant::now());
                        // Acquire fair-share + global upload quota BEFORE spawning disk I/O, and
                        // abort immediately on shutdown or peer kick so stalled/disconnected peers
                        // cannot hold upload tasks or waste disk I/O. Pace per-peer fair-share in
                        // <= 64 KiB slices re-checking global contention so an honest leecher never
                        // sleeps for seconds on a stale diluted rate once contention clears.
                        tokio::select! {
                            _ = wait_shutdown(&mut shutdown_rx) => break 'peer Ok(()),
                            _ = self.wait_for_kick(&mut kick_rx, addr, session_id) => {
                                break 'peer Err(BtError::Integrity(
                                    "disconnected after supplying corrupted block".into(),
                                ));
                            }
                            _ = slot.evicted.wait() => break 'peer Err(evicted_error()),
                            _ = async {
                                if fair_bps > 0 {
                                    peer_upload_limiter.acquire_uncounted(hash_debt_due).await;
                                }
                                let mut rem = planned_charge;
                                while rem > 0 {
                                    let step = rem.min(64 * 1024);
                                    let step_fair = self.upload_share_bps(session_id, true, true);
                                    peer_upload_limiter.set_rate_bps(step_fair);
                                    if step_fair > 0 {
                                        peer_upload_limiter.acquire(step).await;
                                    }
                                    rem -= step;
                                }
                                self.upload_limiter.acquire_uncounted(hash_debt_due).await;
                                self.upload_limiter.acquire(planned_charge).await;
                            } => {}
                        }
                        let io_guard = IoJobGuard::enter(
                            self.active_io_jobs.clone(),
                            self.io_drain_notify.clone(),
                        );
                        let mut wire = std::mem::take(&mut upload_wire_buf);
                        let batch_res = tokio::task::spawn_blocking(move || {
                            let _io_guard = io_guard;
                            let total_wire: usize =
                                read_jobs.iter().map(|(_, _, j)| 13 + j.length()).sum();
                            wire.clear();
                            if wire.capacity() < total_wire {
                                wire.reserve(total_wire - wire.len());
                            }
                            let mut total_payload = 0u64;
                            for (r_idx, r_begin, job) in read_jobs {
                                let blen = job.length();
                                let base = wire.len();
                                wire.resize(base + 13 + blen, 0);
                                if job.execute_into(&mut wire[base + 13..]).is_ok() {
                                    let frame_len = (9 + blen) as u32;
                                    wire[base..base + 4].copy_from_slice(&frame_len.to_be_bytes());
                                    wire[base + 4] = 7; // PeerMessage::Piece
                                    wire[base + 5..base + 9].copy_from_slice(&r_idx.to_be_bytes());
                                    wire[base + 9..base + 13]
                                        .copy_from_slice(&r_begin.to_be_bytes());
                                    total_payload += blen as u64;
                                } else {
                                    wire.truncate(base);
                                }
                            }
                            (wire, total_payload)
                        })
                        .await;

                        if let Ok((wire, sent_len)) = batch_res {
                            if !wire.is_empty() {
                                if let Err(e) =
                                    write_bytes_bounded(&mut writer, &wire, &mut stop).await
                                {
                                    break Err(e);
                                }
                                self.bytes_uploaded.fetch_add(sent_len, Ordering::Relaxed);
                                slot.note_uploaded(sent_len);
                                last_useful_upload = Instant::now();
                            }
                            upload_wire_buf = wire;
                        }
                    }
                }
                PeerMessage::Piece {
                    index,
                    begin,
                    block,
                } => {
                    // Drain up to MAX_DOWNLOAD_PIECE_BATCH consecutive queued Piece blocks
                    // so gigabit bursts compute 16 KiB SHA-256 outside picker.lock(),
                    // charge download_limiter once, and take picker.lock() once per batch.
                    let mut piece_batch = Vec::with_capacity(MAX_DOWNLOAD_PIECE_BATCH);
                    piece_batch.push((index, begin, block));
                    while piece_batch.len() < MAX_DOWNLOAD_PIECE_BATCH {
                        match msg_rx.try_recv() {
                            Ok((
                                Ok(PeerMessage::Piece {
                                    index: pi,
                                    begin: pb,
                                    block: pblk,
                                }),
                                _permit,
                            )) => piece_batch.push((pi, pb, pblk)),
                            Ok(other) => {
                                pending_msg = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }

                    let is_v2 = self.meta.infohash_v2.is_some();
                    let pre_hash_blocks =
                        is_v2 && self.has_leaf_verified_pieces.load(Ordering::Acquire);
                    let mut valid_blocks = Vec::with_capacity(piece_batch.len());
                    let mut total_bytes = 0usize;
                    let mut validation_err: Option<BtError> = None;
                    for (p_idx, p_begin, p_block) in piece_batch {
                        let start = p_begin as usize;
                        let block_idx = start / BLOCK_SIZE;
                        if !start.is_multiple_of(BLOCK_SIZE)
                            || p_block.is_empty()
                            || p_block.len() > BLOCK_SIZE
                        {
                            validation_err = Some(BtError::Protocol(
                                "peer sent misaligned or invalid-length Piece block".into(),
                            ));
                            break;
                        }
                        if peer_in_flight.remove(&(p_idx, block_idx)).is_none() {
                            block_pool.put(p_block);
                            if let Some(cancelled_at) =
                                recently_cancelled.remove(&(p_idx, block_idx))
                            {
                                if cancelled_at.elapsed() < RECENTLY_CANCELLED_TTL {
                                    continue;
                                }
                            }
                            unsolicited_pieces = unsolicited_pieces.saturating_add(1);
                            if unsolicited_pieces > 4 {
                                validation_err = Some(BtError::Protocol(
                                    "peer spammed unsolicited Piece messages".into(),
                                ));
                                break;
                            }
                            continue;
                        }
                        total_bytes += p_block.len();
                        let pre_hash =
                            pre_hash_blocks.then(|| crate::merkle::sha256_bytes(&p_block));
                        valid_blocks.push((p_idx, p_begin, start, block_idx, p_block, pre_hash));
                    }
                    if let Some(err) = validation_err {
                        // Restore earlier popped blocks into `peer_in_flight` so peer_loop exit
                        // cleanup immediately releases their reservations back to sibling peers.
                        let now_requeue = Instant::now();
                        for (p_idx, _, _, block_idx, p_block, _) in valid_blocks {
                            peer_in_flight
                                .insert((p_idx, block_idx), (p_block.len() as u32, now_requeue));
                        }
                        break 'peer Err(err);
                    }

                    if valid_blocks.is_empty() {
                        continue;
                    }
                    blocks_rx_in_window = blocks_rx_in_window.saturating_add(valid_blocks.len());
                    let grow_ceiling = peer_measured_rate_target
                        .map(|t| t.max(blocks_rx_in_window.saturating_mul(2)))
                        .unwrap_or(MAX_IN_FLIGHT_BLOCKS_PER_PEER)
                        .min(MAX_IN_FLIGHT_BLOCKS_PER_PEER);
                    if peer_pipeline_cap < grow_ceiling {
                        peer_pipeline_cap = peer_pipeline_cap
                            .saturating_add(valid_blocks.len())
                            .min(grow_ceiling);
                    }
                    tokio::select! {
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            let now_requeue = Instant::now();
                            for (p_idx, _, _, block_idx, p_block, _) in valid_blocks {
                                peer_in_flight.insert(
                                    (p_idx, block_idx),
                                    (p_block.len() as u32, now_requeue),
                                );
                            }
                            break 'peer Ok(());
                        }
                        _ = slot.evicted.wait() => {
                            let now_requeue = Instant::now();
                            for (p_idx, _, _, block_idx, p_block, _) in valid_blocks {
                                peer_in_flight.insert(
                                    (p_idx, block_idx),
                                    (p_block.len() as u32, now_requeue),
                                );
                            }
                            break 'peer Err(evicted_error());
                        }
                        _ = self.wait_for_kick(&mut kick_rx, addr, session_id) => {
                            let now_requeue = Instant::now();
                            for (p_idx, _, _, block_idx, p_block, _) in valid_blocks {
                                peer_in_flight.insert(
                                    (p_idx, block_idx),
                                    (p_block.len() as u32, now_requeue),
                                );
                            }
                            break 'peer Err(BtError::Integrity(
                                "disconnected after supplying corrupted block".into(),
                            ));
                        }
                        _ = self.download_limiter.acquire(total_bytes) => {}
                    }
                    struct CompletedPiece {
                        idx: u32,
                        data: Vec<u8>,
                        precomputed_leaves: Option<Vec<[u8; 32]>>,
                        contributors: HashSet<SocketAddr>,
                        had_block_hashes: bool,
                        uncredited_by_session: Vec<(u64, u64)>,
                        uncredited_total: u64,
                    }
                    let mut endgame_cancels: Vec<(u32, u32, u32)> = Vec::new();
                    let mut completed_pieces: Vec<CompletedPiece> = Vec::new();
                    let mut verified_block_in_batch = false;
                    let mut verified_bytes_in_batch = 0u64;
                    let mut unconsumed_blocks: Vec<(u32, usize, u32)> = Vec::new();
                    let batch_err: Result<()> = {
                        let mut picker = self.picker.lock().await;
                        let endgame_was_active = picker.endgame_active;
                        let now_blk = Instant::now();
                        let mut res = Ok(());
                        let mut valid_iter = valid_blocks.into_iter();
                        for (p_idx, p_begin, start, block_idx, p_block, pre_hash) in
                            valid_iter.by_ref()
                        {
                            let block_len_u32 = p_block.len() as u32;
                            if let Some(partial) = picker.in_flight_p2p.get_mut(&p_idx) {
                                let expected_len =
                                    partial.data.len().saturating_sub(start).min(BLOCK_SIZE);
                                if start >= partial.data.len() || p_block.len() != expected_len {
                                    if block_idx < partial.requested.len() {
                                        partial.requested[block_idx] = None;
                                    }
                                    res = Err(BtError::Protocol(format!(
                                        "peer sent block of {} bytes for piece {p_idx} offset {start}, expected {expected_len}",
                                        p_block.len()
                                    )));
                                    break;
                                }
                                if partial.received[block_idx] {
                                    block_pool.put(p_block);
                                    continue;
                                }
                                let end = start + p_block.len();
                                // Instant 16 KiB BEP-52 Merkle block corruption isolation
                                let mut merkle_checked = false;
                                let mut computed_leaf = pre_hash;
                                let hash_ok = if let Some(ref leaf_hashes) = partial.block_hashes {
                                    if let Some(expected_blk) = leaf_hashes.get(block_idx) {
                                        merkle_checked = true;
                                        let actual = computed_leaf.get_or_insert_with(|| {
                                            crate::merkle::sha256_bytes(&p_block)
                                        });
                                        *actual == *expected_blk
                                    } else {
                                        true
                                    }
                                } else {
                                    true
                                };
                                if !hash_ok {
                                    partial.requested[block_idx] = None;
                                    self.ban_and_kick_peer(addr);
                                    res = Err(BtError::Integrity(format!(
                                        "BEP-52 16 KiB block {block_idx} of piece {p_idx} failed Merkle verification"
                                    )));
                                    break;
                                }
                                if merkle_checked {
                                    verified_block_in_batch = true;
                                    verified_bytes_in_batch = verified_bytes_in_batch
                                        .saturating_add(block_len_u32 as u64);
                                    partial.block_credited[block_idx] = true;
                                } else if partial.first_unverified_block_at.is_none() {
                                    partial.first_unverified_block_at = Some(now_blk);
                                }
                                last_block_rx = now_blk;
                                partial.data[start..end].copy_from_slice(&p_block);
                                block_pool.put(p_block);
                                partial.received[block_idx] = true;
                                partial.computed_leaf_hashes[block_idx] = computed_leaf;
                                partial.block_sources[block_idx] = Some(addr);
                                partial.block_sessions[block_idx] = Some(session_id);
                                partial.last_progress = now_blk;
                                if endgame_was_active {
                                    endgame_cancels.push((p_idx, p_begin, block_len_u32));
                                }
                                if partial.is_complete() {
                                    if let Some(p) = picker.in_flight_p2p.remove(&p_idx) {
                                        let had_block_hashes = p.block_hashes.is_some();
                                        let precomputed_leaves: Option<Vec<[u8; 32]>> =
                                            p.computed_leaf_hashes.into_iter().collect();
                                        let contributors: HashSet<SocketAddr> =
                                            p.block_sources.into_iter().flatten().collect();
                                        let mut by_session: HashMap<u64, u64> = HashMap::new();
                                        let mut uncredited_total = 0u64;
                                        let data_len = p.data.len();
                                        for (bi, credited) in
                                            p.block_credited.into_iter().enumerate()
                                        {
                                            if !credited {
                                                let bs = bi * BLOCK_SIZE;
                                                let blen =
                                                    data_len.saturating_sub(bs).min(BLOCK_SIZE)
                                                        as u64;
                                                uncredited_total =
                                                    uncredited_total.saturating_add(blen);
                                                if let Some(sid) = p.block_sessions[bi] {
                                                    *by_session.entry(sid).or_insert(0) += blen;
                                                }
                                            }
                                        }
                                        picker.pending_write_pieces.insert(p_idx);
                                        completed_pieces.push(CompletedPiece {
                                            idx: p_idx,
                                            data: p.data,
                                            precomputed_leaves,
                                            contributors,
                                            had_block_hashes,
                                            uncredited_by_session: by_session.into_iter().collect(),
                                            uncredited_total,
                                        });
                                        if self.has_leaf_verified_pieces.load(Ordering::Relaxed) {
                                            self.has_leaf_verified_pieces.store(
                                                picker
                                                    .in_flight_p2p
                                                    .values()
                                                    .any(|pp| pp.block_hashes.is_some()),
                                                Ordering::Release,
                                            );
                                        }
                                    }
                                }
                            } else {
                                block_pool.put(p_block);
                            }
                        }
                        if res.is_err() {
                            for (p_idx, _, _, block_idx, p_block, _) in valid_iter {
                                let len = p_block.len() as u32;
                                block_pool.put(p_block);
                                unconsumed_blocks.push((p_idx, block_idx, len));
                            }
                        }
                        res
                    };
                    if verified_bytes_in_batch > 0 {
                        self.note_downloaded_bytes(verified_bytes_in_batch, false);
                        slot.note_downloaded(verified_bytes_in_batch);
                    }
                    if verified_block_in_batch {
                        let now_ms =
                            session_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                        last_verified_dl_ms.fetch_max(now_ms, Ordering::Relaxed);
                    }
                    if !unconsumed_blocks.is_empty() {
                        let now_requeue = Instant::now();
                        for (p_idx, block_idx, len_u32) in unconsumed_blocks {
                            peer_in_flight.insert((p_idx, block_idx), (len_u32, now_requeue));
                        }
                    }

                    for (c_idx, c_begin, c_len) in endgame_cancels {
                        let _ = self.block_received_tx.send((c_idx, c_begin, c_len));
                    }

                    // Spawn bounded asynchronous piece verification + disk writes so
                    // peer_loop continues streaming subsequent pieces at full NIC wire speed
                    // without stalling on disk I/O. Race `piece_write_sem` against shutdown,
                    // slot eviction, and kick so stalled disks never trap `peer_loop`.
                    let mut comp_iter = completed_pieces.into_iter();
                    let mut write_abort: Option<Result<()>> = None;
                    while let Some(CompletedPiece {
                        idx: comp_idx,
                        data: piece_data,
                        precomputed_leaves,
                        contributors,
                        had_block_hashes,
                        uncredited_by_session,
                        uncredited_total,
                    }) = comp_iter.next()
                    {
                        let write_permit = tokio::select! {
                            biased;
                            _ = wait_shutdown(&mut shutdown_rx) => {
                                write_abort = Some(Ok(()));
                                None
                            }
                            _ = slot.evicted.wait() => {
                                write_abort = Some(Ok(()));
                                None
                            }
                            _ = self.wait_for_kick(&mut kick_rx, addr, session_id) => {
                                write_abort = Some(Err(BtError::Integrity(
                                    "disconnected after supplying corrupted block".into(),
                                )));
                                None
                            }
                            res = self.piece_write_sem.clone().acquire_owned() => match res {
                                Ok(p) => Some(p),
                                Err(_) => {
                                    write_abort = Some(Ok(()));
                                    None
                                }
                            }
                        };
                        let Some(write_permit) = write_permit else {
                            let mut picker = self.picker.lock().await;
                            picker.pending_write_pieces.remove(&comp_idx);
                            for rest in comp_iter {
                                picker.pending_write_pieces.remove(&rest.idx);
                            }
                            break;
                        };
                        let swarm_bg = self.clone();
                        let verified_dl_ms_bg = last_verified_dl_ms.clone();
                        tokio::spawn(async move {
                            let _permit = write_permit;
                            let write_job = {
                                let st = swarm_bg.storage.lock().await;
                                st.prepare_write_piece(comp_idx)
                            };
                            let wrote = match write_job {
                                Ok(job) => {
                                    let io_guard = IoJobGuard::enter(
                                        swarm_bg.active_io_jobs.clone(),
                                        swarm_bg.io_drain_notify.clone(),
                                    );
                                    match tokio::task::spawn_blocking(move || {
                                        let _io_guard = io_guard;
                                        job.verify_and_write_with_leaves(
                                            &piece_data,
                                            precomputed_leaves.as_deref(),
                                        )
                                    })
                                    .await
                                    {
                                        Ok(Ok(())) => {
                                            let (was_new, done, resume_job) = {
                                                let mut st = swarm_bg.storage.lock().await;
                                                let was_new = st.commit_written_piece(comp_idx);
                                                let done = st.is_complete();
                                                let resume_job =
                                                    if done && !swarm_bg.config.read_only_seed {
                                                        st.prepare_save_fast_resume().ok()
                                                    } else {
                                                        None
                                                    };
                                                (was_new, done, resume_job)
                                            };
                                            if was_new {
                                                swarm_bg
                                                    .direct_bt_pieces_verified
                                                    .fetch_add(1, Ordering::Release);
                                            }
                                            if let Some(job) = resume_job {
                                                let resume_io_guard = IoJobGuard::enter(
                                                    swarm_bg.active_io_jobs.clone(),
                                                    swarm_bg.io_drain_notify.clone(),
                                                );
                                                let _ = tokio::task::spawn_blocking(move || {
                                                    let _io_guard = resume_io_guard;
                                                    job.execute()
                                                })
                                                .await;
                                            }
                                            Ok((was_new, done))
                                        }
                                        Ok(Err(e)) => Err(e),
                                        Err(e) => Err(BtError::Protocol(format!(
                                            "piece write worker panicked: {e}"
                                        ))),
                                    }
                                }
                                Err(e) => Err(e),
                            };
                            match wrote {
                                Ok((was_new, done)) => {
                                    let verified_now = Instant::now();
                                    if uncredited_total > 0 {
                                        swarm_bg.note_downloaded_bytes(uncredited_total, false);
                                        let mut slots = swarm_bg
                                            .peer_slots
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        for (sid, bytes) in uncredited_by_session {
                                            slots.note_transfer(sid, verified_now, 0, bytes);
                                        }
                                    }
                                    {
                                        let mut vmap = swarm_bg
                                            .peer_last_verified_dl
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        record_verified_dl_peers(
                                            &mut vmap,
                                            contributors.iter().copied(),
                                            verified_now,
                                        );
                                    }
                                    if contributors.contains(&addr) {
                                        let now_ms = session_started
                                            .elapsed()
                                            .as_millis()
                                            .min(u64::MAX as u128)
                                            as u64;
                                        verified_dl_ms_bg.fetch_max(now_ms, Ordering::Relaxed);
                                    }
                                    {
                                        let mut picker = swarm_bg.picker.lock().await;
                                        picker.pending_write_pieces.remove(&comp_idx);
                                        picker.in_flight_webseed.remove(&comp_idx);
                                    }
                                    if was_new {
                                        let _ = swarm_bg.have_tx.send(comp_idx);
                                    }
                                    if done {
                                        swarm_bg.complete_notify.notify_waiters();
                                    }
                                }
                                Err(BtError::Integrity(_)) => {
                                    // ONLY ban or record corruption strikes on cryptographic piece
                                    // verification mismatches — NEVER on local disk/I/O failures
                                    // (`ENOSPC`, `EMFILE`, permissions).
                                    let sole_contributor =
                                        contributors.len() == 1 && contributors.contains(&addr);
                                    if sole_contributor {
                                        swarm_bg
                                            .picker
                                            .lock()
                                            .await
                                            .pending_write_pieces
                                            .remove(&comp_idx);
                                        swarm_bg.ban_and_kick_peer(addr);
                                    } else {
                                        // SECURITY (#10b): Never IP-ban contributors on ambiguous
                                        // multi-peer piece corruption so a Sybil sending 1 bad block
                                        // cannot frame an honest seeder into a 15-minute IP ban.
                                        // When per-block BEP-52 leaf hashes were unavailable (e.g.
                                        // v1-only peers or peers withholding HashRequest answers on
                                        // hybrid swarms), record multi-peer corruption strikes and
                                        // kick repeat offenders so poisoners cannot stall downloads.
                                        let offenders = {
                                            let mut picker = swarm_bg.picker.lock().await;
                                            picker.pending_write_pieces.remove(&comp_idx);
                                            if swarm_bg.meta.infohash_v2.is_some()
                                                && had_block_hashes
                                            {
                                                Vec::new()
                                            } else {
                                                let list = picker
                                                    .record_multi_peer_corruption_offenders(
                                                        &contributors,
                                                    );
                                                for p in &list {
                                                    picker.corruption_strikes.remove(p);
                                                }
                                                list
                                            }
                                        };
                                        for bad_peer in offenders {
                                            let _ = swarm_bg
                                                .peer_kick_tx
                                                .send(PeerKickTarget::Addr(bad_peer));
                                        }
                                    }
                                }
                                Err(_) => {
                                    swarm_bg
                                        .picker
                                        .lock()
                                        .await
                                        .pending_write_pieces
                                        .remove(&comp_idx);
                                }
                            }
                        });
                    }
                    if let Some(abort_res) = write_abort {
                        break 'peer abort_res;
                    }

                    if let Err(err) = batch_err {
                        break 'peer Err(err);
                    }
                }
                PeerMessage::Extended { ext_id, payload } => {
                    if ext_id == EXT_ID_HANDSHAKE {
                        if !received_ext_handshake {
                            received_ext_handshake = true;
                            if let Ok(eh) = parse_ext_handshake(&payload) {
                                if is_inbound {
                                    if let Some(listen_port) = eh.listen_port {
                                        self.known_peers
                                            .lock()
                                            .await
                                            .insert(SocketAddr::new(addr.ip(), listen_port));
                                    }
                                }
                                if let Some(listen_port) = eh.listen_port {
                                    peer_punch_addr = SocketAddr::new(addr.ip(), listen_port);
                                }
                                {
                                    let mut m = self
                                        .holepunch_peers
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    m.retain(|_, h| h.session_id != session_id);
                                    let handle = HolepunchPeerHandle {
                                        session_id,
                                        remote_ext_id: eh.ut_holepunch.unwrap_or(0),
                                        punch_addr: peer_punch_addr,
                                        tx: hp_tx.clone(),
                                    };
                                    m.entry(addr).or_insert_with(|| handle.clone());
                                    if peer_punch_addr != addr {
                                        m.entry(peer_punch_addr).or_insert(handle);
                                    }
                                }
                                peer_ext = eh;
                            }
                        }
                    } else if ext_id == LOCAL_EXT_UT_METADATA {
                        if let Ok(MetadataMessage::Request { piece }) =
                            MetadataMessage::decode(&payload)
                        {
                            if meta_req_window_start.elapsed() >= Duration::from_secs(1) {
                                meta_req_window_start = Instant::now();
                                meta_req_window_count = 0;
                            }
                            meta_req_window_count = meta_req_window_count.saturating_add(1);
                            if meta_req_window_count > MAX_METADATA_REQUESTS_PER_PEER_PER_SEC {
                                continue;
                            }
                            if let Some(remote_id) = peer_ext.ut_metadata {
                                let total = self.meta.raw_info.len();
                                let start = piece.saturating_mul(METADATA_PIECE_SIZE);
                                let resp = if start < total {
                                    let end = (start + METADATA_PIECE_SIZE).min(total);
                                    MetadataMessage::Data {
                                        piece,
                                        total_size: total,
                                        data: self.meta.raw_info[start..end].to_vec(),
                                    }
                                } else {
                                    MetadataMessage::Reject { piece }
                                };
                                let is_data = matches!(resp, MetadataMessage::Data { .. });
                                let encoded = resp.encode();
                                let fair_bps = self.upload_share_bps(session_id, true, is_data);
                                peer_upload_limiter.set_rate_bps(fair_bps);
                                let wait_for_kick = async {
                                    loop {
                                        match kick_rx.recv().await {
                                            Ok(t) if t.matches(addr, session_id) => break,
                                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                                if self.is_ip_banned(addr.ip()) {
                                                    break;
                                                }
                                                continue;
                                            }
                                            Ok(_) => continue,
                                            Err(broadcast::error::RecvError::Closed) => {
                                                std::future::pending::<()>().await;
                                            }
                                        }
                                    }
                                };
                                tokio::select! {
                                    _ = wait_shutdown(&mut shutdown_rx) => break 'peer Ok(()),
                                    _ = slot.evicted.wait() => break 'peer Err(evicted_error()),
                                    _ = wait_for_kick => {
                                        break 'peer Err(BtError::Integrity(
                                            "disconnected after supplying corrupted block".into(),
                                        ));
                                    }
                                    _ = async {
                                        if fair_bps > 0 {
                                            peer_upload_limiter.acquire(encoded.len()).await;
                                        }
                                        self.upload_limiter.acquire(encoded.len()).await;
                                    } => {}
                                }
                                let sent_len = encoded.len() as u64;
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Extended {
                                        ext_id: remote_id,
                                        payload: encoded,
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break Err(e);
                                }
                                self.bytes_uploaded.fetch_add(sent_len, Ordering::Relaxed);
                            }
                        }
                    } else if ext_id == LOCAL_EXT_UT_PEX && !self.meta.is_private {
                        // Enforce BEP-11 per-peer PEX cooldown so a malicious peer cannot
                        // trigger Tokio task-spawn storms or outbound dial-slot floods.
                        let pex_allowed =
                            last_pex_received.is_none_or(|prev| prev.elapsed() >= PEX_MIN_INTERVAL);
                        if pex_allowed {
                            last_pex_received = Some(Instant::now());
                            if let Ok(new_peers) = parse_pex(&payload) {
                                // SECURITY: Drop non-public/LAN/loopback PEX addresses so a
                                // remote peer cannot use PEX to port-scan internal networks.
                                let safe_peers = filter_public_pex_peers(new_peers);
                                if !safe_peers.is_empty()
                                    && self.pex_dial_sem.available_permits() > 0
                                {
                                    self.add_peers_with_source(safe_peers, true).await;
                                }
                            }
                        }
                    } else if ext_id == LOCAL_EXT_UT_HOLEPUNCH
                        && !self.meta.is_private
                        && payload.len() <= MAX_HOLEPUNCH_MESSAGE_LEN
                    {
                        if hp_window_start.elapsed() >= Duration::from_secs(60) {
                            hp_window_start = Instant::now();
                            hp_window_count = 0;
                        }
                        hp_window_count = hp_window_count.saturating_add(1);
                        if hp_window_count <= MAX_HOLEPUNCH_MSGS_PER_PEER_PER_MIN {
                            if let Ok(hp_msg) = HolepunchMessage::decode(&payload) {
                                let allow_target_ip = |ip: IpAddr| -> bool {
                                    !crate::webseed::is_non_public_ip(ip)
                                        || (addr.ip().is_loopback() && ip.is_loopback())
                                };
                                match hp_msg {
                                    HolepunchMessage::Rendezvous(target) => {
                                        let mut reply_msg: Option<HolepunchMessage> = None;
                                        if target.port() == 0 || !allow_target_ip(target.ip()) {
                                            reply_msg = Some(HolepunchMessage::Error {
                                                addr: target,
                                                code: HolepunchError::NoSuchPeer as u32,
                                            });
                                        } else if target == addr || target == peer_punch_addr {
                                            reply_msg = Some(HolepunchMessage::Error {
                                                addr: target,
                                                code: HolepunchError::NoSelf as u32,
                                            });
                                        } else if self.allow_holepunch_relay() {
                                            let found = {
                                                let m = self
                                                    .holepunch_peers
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                m.get(&target).cloned()
                                            };
                                            match found {
                                                None => {
                                                    reply_msg = Some(HolepunchMessage::Error {
                                                        addr: target,
                                                        code: HolepunchError::NotConnected as u32,
                                                    });
                                                }
                                                Some(h) if h.session_id == session_id => {
                                                    reply_msg = Some(HolepunchMessage::Error {
                                                        addr: target,
                                                        code: HolepunchError::NoSelf as u32,
                                                    });
                                                }
                                                Some(h) if h.remote_ext_id == 0 => {
                                                    reply_msg = Some(HolepunchMessage::Error {
                                                        addr: target,
                                                        code: HolepunchError::NoSupport as u32,
                                                    });
                                                }
                                                Some(h) => {
                                                    // Forward Connect to BOTH sides so both NATs
                                                    // simultaneously open UDP/uTP pinholes.
                                                    let _ = h.tx.try_send(
                                                        HolepunchMessage::Connect(peer_punch_addr),
                                                    );
                                                    reply_msg = Some(HolepunchMessage::Connect(
                                                        h.punch_addr,
                                                    ));
                                                }
                                            }
                                        }
                                        if let (Some(msg), Some(remote_id)) =
                                            (reply_msg, peer_ext.ut_holepunch)
                                        {
                                            if let Err(e) = write_message_bounded(
                                                &mut writer,
                                                &PeerMessage::Extended {
                                                    ext_id: remote_id,
                                                    payload: msg.encode(),
                                                },
                                                &mut stop,
                                            )
                                            .await
                                            {
                                                break Err(e);
                                            }
                                        }
                                    }
                                    HolepunchMessage::Connect(raw_peer_target) => {
                                        let peer_target =
                                            crate::udp_mux::canonicalize_udp_addr(raw_peer_target);
                                        if peer_target.port() != 0
                                            && allow_target_ip(peer_target.ip())
                                            && (peer_target.port() != self.advertised_port()
                                                || peer_target.ip() != addr.ip())
                                        {
                                            self.dial_utp_holepunch(peer_target).await;
                                        }
                                    }
                                    HolepunchMessage::Error { .. } => {}
                                }
                            }
                        }
                    } else if ext_id == LOCAL_EXT_PIPE_ID {
                        // Seeder identity proof: a verifier that connected as an ordinary peer
                        // asks us to sign its nonce with the node identity key, inside this
                        // very connection. Only when we advertised the extension (public
                        // torrent, v2 infohash, key available) and the peer advertised an id
                        // to answer on. Malformed, oversized or excess requests are ignored
                        // without disconnecting, like any unknown extension message.
                        if let (Some((key, infohash_v2_hex)), Some(remote_id)) =
                            (seeder_proof.as_ref(), peer_ext.pipe_id)
                        {
                            seeder_proof_messages = seeder_proof_messages.saturating_add(1);
                            let nonce = (seeder_proofs_answered < MAX_SEEDER_PROOFS_PER_CONN
                                && seeder_proof_messages <= MAX_SEEDER_PROOF_MESSAGES_PER_CONN
                                && payload.len() <= MAX_PIPE_ID_MESSAGE_LEN)
                                .then(|| decode_seeder_proof_request(&payload))
                                .flatten();
                            let response = nonce
                                .filter(|_| self.node_shared.allow_seeder_proof(addr.ip()))
                                .and_then(|nonce| sign_seeder_proof(key, infohash_v2_hex, &nonce));
                            if let Some(response) = response {
                                seeder_proofs_answered += 1;
                                if let Err(e) = write_message_bounded(
                                    &mut writer,
                                    &PeerMessage::Extended {
                                        ext_id: remote_id,
                                        payload: response,
                                    },
                                    &mut stop,
                                )
                                .await
                                {
                                    break Err(e);
                                }
                            }
                        }
                    }
                }
                PeerMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                } => {
                    if hash_req_total_window_start.elapsed() >= Duration::from_secs(1) {
                        hash_req_total_window_start = Instant::now();
                        hash_req_total_window_count = 0;
                    }
                    hash_req_total_window_count = hash_req_total_window_count.saturating_add(1);
                    if hash_req_total_window_count > MAX_HASH_REQUESTS_FLOOD_DISCONNECT {
                        break Err(BtError::Protocol(
                            "disconnecting peer flooding BEP-52 HashRequest messages".into(),
                        ));
                    }
                    let (allowed, class_count, class_limit) = if base_layer == 0 {
                        if leaf_hash_req_window_start.elapsed() >= Duration::from_secs(1) {
                            leaf_hash_req_window_start = Instant::now();
                            leaf_hash_req_window_count = 0;
                        }
                        leaf_hash_req_window_count = leaf_hash_req_window_count.saturating_add(1);
                        (
                            leaf_hash_req_window_count <= MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC,
                            leaf_hash_req_window_count,
                            MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC,
                        )
                    } else {
                        if layer_hash_req_window_start.elapsed() >= Duration::from_secs(1) {
                            layer_hash_req_window_start = Instant::now();
                            layer_hash_req_window_count = 0;
                        }
                        layer_hash_req_window_count = layer_hash_req_window_count.saturating_add(1);
                        (
                            layer_hash_req_window_count
                                <= MAX_PIECE_LAYER_HASH_REQUESTS_PER_PEER_PER_SEC,
                            layer_hash_req_window_count,
                            MAX_PIECE_LAYER_HASH_REQUESTS_PER_PEER_PER_SEC,
                        )
                    };
                    let ans = if !allowed {
                        // Drop excessive rate-limited HashRequests silently past per-class
                        // allowance + 16/s (disconnecting at 256/s above); bounded BEP-52
                        // HashReject replies are still charged against upload limiters below.
                        if class_count > class_limit.saturating_add(16) {
                            continue;
                        }
                        Err(BtError::Protocol("hash_request rate limit exceeded".into()))
                    } else {
                        let work = {
                            let mut st = self.storage.lock().await;
                            st.prepare_hash_request(
                                &pieces_root,
                                base_layer,
                                index,
                                length,
                                proof_layers,
                            )
                        };
                        match work {
                            Ok(HashRequestWork::Ready(bytes)) => Ok(bytes),
                            Ok(HashRequestWork::ComputePiece(job)) => {
                                // Enforce tight per-peer uncached full-piece compute rate limit AND
                                // charge proportional disk/SHA-256 cost BEFORE acquiring
                                // `leaf_hash_sem` so 1.7 KB/s of `length = 2` requests cycling
                                // across >64 16–64 MiB pieces cannot amplify disk/CPU or starve
                                // honest BEP-52 peers out of `leaf_hash_sem`.
                                if uncached_leaf_compute_window_start.elapsed()
                                    >= Duration::from_secs(1)
                                {
                                    uncached_leaf_compute_window_start = Instant::now();
                                    uncached_leaf_compute_window_count = 0;
                                }
                                uncached_leaf_compute_window_count =
                                    uncached_leaf_compute_window_count.saturating_add(1);
                                if uncached_leaf_compute_window_count
                                    > MAX_UNCACHED_LEAF_COMPUTES_PER_PEER_PER_SEC
                                {
                                    Err(BtError::Protocol(
                                        "uncached leaf hash compute rate limit exceeded".into(),
                                    ))
                                } else if self.leaf_hash_sem.available_permits() == 0 {
                                    // Fast-fail before awaiting limiters so excess peers do not
                                    // burn global upload tokens just to receive `HashReject`.
                                    Err(BtError::Protocol("leaf hash workers busy".into()))
                                } else {
                                    // Answer first, pay afterwards: the cost of this compute
                                    // is owed to the per-peer and global upload limiters
                                    // (`HashComputeDebt`), so the reply is never delayed by
                                    // our own rate limit, while a peer that keeps asking pays
                                    // all of it before going past the allowance.
                                    let compute_cost =
                                        (job.payload_length as usize / 16).max(65_536);
                                    let fair_bps = self.upload_share_bps(session_id, false, false);
                                    peer_upload_limiter.set_rate_bps(fair_bps);
                                    let mut overdue = hash_debt.due_before_compute();
                                    let unpaid_allowed = self
                                        .unpaid_hash_computes
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .try_take(Instant::now());
                                    if !unpaid_allowed {
                                        // Swarm-wide allowance spent: this one is paid now.
                                        overdue = overdue.saturating_add(compute_cost);
                                    }
                                    if overdue > 0 {
                                        tokio::select! {
                                            _ = wait_shutdown(&mut shutdown_rx) => break 'peer Ok(()),
                                            _ = self.wait_for_kick(&mut kick_rx, addr, session_id) => {
                                                break 'peer Err(BtError::Integrity(
                                                    "disconnected after supplying corrupted block".into(),
                                                ));
                                            }
                                            _ = slot.evicted.wait() => break 'peer Err(evicted_error()),
                                            _ = async {
                                                if fair_bps > 0 {
                                                    peer_upload_limiter
                                                        .acquire_uncounted(overdue)
                                                        .await;
                                                }
                                                self.upload_limiter
                                                    .acquire_uncounted(overdue)
                                                    .await;
                                            } => {}
                                        }
                                    }
                                    // Execute uncached full-piece disk read + SHA-256 leaf
                                    // hashing in `spawn_blocking` outside `storage.lock()`,
                                    // bounded by `leaf_hash_sem` against I/O + CPU DoS.
                                    match self.leaf_hash_sem.clone().try_acquire_owned() {
                                        Ok(_permit) => {
                                            if unpaid_allowed {
                                                hash_debt.record(compute_cost, Instant::now());
                                            }
                                            let io_guard = IoJobGuard::enter(
                                                self.active_io_jobs.clone(),
                                                self.io_drain_notify.clone(),
                                            );
                                            let job_run = job.clone();
                                            match tokio::task::spawn_blocking(move || {
                                                let _io_guard = io_guard;
                                                job_run.compute_leaves()
                                            })
                                            .await
                                            {
                                                Ok(Ok(leaves)) => {
                                                    let mut st = self.storage.lock().await;
                                                    st.finish_hash_request(job, leaves)
                                                }
                                                Ok(Err(BtError::Integrity(msg))) => {
                                                    // Silent on-disk corruption detected while
                                                    // serving a BEP-52 leaf-hash request: forget
                                                    // the piece immediately (guarded by
                                                    // `forget_epoch`), evict cached FDs, update
                                                    // fast-resume, and wake both P2P peers and
                                                    // WebSeed workers instead of replying
                                                    // HashReject forever.
                                                    let piece_idx = job.global_piece;
                                                    let expected_epoch = job.forget_epoch;
                                                    let save_resume = !self.config.read_only_seed;
                                                    let (was_have, resume_job, root_dir) = {
                                                        let mut st = self.storage.lock().await;
                                                        let root_dir = st.root_dir().to_path_buf();
                                                        let (was_have, resume_job) = st
                                                            .forget_corrupted_piece(
                                                                piece_idx,
                                                                expected_epoch,
                                                                save_resume,
                                                            );
                                                        if was_have {
                                                            let mut picker =
                                                                self.picker.lock().await;
                                                            picker
                                                                .in_flight_webseed
                                                                .remove(&piece_idx);
                                                            picker.endgame_active = false;
                                                        }
                                                        (was_have, resume_job, root_dir)
                                                    };
                                                    if was_have {
                                                        if !self.config.read_only_seed {
                                                            self.want_version.send_modify(|v| {
                                                                *v = v.wrapping_add(1)
                                                            });
                                                        }
                                                        if let Some(save_job) = resume_job {
                                                            let io_guard = self.enter_io_job();
                                                            tokio::spawn(async move {
                                                                let _ = tokio::task::spawn_blocking(
                                                                    move || {
                                                                        let _io_guard = io_guard;
                                                                        if save_job.execute().is_err()
                                                                        {
                                                                            let _ = crate::storage::discard_fast_resume(&root_dir);
                                                                        }
                                                                    },
                                                                )
                                                                .await;
                                                            });
                                                        } else if save_resume {
                                                            let io_guard = self.enter_io_job();
                                                            tokio::spawn(async move {
                                                                let _ = tokio::task::spawn_blocking(
                                                                    move || {
                                                                        let _io_guard = io_guard;
                                                                        let _ = crate::storage::discard_fast_resume(&root_dir);
                                                                    },
                                                                )
                                                                .await;
                                                            });
                                                        }
                                                        if !self.config.read_only_seed {
                                                            self.spawn_webseed_workers();
                                                        }
                                                    }
                                                    Err(BtError::Integrity(msg))
                                                }
                                                Ok(Err(e)) => Err(e),
                                                Err(e) => Err(BtError::Protocol(format!(
                                                    "leaf hash worker failed: {e}"
                                                ))),
                                            }
                                        }
                                        Err(_) => {
                                            Err(BtError::Protocol("leaf hash workers busy".into()))
                                        }
                                    }
                                }
                            }
                            Err(e) => Err(e),
                        }
                    };
                    let (wire_bytes, reply) = match ans {
                        Ok(hashes) => (
                            hashes.len(),
                            PeerMessage::Hashes {
                                pieces_root,
                                base_layer,
                                index,
                                length,
                                proof_layers,
                                hashes,
                            },
                        ),
                        Err(_) => (
                            HASH_REJECT_WIRE_BYTES,
                            PeerMessage::HashReject {
                                pieces_root,
                                base_layer,
                                index,
                                length,
                                proof_layers,
                            },
                        ),
                    };
                    // Do NOT refresh `last_useful_upload` here so an idle Sybil cannot
                    // keep a busy seeder slot alive forever using cheap HashRequests.
                    // Gate BOTH `Hashes` and `HashReject` through per-peer + global upload limiters,
                    // but only register `Hashes` (never `HashReject`) in `ActiveUploaders` so
                    // invalid HashRequest probes cannot dilute honest leechers' upload share.
                    let is_hashes = matches!(reply, PeerMessage::Hashes { .. });
                    let fair_bps = self.upload_share_bps(session_id, true, is_hashes);
                    peer_upload_limiter.set_rate_bps(fair_bps);
                    tokio::select! {
                        _ = wait_shutdown(&mut shutdown_rx) => break 'peer Ok(()),
                        _ = slot.evicted.wait() => break 'peer Err(evicted_error()),
                        _ = self.wait_for_kick(&mut kick_rx, addr, session_id) => {
                            break 'peer Err(BtError::Integrity(
                                "disconnected after supplying corrupted block".into(),
                            ));
                        }
                        _ = async {
                            if fair_bps > 0 {
                                peer_upload_limiter.acquire(wire_bytes).await;
                            }
                            self.upload_limiter.acquire(wire_bytes).await;
                        } => {}
                    }
                    self.bytes_uploaded
                        .fetch_add(wire_bytes as u64, Ordering::Relaxed);
                    if let Err(e) = write_message_bounded(&mut writer, &reply, &mut stop).await {
                        break Err(e);
                    }
                }
                PeerMessage::Hashes {
                    pieces_root,
                    base_layer,
                    index,
                    hashes,
                    ..
                } => {
                    // SECURITY (#10b): Only process Hashes replies that match a live HashRequest
                    // sent to THIS peer, and assemble multi-chunk leaf replies strictly inside
                    // THIS peer's local `peer_leaf_chunks` so an attacker can never inject a
                    // poisoned chunk into an honest peer's assembly and trigger a false ban.
                    // Check solicited match FIRST so fast honest multi-chunk seeders are NEVER
                    // falsely disconnected by the unsolicited `Hashes` flood counter.
                    let Some((req_len, _)) = (base_layer == 0)
                        .then(|| pending_hash_reqs.remove(&(pieces_root, index)))
                        .flatten()
                    else {
                        if inbound_hashes_window_start.elapsed() >= Duration::from_secs(1) {
                            inbound_hashes_window_start = Instant::now();
                            inbound_hashes_window_count = 0;
                        }
                        inbound_hashes_window_count = inbound_hashes_window_count.saturating_add(1);
                        if inbound_hashes_window_count > MAX_INBOUND_HASHES_FLOOD_DISCONNECT {
                            break Err(BtError::Protocol(
                                "peer flooded unsolicited Hashes frames".into(),
                            ));
                        }
                        continue;
                    };
                    if !hashes.is_empty()
                        && hashes.len().is_multiple_of(32)
                        && (hashes.len() / 32) <= req_len as usize
                    {
                        // Resolve ALL matching files (handles duplicate identical files
                        // sharing `pieces_root`) and enforce `local_piece < tf.piece_count`.
                        let piece_metas = {
                            let st = self.storage.lock().await;
                            let piece_length = st.meta().piece_length;
                            let bpp = (piece_length / BLOCK_SIZE as u64) as u32;
                            let mut out = Vec::new();
                            if let Some(local_piece) = index.checked_div(bpp) {
                                let local_start = (index % bpp) as usize;
                                for tf in st
                                    .meta()
                                    .files
                                    .iter()
                                    .filter(|f| f.pieces_root == Some(pieces_root))
                                {
                                    if local_piece >= tf.piece_count {
                                        continue;
                                    }
                                    if let Some(global_piece) =
                                        tf.first_piece.checked_add(local_piece)
                                    {
                                        if let Some(pinfo) = st.pieces().get(global_piece as usize)
                                        {
                                            if let Some(expected_piece_hash) = pinfo.sha256 {
                                                out.push((
                                                    global_piece,
                                                    local_start,
                                                    expected_piece_hash,
                                                    u64::from(pinfo.payload_length),
                                                    piece_length,
                                                    pinfo.is_single_piece_file,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            out
                        };
                        let incoming_leaves: Vec<[u8; 32]> = hashes.as_chunks::<32>().0.to_vec();
                        for (
                            global_piece,
                            local_start,
                            expected_piece_hash,
                            payload_length,
                            piece_length,
                            is_single_piece_file,
                        ) in piece_metas
                        {
                            let bpp = (piece_length / BLOCK_SIZE as u64) as usize;
                            let expected_total = if is_single_piece_file {
                                (payload_length as usize)
                                    .div_ceil(BLOCK_SIZE)
                                    .max(1)
                                    .next_power_of_two()
                            } else {
                                bpp
                            };
                            let still_needs_hashes = {
                                let picker = self.picker.lock().await;
                                picker
                                    .in_flight_p2p
                                    .get(&global_piece)
                                    .is_some_and(|p| p.block_hashes.is_none())
                            };
                            if !still_needs_hashes {
                                peer_leaf_chunks.remove(&global_piece);
                                continue;
                            }
                            let assembled = if local_start == 0
                                && (incoming_leaves.len() == expected_total
                                    || (is_single_piece_file
                                        && incoming_leaves.len()
                                            == (payload_length as usize)
                                                .div_ceil(BLOCK_SIZE)
                                                .max(1)))
                            {
                                peer_leaf_chunks.remove(&global_piece);
                                Some(incoming_leaves.clone())
                            } else if local_start + incoming_leaves.len() <= expected_total {
                                let entry = peer_leaf_chunks.entry(global_piece).or_default();
                                if entry.len() < 16 {
                                    entry.insert(local_start, incoming_leaves.clone());
                                }
                                let mut cursor = 0usize;
                                let mut full = Vec::with_capacity(expected_total);
                                for (&off, chunk) in entry.iter() {
                                    if off != cursor {
                                        break;
                                    }
                                    full.extend_from_slice(chunk);
                                    cursor += chunk.len();
                                }
                                if cursor == expected_total {
                                    peer_leaf_chunks.remove(&global_piece);
                                    Some(full)
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some(leaves) = assembled {
                                if validate_piece_leaf_hashes(
                                    &leaves,
                                    &expected_piece_hash,
                                    payload_length,
                                    piece_length,
                                    is_single_piece_file,
                                ) {
                                    let (
                                        culprits,
                                        verified_peers,
                                        credited_by_session,
                                        credited_total,
                                    ) = {
                                        let mut picker = self.picker.lock().await;
                                        if let Some(partial) =
                                            picker.in_flight_p2p.get_mut(&global_piece)
                                        {
                                            if partial.block_hashes.is_none() {
                                                self.has_leaf_verified_pieces
                                                    .store(true, Ordering::Release);
                                                partial.install_and_retroverify_hashes_with_credits(
                                                    leaves,
                                                )
                                            } else {
                                                (Vec::new(), Vec::new(), HashMap::new(), 0)
                                            }
                                        } else {
                                            (Vec::new(), Vec::new(), HashMap::new(), 0)
                                        }
                                    };
                                    if !verified_peers.is_empty() || credited_total > 0 {
                                        let verified_now = Instant::now();
                                        if credited_total > 0 {
                                            self.note_downloaded_bytes(credited_total, false);
                                            let mut slots = self
                                                .peer_slots
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            for (sid, bytes) in credited_by_session {
                                                slots.note_transfer(sid, verified_now, 0, bytes);
                                            }
                                        }
                                        if !verified_peers.is_empty() {
                                            let mut vmap = self
                                                .peer_last_verified_dl
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            record_verified_dl_peers(
                                                &mut vmap,
                                                verified_peers,
                                                verified_now,
                                            );
                                        }
                                    }
                                    // Immediately ban & disconnect any peer that snuck a
                                    // poisoned block in before `block_hashes` arrived.
                                    for bad_peer in culprits {
                                        self.ban_and_kick_peer(bad_peer);
                                    }
                                } else {
                                    if let Some(partial) = self
                                        .picker
                                        .lock()
                                        .await
                                        .in_flight_p2p
                                        .get_mut(&global_piece)
                                    {
                                        partial.hash_requested_at = None;
                                    }
                                    self.ban_and_kick_peer(addr);
                                    break 'peer Err(BtError::Integrity(
                                        "peer sent forged BEP-52 leaf hashes for active piece"
                                            .into(),
                                    ));
                                }
                            }
                        }
                    }
                }
                PeerMessage::HashReject {
                    pieces_root,
                    base_layer,
                    index,
                    ..
                } => {
                    // Only clear `hash_requested_at` when this peer actually rejected an
                    // outstanding request we sent to it (blocks unsolicited HashReject spam).
                    if base_layer == 0 && pending_hash_reqs.remove(&(pieces_root, index)).is_some()
                    {
                        let global_pieces = {
                            let st = self.storage.lock().await;
                            let bpp = (st.meta().piece_length / BLOCK_SIZE as u64) as u32;
                            let mut gps = Vec::new();
                            if let Some(local_piece) = index.checked_div(bpp) {
                                for tf in st
                                    .meta()
                                    .files
                                    .iter()
                                    .filter(|f| f.pieces_root == Some(pieces_root))
                                {
                                    if local_piece < tf.piece_count {
                                        if let Some(gp) = tf.first_piece.checked_add(local_piece) {
                                            gps.push(gp);
                                        }
                                    }
                                }
                            }
                            gps
                        };
                        if !global_pieces.is_empty() {
                            let now_rej = Instant::now();
                            let mut picker = self.picker.lock().await;
                            for gp in global_pieces {
                                peer_leaf_chunks.remove(&gp);
                                if let Some(partial) = picker.in_flight_p2p.get_mut(&gp) {
                                    if partial.block_hashes.is_none() {
                                        // Apply cooldown (`HASH_REQUEST_RETRY_TIMEOUT`) rather than
                                        // clearing to `None` immediately so multi-chunk `HashReject`
                                        // bursts cannot self-amplify into a 128/s flood disconnect.
                                        partial.hash_requested_at = Some(now_rej);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        // Decrement peer availability counters, release in-flight blocks, and reclaim abandoned buffers
        self.peer_last_verified_dl
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&addr);
        {
            let mut picker = self.picker.lock().await;
            picker.release_peer_blocks(peer_in_flight.drain().map(|(k, _)| k));
            for (i, &has) in peer_has.iter().enumerate() {
                if has {
                    picker.peer_availability[i] = picker.peer_availability[i].saturating_sub(1);
                }
            }
        }
        loop_res
    }

    async fn peer_has_needed(&self, peer_has: &[bool]) -> bool {
        let st = self.storage.lock().await;
        (0..st.piece_count()).any(|i| {
            st.is_wanted(i as u32)
                && !st.have_piece(i as u32)
                && peer_has.get(i).copied().unwrap_or(false)
        })
    }

    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    pub fn advertised_port(&self) -> u16 {
        self.advertised_port.load(Ordering::Relaxed)
    }

    pub fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Signal shutdown, mark storage revoked (evicting cached FDs and blocking new disk writes),
    /// and wait up to `timeout` for in-flight `spawn_blocking` storage workers to drain before
    /// deleting files on disk.
    pub async fn shutdown_and_drain(&self, timeout: Duration) {
        self.shutdown();
        self.storage.lock().await.mark_revoked();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.io_drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_io_jobs.load(Ordering::Acquire) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }
    }
}

/// Multi-swarm BitTorrent node owning TCP listener + shared UDP mux (`UtpSocket` + DHT rx).
pub struct SwarmNode {
    peer_id: [u8; 20],
    tcp_addr: SocketAddr,
    advertised_port: Arc<std::sync::atomic::AtomicU16>,
    udp_mux: Arc<UdpMux>,
    utp: Arc<UtpSocket>,
    upload_limiter: Arc<RateLimiter>,
    download_limiter: Arc<RateLimiter>,
    swarms: Arc<Mutex<HashMap<[u8; 20], Arc<Swarm>>>>,
    shared: Arc<NodeShared>,
    tls: Arc<std::sync::RwLock<PeerTlsMaterial>>,
    http_client: Client,
    lpd: std::sync::Mutex<Option<Arc<crate::lpd::LpdService>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

pub struct SwarmNodeStart {
    pub node: Arc<SwarmNode>,
    pub dht_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
}

impl SwarmNode {
    /// Start a dual-transport (TCP + uTP) BitTorrent node on `bind_addr`.
    /// Returns the `SwarmNode` and the `dht_rx` channel from the shared `UdpMux` so the caller
    /// can attach our custom BEP-5/BEP-44 KRPC DHT on the exact same UDP port.
    pub async fn bind(
        bind_addr: SocketAddr,
        max_upload_bps: u64,
        max_download_bps: u64,
    ) -> Result<SwarmNodeStart> {
        let tcp_listener = if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
            let raw = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            let _ = raw.set_reuse_address(true);
            let _ = raw.set_only_v6(false);
            raw.set_nonblocking(true)?;
            raw.bind(&bind_addr.into())?;
            raw.listen(1024)?;
            let std_listener: std::net::TcpListener = raw.into();
            TcpListener::from_std(std_listener)?
        } else {
            TcpListener::bind(bind_addr).await?
        };
        let tcp_addr = tcp_listener.local_addr()?;
        // Bind UDP to the same port as TCP (or ephemeral if bind_addr port was 0 and TCP port taken)
        let udp_bind = SocketAddr::new(bind_addr.ip(), tcp_addr.port());
        let udp_ch = match UdpMux::bind(udp_bind).await {
            Ok(ch) => ch,
            Err(_) => UdpMux::bind(SocketAddr::new(bind_addr.ip(), 0)).await?,
        };
        let utp = UtpSocket::new(udp_ch.mux.clone(), udp_ch.utp_rx);
        let swarms: Arc<Mutex<HashMap<[u8; 20], Arc<Swarm>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        pipe_pq::tls::install_default();
        let http_client = Client::builder()
            .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;

        let mut ephemeral_seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut ephemeral_seed);
        let tls = Arc::new(std::sync::RwLock::new(PeerTlsMaterial::from_ed25519_seed(
            &ephemeral_seed,
        )?));
        let node = Arc::new(Self {
            peer_id: generate_peer_id(),
            tcp_addr,
            advertised_port: Arc::new(std::sync::atomic::AtomicU16::new(tcp_addr.port())),
            udp_mux: udp_ch.mux,
            utp: utp.clone(),
            upload_limiter: Arc::new(RateLimiter::new(max_upload_bps)),
            download_limiter: Arc::new(RateLimiter::new(max_download_bps)),
            swarms: swarms.clone(),
            shared: Arc::new(NodeShared::default()),
            tls: tls.clone(),
            http_client,
            lpd: std::sync::Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
        });

        // Separate TCP and uTP inbound quotas so even a non-spoofed uTP flood cannot starve TCP peers.
        // Each session keeps a handle on its pool so idle sessions can be shed when established
        // sessions hold most of the pool (not just one swarm).
        let tcp_inbound_pool = Arc::new(InboundPool::new(MAX_GLOBAL_TCP_INBOUND_CONNS));
        let utp_inbound_pool = Arc::new(InboundPool::new(MAX_GLOBAL_UTP_INBOUND_CONNS));
        let inbound_per_ip = Arc::new(std::sync::Mutex::new(HashMap::<IpAddr, usize>::new()));
        let inbound_hs_limiter =
            Arc::new(std::sync::Mutex::new(InboundHandshakeLimiter::default()));

        // TCP accept loop (bounded by TCP semaphore, per-IP cap, and per-IP handshake rate limit;
        // retries on transient errors like ECONNABORTED/ECONNRESET/EMFILE). Auto-detects PQ TLS
        // 1.3 (`0x16`) vs standard plaintext BitTorrent (`0x13`) on the exact same listen port.
        let swarms_tcp = swarms.clone();
        let tcp_tls = tls;
        let tcp_pool = tcp_inbound_pool;
        let tcp_ip_map = inbound_per_ip.clone();
        let tcp_hs_lim = inbound_hs_limiter.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let (stream, raw_addr) = match tcp_listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let addr = crate::udp_mux::canonicalize_udp_addr(raw_addr);
                if !tcp_hs_lim
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allow(addr.ip(), Instant::now())
                {
                    drop(stream);
                    continue;
                }
                configure_inbound_tcp_stream(&stream);
                // The per-address limit first: a source already at it must not get to evict
                // somebody else's pending handshake on its way out.
                let Some(ip_guard) =
                    IpConnGuard::try_acquire(&tcp_ip_map, addr.ip(), MAX_INBOUND_CONNS_PER_IP)
                else {
                    drop(stream);
                    continue;
                };
                let permit = match tcp_pool.sem.clone().try_acquire_owned() {
                    Ok(permit) => Some(permit),
                    Err(_) if tcp_pool.evict_stale_handshake(Instant::now()) => None,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let s_map = swarms_tcp.clone();
                let pool = tcp_pool.clone();
                let tls_ref = tcp_tls.clone();
                tokio::spawn(async move {
                    let Some(_permit) = inbound_permit(&pool, permit).await else {
                        return;
                    };
                    let _ip_guard = ip_guard;
                    let _ = dispatch_inbound_tcp(stream, addr, s_map, tls_ref, pool).await;
                });
            }
        });

        // uTP accept loop (bounded by isolated uTP semaphore, shared per-IP cap, and handshake rate limit)
        let swarms_utp = swarms.clone();
        let utp_pool = utp_inbound_pool;
        let utp_ip_map = inbound_per_ip;
        let utp_hs_lim = inbound_hs_limiter;
        let utp_clone = utp.clone();
        let utp_task = tokio::spawn(async move {
            while let Some(stream) = utp_clone.accept().await {
                let addr = stream.peer_addr();
                if !utp_hs_lim
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allow(addr.ip(), Instant::now())
                {
                    drop(stream);
                    continue;
                }
                // The per-address limit first: a source already at it must not get to evict
                // somebody else's pending handshake on its way out.
                let Some(ip_guard) =
                    IpConnGuard::try_acquire(&utp_ip_map, addr.ip(), MAX_INBOUND_CONNS_PER_IP)
                else {
                    drop(stream);
                    continue;
                };
                let permit = match utp_pool.sem.clone().try_acquire_owned() {
                    Ok(permit) => Some(permit),
                    Err(_) if utp_pool.evict_stale_handshake(Instant::now()) => None,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let s_map = swarms_utp.clone();
                let pool = utp_pool.clone();
                tokio::spawn(async move {
                    let Some(_permit) = inbound_permit(&pool, permit).await else {
                        return;
                    };
                    let _ip_guard = ip_guard;
                    let conn = InboundConn {
                        pool: Some(pool),
                        is_encrypted: false,
                        peer_tls_pubkey: None,
                    };
                    let _ = dispatch_inbound(stream, addr, s_map, conn).await;
                });
            }
        });

        {
            let mut t = node.tasks.lock().await;
            t.push(tcp_task);
            t.push(utp_task);
        }

        Ok(SwarmNodeStart {
            node,
            dht_rx: udp_ch.dht_rx,
        })
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Externally reachable BitTorrent listen port advertised in heartbeats, DHT/tracker
    /// announces, and BEP-10 handshakes (reflects any router-remapped NAT-PMP external port,
    /// falling back to `tcp_addr().port()`).
    pub fn advertised_port(&self) -> u16 {
        let p = self.advertised_port.load(Ordering::Relaxed);
        if p != 0 {
            p
        } else {
            self.tcp_addr.port()
        }
    }

    /// Update the externally advertised TCP port (e.g. after NAT-PMP/UPnP mapping or renewal).
    /// Passing `0` resets to the local bound TCP port.
    pub fn set_advertised_port(&self, external_port: u16) {
        let effective = if external_port != 0 {
            external_port
        } else {
            self.tcp_addr.port()
        };
        self.advertised_port.store(effective, Ordering::Relaxed);
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_mux.local_addr()
    }

    pub fn udp_mux(&self) -> Arc<UdpMux> {
        self.udp_mux.clone()
    }

    pub fn peer_id(&self) -> [u8; 20] {
        self.peer_id
    }

    /// Make the node identity key available to peer sessions so they can answer `pipe_id`
    /// seeder identity proofs (and advertise the extension on public v2/hybrid torrents) AND
    /// present this exact Ed25519 identity in mutual PQ TLS 1.3 (`pipe_tls`) peer handshakes.
    /// Without it (ephemeral CLI pullers, tests), `pipe_id` is disabled and an ephemeral Ed25519
    /// certificate is used for PQ TLS 1.3.
    /// Returns `false` if a key was already set (the first one stays).
    pub fn set_identity_key(&self, key: Arc<SigningKey>) -> bool {
        let seed = key.to_bytes();
        let inserted = self.shared.identity_key.set(key).is_ok();
        if inserted {
            if let Ok(mat) = PeerTlsMaterial::from_ed25519_seed(&seed) {
                *self.tls.write().unwrap_or_else(|e| e.into_inner()) = mat;
            }
        }
        inserted
    }

    /// Return the 32-byte Ed25519 public key currently presented by this node in mutual PQ TLS 1.3
    /// (`pipe_tls`) peer handshakes.
    pub fn tls_pubkey(&self) -> [u8; 32] {
        self.tls
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .node_pubkey
    }

    /// Enable BEP-14 Local Peer Discovery (LAN multicast `239.192.152.143:6771`) on this node for
    /// all public swarms added via [`Self::add_torrent`]. Returns `true` if multicast bound cleanly.
    pub fn enable_lpd(&self) -> bool {
        let mut slot = self.lpd.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return true;
        }
        if let Some(svc) = crate::lpd::LpdService::start(self.tcp_addr.port()) {
            *slot = Some(svc);
            true
        } else {
            false
        }
    }

    pub fn upload_bytes_total(&self) -> u64 {
        self.upload_limiter.total_bytes()
    }

    pub fn upload_limiter(&self) -> Arc<RateLimiter> {
        self.upload_limiter.clone()
    }

    pub fn download_bytes_total(&self) -> u64 {
        self.download_limiter.total_bytes()
    }

    /// Look up a loaded non-private swarm by its 32-byte BEP-52 `infohash_v2`.
    pub async fn public_swarm_by_infohash_v2(&self, ih2: &[u8; 32]) -> Option<Arc<Swarm>> {
        let map = self.swarms.lock().await;
        map.values()
            .find(|s| !s.meta.is_private && s.meta.infohash_v2.as_ref() == Some(ih2))
            .cloned()
    }

    /// Return deduplicated lowercase hex `infohash_v2` identifiers for all loaded non-private swarms.
    pub async fn active_public_infohash_v2_hexes(&self) -> Vec<String> {
        let map = self.swarms.lock().await;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for swarm in map.values() {
            if swarm.meta.is_private {
                continue;
            }
            if let Some(ih2) = swarm.meta.infohash_v2 {
                if seen.insert(ih2) {
                    out.push(hex::encode(ih2));
                }
            }
        }
        out
    }

    /// Return deduplicated lowercase hex `infohash_v2` identifiers for loaded non-private swarms
    /// that are 100% verified/complete locally (eligible for Proof-of-Storage verification).
    pub async fn complete_public_infohash_v2_hexes(&self) -> Vec<String> {
        let swarms: Vec<Arc<Swarm>> = {
            let map = self.swarms.lock().await;
            map.values()
                .filter(|s| !s.meta.is_private && s.meta.infohash_v2.is_some())
                .cloned()
                .collect()
        };
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for swarm in swarms {
            let Some(ih2) = swarm.meta.infohash_v2 else {
                continue;
            };
            if !seen.insert(ih2) {
                continue;
            }
            if !swarm.has_uncompleted_wanted().await {
                out.push(hex::encode(ih2));
            }
        }
        out
    }

    /// Open and verify `TorrentStorage` off the async executor without starting a swarm yet,
    /// allowing callers (e.g. `pull_archive_inner`) to validate `include_globs` and detect
    /// already-complete on-disk outputs before purchasing a Paid Turbo lease.
    pub(crate) async fn open_storage(
        meta: TorrentMeta,
        data_dir: &Path,
        include_globs: &[String],
        read_only_seed: bool,
    ) -> Result<TorrentStorage> {
        let dir_owned = data_dir.to_path_buf();
        let globs_owned = include_globs.to_vec();
        tokio::task::spawn_blocking(move || -> Result<TorrentStorage> {
            if read_only_seed {
                let mut st = TorrentStorage::open_readonly(&dir_owned, meta, &globs_owned)?;
                let _ = st.verify_existing_readonly()?;
                Ok(st)
            } else {
                let mut st = TorrentStorage::open(&dir_owned, meta, &globs_owned)?;
                let _ = st.verify_existing_fast_or_full()?;
                Ok(st)
            }
        })
        .await
        .map_err(|e| BtError::Protocol(format!("storage init task failed: {e}")))?
    }

    /// Add a torrent to this node, verify any existing pieces on disk (off the async executor),
    /// and start seeding/downloading.
    pub async fn add_torrent(
        &self,
        meta: TorrentMeta,
        data_dir: &Path,
        include_globs: &[String],
        config: SwarmConfig,
    ) -> Result<Arc<Swarm>> {
        self.drain_superseded_swarms(&meta).await;
        let storage =
            Self::open_storage(meta.clone(), data_dir, include_globs, config.read_only_seed)
                .await?;
        self.add_torrent_with_storage(meta, storage, config).await
    }

    async fn drain_superseded_swarms(&self, meta: &TorrentMeta) {
        // Remove and drain any superseded swarm matching `meta.wire_infohash()` or
        // `meta.infohash_v2[..20]` BEFORE opening `TorrentStorage` so old peer/WebSeed I/O
        // workers cannot race on disk or hold stale FDs against the new storage instance.
        let prev_swarms = {
            let mut map = self.swarms.lock().await;
            let mut removed: Vec<Arc<Swarm>> = Vec::new();
            let mut take_key = |key: &[u8; 20]| {
                if let Some(prev) = map.remove(key) {
                    if let Some(v1) = prev.meta.infohash_v1 {
                        map.remove(&v1);
                    }
                    if let Some(v2) = prev.meta.infohash_v2 {
                        let mut t = [0u8; 20];
                        t.copy_from_slice(&v2[..20]);
                        map.remove(&t);
                    }
                    if !removed.iter().any(|s| Arc::ptr_eq(s, &prev)) {
                        removed.push(prev);
                    }
                }
            };
            take_key(&meta.wire_infohash());
            if let Some(v2) = meta.infohash_v2 {
                let mut v2_trunc = [0u8; 20];
                v2_trunc.copy_from_slice(&v2[..20]);
                take_key(&v2_trunc);
            }
            removed
        };
        for prev in prev_swarms {
            prev.shutdown_and_drain(Duration::from_secs(5)).await;
        }
    }

    pub(crate) async fn add_torrent_with_storage(
        &self,
        meta: TorrentMeta,
        storage: TorrentStorage,
        config: SwarmConfig,
    ) -> Result<Arc<Swarm>> {
        self.drain_superseded_swarms(&meta).await;

        let piece_count = storage.piece_count();
        let (have_tx, _) = broadcast::channel(512);
        let (block_received_tx, _) = broadcast::channel(256);
        let (shutdown_tx, _) = watch::channel(false);
        let (peer_kick_tx, _) = broadcast::channel(64);
        let scoped_lease = config.webseed_lease.clone().map(|l| {
            if let Some(ih2) = meta.infohash_v2_hex() {
                l.with_infohash_v2(ih2)
            } else {
                l
            }
        });
        let webseed_client =
            WebSeedClient::with_lease(config.allow_insecure_loopback_webseed, scoped_lease)?;

        let swarm = Arc::new(Swarm {
            instance_id: NEXT_SWARM_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            meta: meta.clone(),
            storage: Arc::new(Mutex::new(storage)),
            picker: Arc::new(Mutex::new(PickerState::new(piece_count))),
            peer_id: self.peer_id,
            local_tcp_port: self.tcp_addr.port(),
            advertised_port: Arc::clone(&self.advertised_port),
            upload_limiter: self.upload_limiter.clone(),
            download_limiter: self.download_limiter.clone(),
            have_tx,
            block_received_tx,
            complete_notify: Arc::new(Notify::new()),
            want_version: watch::channel(0u64).0,
            active_webseed_workers: Arc::new(AtomicUsize::new(0)),
            shutdown_tx,
            peer_kick_tx,
            connected_peers: Arc::new(AtomicUsize::new(0)),
            encrypted_peers: Arc::new(AtomicUsize::new(0)),
            active_peer_addrs: Arc::new(Mutex::new(HashSet::new())),
            peer_slots: Arc::new(std::sync::Mutex::new(PeerRegistry::default())),
            holepunch_peers: Arc::new(std::sync::Mutex::new(HashMap::new())),
            holepunch_relay_window: Arc::new(std::sync::Mutex::new((Instant::now(), 0))),
            node_shared: self.shared.clone(),
            node_tls: self.tls.clone(),
            banned_ips: Arc::new(std::sync::Mutex::new(HashMap::new())),
            peer_last_verified_dl: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_io_jobs: Arc::new(AtomicUsize::new(0)),
            io_drain_notify: Arc::new(Notify::new()),
            known_peers: Arc::new(Mutex::new(VerifiedPeerCache::default())),
            dial_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_OUTBOUND_DIALS)),
            pex_dial_sem: Arc::new(Semaphore::new(MAX_PEX_CONCURRENT_DIALS)),
            leaf_hash_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_LEAF_HASH_JOBS)),
            unpaid_hash_computes: Arc::new(std::sync::Mutex::new(UnpaidComputeAllowance::new(
                Instant::now(),
            ))),
            active_uploaders: Arc::default(),
            piece_write_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PIECE_WRITES)),
            created_at: Instant::now(),
            first_byte_elapsed_ms: Arc::new(AtomicU64::new(0)),
            peers_connected_max: Arc::new(AtomicUsize::new(0)),
            bytes_uploaded: Arc::new(AtomicU64::new(0)),
            bytes_downloaded: Arc::new(AtomicU64::new(0)),
            bytes_from_p2p: Arc::new(AtomicU64::new(0)),
            bytes_from_webseed: Arc::new(AtomicU64::new(0)),
            direct_bt_pieces_verified: Arc::new(AtomicU64::new(0)),
            has_leaf_verified_pieces: Arc::new(AtomicBool::new(false)),
            webseed_rate_limited: Arc::new(AtomicBool::new(false)),
            webseed_disabled_urls: Arc::new(std::sync::Mutex::new(HashMap::new())),
            webseed_url_cooldown: Arc::new(std::sync::Mutex::new(HashMap::new())),
            config,
            utp: self.utp.clone(),
            udp_mux: self.udp_mux.clone(),
            http_client: self.http_client.clone(),
            webseed_client,
        });

        // Register hybrid swarms under BOTH `infohash_v1` and BEP-52 truncated `infohash_v2[..20]`
        // so both legacy v1 and v2-only/btmh peers can connect. Also drain any racing swarm
        // inserted while `TorrentStorage::open` ran.
        let raced_prev = {
            let mut map = self.swarms.lock().await;
            let mut replaced: Vec<Arc<Swarm>> = Vec::new();
            if let Some(prev) = map.insert(meta.wire_infohash(), swarm.clone()) {
                if !Arc::ptr_eq(&prev, &swarm) {
                    replaced.push(prev);
                }
            }
            if let Some(v2) = meta.infohash_v2 {
                let mut v2_trunc = [0u8; 20];
                v2_trunc.copy_from_slice(&v2[..20]);
                if let Some(prev) = map.insert(v2_trunc, swarm.clone()) {
                    if !Arc::ptr_eq(&prev, &swarm)
                        && !replaced.iter().any(|s| Arc::ptr_eq(s, &prev))
                    {
                        replaced.push(prev);
                    }
                }
            }
            replaced
        };
        for prev in raced_prev {
            prev.shutdown_and_drain(Duration::from_secs(5)).await;
        }
        // Attach BEP-14 Local Peer Discovery for public swarms when enabled on this node.
        // BEP-27: Never register or announce private torrents on LAN multicast.
        if !meta.is_private {
            let lpd_opt = self.lpd.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(lpd) = lpd_opt {
                let mut hashes = vec![meta.wire_infohash()];
                if let Some(v2) = meta.infohash_v2 {
                    let mut v2_trunc = [0u8; 20];
                    v2_trunc.copy_from_slice(&v2[..20]);
                    if !hashes.contains(&v2_trunc) {
                        hashes.push(v2_trunc);
                    }
                }
                for ih in hashes {
                    if let Some((reg_id, mut rx)) = lpd.register_swarm(ih).await {
                        let sw = swarm.clone();
                        let lpd_c = lpd.clone();
                        let mut shutdown_rx = sw.shutdown_tx.subscribe();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = wait_shutdown(&mut shutdown_rx) => break,
                                    maybe_peer = rx.recv() => {
                                        let Some(peer) = maybe_peer else { break };
                                        sw.add_peers([peer]).await;
                                    }
                                }
                            }
                            lpd_c.unregister_swarm(&ih, reg_id);
                        });
                    }
                }
            }
        }
        swarm.spawn_webseed_workers();
        Ok(swarm)
    }

    pub async fn remove_torrent(&self, wire_infohash: &[u8; 20]) {
        let mut map = self.swarms.lock().await;
        if let Some(swarm) = map.remove(wire_infohash) {
            if let Some(v1) = swarm.meta.infohash_v1 {
                map.remove(&v1);
            }
            if let Some(v2) = swarm.meta.infohash_v2 {
                let mut v2_trunc = [0u8; 20];
                v2_trunc.copy_from_slice(&v2[..20]);
                map.remove(&v2_trunc);
            }
            swarm.shutdown();
        }
    }

    /// Fetch raw `info` dictionary metadata from peers using BEP-9 `ut_metadata` for magnet links.
    pub async fn fetch_magnet_metadata(
        &self,
        magnet: &MagnetLink,
        peers: &[SocketAddr],
        timeout: Duration,
    ) -> Result<TorrentMeta> {
        let empty = HashSet::new();
        self.fetch_magnet_metadata_with_policy(
            magnet,
            peers,
            timeout,
            PeerEncryptionMode::Prefer,
            &empty,
        )
        .await
    }

    /// Fetch raw `info` dictionary metadata + BEP-52 piece layers from peers under an explicit
    /// PQ TLS 1.3 encryption policy and optional mutual-TLS Ed25519 peer allowlist.
    pub async fn fetch_magnet_metadata_with_policy(
        &self,
        magnet: &MagnetLink,
        peers: &[SocketAddr],
        timeout: Duration,
        peer_encryption: PeerEncryptionMode,
        allowed_peer_pubkeys: &HashSet<[u8; 32]>,
    ) -> Result<TorrentMeta> {
        let wire_hashes = magnet.all_wire_infohashes();
        let overall_budget = timeout
            .saturating_mul(3)
            .min(Duration::from_secs(30))
            .max(timeout);
        let overall_deadline = Instant::now() + overall_budget;
        let unique_peers = select_diverse_magnet_peers(peers, MAX_MAGNET_METADATA_PEERS);
        let per_peer_cap = timeout.min(Duration::from_secs(5));
        let expected_v2 = magnet.infohash_v2;
        let expected_v1 = magnet.infohash_v1;
        if expected_v2.is_none() && expected_v1.is_some() && !crate::pack::allow_legacy_v1_sha1() {
            return Err(BtError::Integrity(
                "refusing SHA-1-only v1 magnet metadata without BEP-52 infohash_v2 (set PIPE_BT_ALLOW_LEGACY_V1_SHA1=1 only if intentionally downloading a legacy v1 torrent)".into(),
            ));
        }
        let allowed_arc = Arc::new(allowed_peer_pubkeys.clone());
        // Race up to 3 diverse peers concurrently per wave so dead/tarpit bootstrap peers cannot
        // exhaust the overall metadata budget sequentially.
        for wave in unique_peers.chunks(3) {
            let remain = overall_deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                break;
            }
            let idle_cap = per_peer_cap.min(remain);
            let mut set = tokio::task::JoinSet::new();
            for &addr in wave {
                let utp_c = self.utp.clone();
                let tls_c = self.tls.clone();
                let allowed_c = allowed_arc.clone();
                let peer_id = self.peer_id;
                let listen_port = self.advertised_port();
                let trackers = magnet.trackers.clone();
                let webseeds = magnet.webseeds.clone();
                let wire_hashes_c = wire_hashes.clone();
                set.spawn(async move {
                    let (raw_info, winning_hash) = fetch_metadata_from_peer(
                        addr,
                        &wire_hashes_c,
                        peer_id,
                        listen_port,
                        &utp_c,
                        &tls_c,
                        peer_encryption,
                        &allowed_c,
                        idle_cap,
                        overall_deadline,
                    )
                    .await
                    .ok()?;
                    if let Some(exp_v2) = expected_v2 {
                        if pipe_pq::sha256(&raw_info) != exp_v2 {
                            return None;
                        }
                    } else {
                        let exp_v1 = expected_v1?;
                        if Sha1::digest(&raw_info)[..] != exp_v1[..] {
                            return None;
                        }
                    }
                    let synthetic =
                        build_synthetic_torrent(&raw_info, &trackers, &webseeds, &BTreeMap::new());
                    let meta = parse_torrent_with_options(&synthetic, true).ok()?;
                    Some((addr, winning_hash, meta))
                });
            }
            let mut winner: Option<(SocketAddr, [u8; 20], TorrentMeta)> = None;
            while let Some(res) = set.join_next().await {
                if let Ok(Some(found)) = res {
                    winner = Some(found);
                    set.abort_all();
                    break;
                }
            }
            let Some((addr, winning_hash, mut meta)) = winner else {
                continue;
            };
            // Fetch BEP-52 piece layers across peers (starting with `addr` and the winning wire
            // infohash, falling back across alternate hybrid hashes & peers on failure) so a
            // malicious peer cannot strip piece layers and force SHA-1 downgrade and v2-only peers
            // work seamlessly on hybrid magnets.
            if meta.infohash_v2.is_some() {
                let mut layer_hashes = Vec::with_capacity(wire_hashes.len());
                layer_hashes.push(winning_hash);
                for &wh in &wire_hashes {
                    if !layer_hashes.contains(&wh) {
                        layer_hashes.push(wh);
                    }
                }
                let mut layer_peers = Vec::with_capacity(unique_peers.len());
                layer_peers.push(addr);
                for &other in &unique_peers {
                    if other != addr {
                        layer_peers.push(other);
                    }
                }
                let layer_deadline =
                    overall_deadline.max(Instant::now() + timeout.min(Duration::from_secs(5)));
                for lp in layer_peers.into_iter().take(MAX_MAGNET_METADATA_PEERS) {
                    let missing = meta.files.iter().any(|f| {
                        f.length > meta.piece_length
                            && f.pieces_root
                                .is_some_and(|r| !meta.piece_layers.contains_key(&r))
                    });
                    if !missing {
                        break;
                    }
                    let remain = layer_deadline.saturating_duration_since(Instant::now());
                    if remain.is_zero() {
                        break;
                    }
                    let layer_timeout = timeout.min(remain);
                    let _ = fetch_piece_layers_from_peer(
                        lp,
                        &layer_hashes,
                        self.peer_id,
                        &self.utp,
                        &self.tls,
                        peer_encryption,
                        allowed_peer_pubkeys,
                        &mut meta,
                        layer_timeout,
                    )
                    .await;
                }
                let still_missing = meta.files.iter().any(|f| {
                    f.length > meta.piece_length
                        && f.pieces_root
                            .is_some_and(|r| !meta.piece_layers.contains_key(&r))
                });
                if still_missing {
                    return Err(BtError::Integrity(
                        "failed to fetch verified BEP-52 piece layers from any peer (refusing SHA-1 downgrade)"
                            .into(),
                    ));
                }
            }
            return Ok(meta);
        }
        Err(BtError::Protocol(
            "failed to fetch torrent metadata from any peer via BEP-9 ut_metadata".into(),
        ))
    }

    pub async fn shutdown(&self) {
        if let Some(lpd) = self.lpd.lock().unwrap_or_else(|e| e.into_inner()).take() {
            lpd.shutdown();
        }
        for swarm in self.swarms.lock().await.values() {
            swarm.shutdown();
        }
        for t in self.tasks.lock().await.drain(..) {
            t.abort();
        }
        self.utp.shutdown().await;
        self.udp_mux.shutdown().await;
    }

    pub fn shutdown_sync(&self) {
        if let Ok(mut guard) = self.lpd.try_lock() {
            if let Some(lpd) = guard.take() {
                lpd.shutdown();
            }
        }
        if let Ok(swarms) = self.swarms.try_lock() {
            for swarm in swarms.values() {
                swarm.shutdown();
            }
        }
        if let Ok(mut tasks) = self.tasks.try_lock() {
            for t in tasks.drain(..) {
                t.abort();
            }
        }
        self.utp.shutdown_sync();
        self.udp_mux.shutdown_sync();
    }
}

impl Drop for SwarmNode {
    fn drop(&mut self) {
        self.shutdown_sync();
    }
}

/// Validate BEP-52 base_layer=0 leaf hashes against `expected_piece_hash` with strict
/// leaf-count enforcement so a malicious peer cannot pass a 1-hash root or internal-node
/// shortcut to poison per-block verification and kick honest seeders.
fn validate_piece_leaf_hashes(
    leaves: &[[u8; 32]],
    expected_piece_hash: &[u8; 32],
    payload_length: u64,
    piece_length: u64,
    is_single_piece_file: bool,
) -> bool {
    if payload_length == 0 || piece_length < BLOCK_SIZE as u64 {
        return false;
    }
    let bpp = (piece_length / BLOCK_SIZE as u64) as usize;
    let actual_blocks = (payload_length as usize).div_ceil(BLOCK_SIZE).max(1);
    let len_ok = if is_single_piece_file {
        let padded = actual_blocks.next_power_of_two();
        leaves.len() == padded || leaves.len() == actual_blocks
    } else {
        leaves.len() == bpp
    };
    if !len_ok {
        return false;
    }
    crate::merkle::fold_balanced(leaves, crate::merkle::ZERO_HASH) == *expected_piece_hash
}

async fn write_handshake_bounded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    hs: &Handshake,
) -> Result<()> {
    tokio::time::timeout(HANDSHAKE_WRITE_TIMEOUT, write_handshake(writer, hs))
        .await
        .map_err(|_| BtError::Protocol("peer handshake write timeout".into()))?
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn write_message_bounded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &PeerMessage,
    stop: &mut PeerStop,
) -> Result<()> {
    if let Some(e) = stop.stopped_now() {
        return Err(e);
    }
    tokio::select! {
        res = tokio::time::timeout(PEER_WRITE_TIMEOUT, write_message(writer, msg)) => {
            res.map_err(|_| BtError::Protocol("peer write timeout".into()))?
        }
        e = stop.stopped() => Err(e),
    }
}

async fn write_bytes_bounded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    buf: &[u8],
    stop: &mut PeerStop,
) -> Result<()> {
    if let Some(e) = stop.stopped_now() {
        return Err(e);
    }
    tokio::select! {
        res = tokio::time::timeout(PEER_WRITE_TIMEOUT, async {
            writer.write_all(buf).await?;
            writer.flush().await
        }) => {
            res.map_err(|_| BtError::Protocol("peer write timeout".into()))??;
            Ok(())
        }
        e = stop.stopped() => Err(e),
    }
}

fn select_diverse_magnet_peers(peers: &[SocketAddr], max_peers: usize) -> Vec<SocketAddr> {
    let mut seen_addrs = HashSet::new();
    let mut seen_ips = HashSet::new();
    let mut out = Vec::with_capacity(max_peers.min(peers.len()));
    for &raw_p in peers {
        let p = crate::udp_mux::canonicalize_udp_addr(raw_p);
        if out.len() >= max_peers {
            break;
        }
        if p.port() == 0 || !seen_addrs.insert(p) {
            continue;
        }
        // Cap non-loopback magnet bootstrap candidates to 1 port per normalized IP (`/48` for IPv6)
        // so one Sybil host advertising 12 dead ports cannot exhaust the 30s metadata budget.
        if !p.ip().is_loopback() {
            let norm_ip = crate::webseed::normalize_rate_limit_ip(p.ip());
            if !seen_ips.insert(norm_ip) {
                continue;
            }
        }
        out.push(p);
    }
    out
}

fn filter_public_pex_peers(peers: Vec<SocketAddr>) -> Vec<SocketAddr> {
    peers
        .into_iter()
        .filter(|p| p.port() != 0 && !crate::webseed::is_non_public_ip(p.ip()))
        .take(MAX_PEX_PEERS_PER_MSG)
        .collect()
}

fn select_outbound_pex_peers(
    known: &HashSet<SocketAddr>,
    remote_addr: SocketAddr,
) -> Vec<SocketAddr> {
    let allow_non_public = remote_addr.ip().is_loopback();
    known
        .iter()
        .copied()
        .filter(|p| {
            p.port() != 0
                && *p != remote_addr
                && (allow_non_public || !crate::webseed::is_non_public_ip(p.ip()))
        })
        .take(32)
        .collect()
}

/// The permit of an accepted connection: the one the accept loop got, or, when it evicted a
/// connection stuck before its handshake instead (`InboundPool::evict_stale_handshake`), the
/// permit that connection gives back. Another arrival may take that permit first; then this
/// connection gives up after `EVICTED_PERMIT_WAIT`.
async fn inbound_permit(
    pool: &InboundPool,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match permit {
        Some(permit) => Some(permit),
        None => tokio::time::timeout(EVICTED_PERMIT_WAIT, pool.sem.clone().acquire_owned())
            .await
            .ok()?
            .ok(),
    }
}

/// Multiplex PQ TLS 1.3 (`0x16` ClientHello) and standard plaintext BitTorrent (`0x13`) on the
/// exact same TCP port by peeking the first byte inside the pre-handshake eviction guard.
async fn dispatch_inbound_tcp(
    stream: TcpStream,
    addr: SocketAddr,
    swarms: Arc<Mutex<HashMap<[u8; 20], Arc<Swarm>>>>,
    tls: Arc<std::sync::RwLock<PeerTlsMaterial>>,
    pool: Arc<InboundPool>,
) -> Result<()> {
    let awaiting = pool.await_handshake(Instant::now());
    let deadline = tokio::time::Instant::now() + INBOUND_HANDSHAKE_TIMEOUT;
    let mut first = [0u8; 1];
    let peek_fut = tokio::time::timeout_at(deadline, stream.peek(&mut first));
    let peek_res = tokio::select! {
        r = peek_fut => r,
        _ = awaiting.evicted.notified() => {
            return Err(BtError::Protocol(
                "inbound handshake evicted: inbound pool full".into(),
            ));
        }
    };
    let n = peek_res.map_err(|_| BtError::Protocol("inbound handshake timeout".into()))??;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x16 {
        let acceptor = tls
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .acceptor
            .clone();
        let accept_fut = tokio::time::timeout_at(deadline, acceptor.accept(stream));
        let tls_res = tokio::select! {
            r = accept_fut => r,
            _ = awaiting.evicted.notified() => {
                return Err(BtError::Protocol(
                    "inbound TLS handshake evicted: inbound pool full".into(),
                ));
            }
        };
        let tls_stream = tls_res
            .map_err(|_| BtError::Protocol("inbound PQ TLS handshake timeout".into()))?
            .map_err(|e| BtError::Protocol(format!("inbound PQ TLS handshake failed: {e}")))?;
        if tls_stream.get_ref().1.alpn_protocol() != Some(crate::peer_tls::PIPE_BT_TLS_ALPN) {
            return Err(BtError::Protocol(
                "inbound PQ TLS peer did not negotiate pipe-bt/1 ALPN".into(),
            ));
        }
        if !crate::peer_tls::is_hybrid_pq_kx_group(
            tls_stream.get_ref().1.negotiated_key_exchange_group(),
        ) {
            return Err(BtError::Protocol(
                "inbound PQ TLS peer did not negotiate hybrid ML-KEM key exchange".into(),
            ));
        }
        let peer_tls_pubkey = peer_pubkey_from_certs(tls_stream.get_ref().1.peer_certificates());
        let conn = InboundConn {
            pool: Some(pool),
            is_encrypted: true,
            peer_tls_pubkey,
        };
        dispatch_inbound_with_guard(tls_stream, addr, swarms, conn, Some(awaiting), deadline).await
    } else {
        let conn = InboundConn {
            pool: Some(pool),
            is_encrypted: false,
            peer_tls_pubkey: None,
        };
        dispatch_inbound_with_guard(stream, addr, swarms, conn, Some(awaiting), deadline).await
    }
}

async fn dispatch_inbound<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    addr: SocketAddr,
    swarms: Arc<Mutex<HashMap<[u8; 20], Arc<Swarm>>>>,
    conn: InboundConn,
) -> Result<()> {
    let awaiting = conn
        .pool
        .as_ref()
        .map(|pool| pool.await_handshake(Instant::now()));
    let deadline = tokio::time::Instant::now() + INBOUND_HANDSHAKE_TIMEOUT;
    dispatch_inbound_with_guard(stream, addr, swarms, conn, awaiting, deadline).await
}

async fn dispatch_inbound_with_guard<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    addr: SocketAddr,
    swarms: Arc<Mutex<HashMap<[u8; 20], Arc<Swarm>>>>,
    conn: InboundConn,
    awaiting: Option<AwaitingHandshakeGuard>,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let handshake = tokio::time::timeout_at(deadline, read_handshake(&mut stream));
    let read = match &awaiting {
        Some(guard) => tokio::select! {
            read = handshake => read,
            _ = guard.evicted.notified() => {
                return Err(BtError::Protocol(
                    "inbound handshake evicted: inbound pool full".into(),
                ));
            }
        },
        None => handshake.await,
    };
    drop(awaiting);
    let peer_hs = read.map_err(|_| BtError::Protocol("inbound handshake timeout".into()))??;
    let maybe_swarm = swarms.lock().await.get(&peer_hs.info_hash).cloned();
    if let Some(swarm) = maybe_swarm {
        swarm
            .run_inbound_stream(stream, addr, peer_hs, conn)
            .await?;
    }
    Ok(())
}

/// Configure accepted inbound TCP peer sockets without forcing multi-megabyte kernel buffers
/// up front (lets OS TCP autotuning scale active transfers while capping inbound memory DoS).
fn configure_inbound_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

fn configure_peer_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    for &sz in &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
        if sock.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for &sz in &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
        if sock.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
}

enum PqTlsConnectError {
    TcpConnect(BtError),
    TlsHandshake(BtError),
}

impl PqTlsConnectError {
    fn into_bt_error(self) -> BtError {
        match self {
            Self::TcpConnect(e) | Self::TlsHandshake(e) => e,
        }
    }
}

async fn connect_tcp_pq_tls_with_material(
    addr: SocketAddr,
    timeout: Duration,
    node_tls: &std::sync::RwLock<PeerTlsMaterial>,
    allowed_peer_pubkeys: &HashSet<[u8; 32]>,
) -> std::result::Result<tokio_rustls::client::TlsStream<TcpStream>, PqTlsConnectError> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            PqTlsConnectError::TcpConnect(BtError::Protocol("TCP connect timed out".into()))
        })?
        .map_err(|e| PqTlsConnectError::TcpConnect(BtError::Io(e)))?;
    configure_peer_tcp_stream(&tcp);
    let connector = node_tls
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .connector
        .clone();
    let server_name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let tls_timeout = timeout.min(Duration::from_millis(2500));
    let tls = tokio::time::timeout(tls_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            PqTlsConnectError::TlsHandshake(BtError::Protocol(
                "PQ TLS peer handshake timed out".into(),
            ))
        })?
        .map_err(|e| {
            PqTlsConnectError::TlsHandshake(BtError::Protocol(format!(
                "PQ TLS peer handshake failed: {e}"
            )))
        })?;
    if tls.get_ref().1.alpn_protocol() != Some(crate::peer_tls::PIPE_BT_TLS_ALPN) {
        return Err(PqTlsConnectError::TlsHandshake(BtError::Protocol(
            "remote PQ TLS peer did not negotiate pipe-bt/1 ALPN".into(),
        )));
    }
    if !crate::peer_tls::is_hybrid_pq_kx_group(tls.get_ref().1.negotiated_key_exchange_group()) {
        return Err(PqTlsConnectError::TlsHandshake(BtError::Protocol(
            "remote PQ TLS peer did not negotiate hybrid ML-KEM key exchange".into(),
        )));
    }
    if !allowed_peer_pubkeys.is_empty() {
        let peer_pk = peer_pubkey_from_certs(tls.get_ref().1.peer_certificates());
        if !peer_pk.is_some_and(|pk| allowed_peer_pubkeys.contains(&pk)) {
            return Err(PqTlsConnectError::TlsHandshake(BtError::Protocol(
                "remote peer TLS Ed25519 identity not in allowed_peer_pubkeys".into(),
            )));
        }
    }
    Ok(tls)
}

enum MetadataPeerAttempt {
    Ok(Vec<u8>),
    HandshakeOrProtoFailed(BtError),
    Unreachable(BtError),
}

#[allow(clippy::too_many_arguments)]
async fn fetch_metadata_from_peer_single(
    addr: SocketAddr,
    wire_hash: [u8; 20],
    peer_id: [u8; 20],
    listen_port: u16,
    utp: &UtpSocket,
    node_tls: &std::sync::RwLock<PeerTlsMaterial>,
    peer_encryption: PeerEncryptionMode,
    allowed_peer_pubkeys: &HashSet<[u8; 32]>,
    idle_timeout: Duration,
    overall_deadline: Instant,
) -> MetadataPeerAttempt {
    let connect_budget =
        idle_timeout.min(overall_deadline.saturating_duration_since(Instant::now()));
    if connect_budget.is_zero() {
        return MetadataPeerAttempt::Unreachable(BtError::Protocol(
            "ut_metadata connect timed out".into(),
        ));
    }
    let tcp_connect_timeout = (connect_budget / 2)
        .max(Duration::from_millis(500))
        .min(connect_budget);
    let require_tls =
        peer_encryption == PeerEncryptionMode::Require || !allowed_peer_pubkeys.is_empty();
    let mut skip_plaintext_tcp = false;
    if require_tls || peer_encryption == PeerEncryptionMode::Prefer {
        match connect_tcp_pq_tls_with_material(
            addr,
            tcp_connect_timeout,
            node_tls,
            allowed_peer_pubkeys,
        )
        .await
        {
            Ok(stream) => {
                let res = fetch_metadata_on_stream(
                    stream,
                    wire_hash,
                    peer_id,
                    listen_port,
                    idle_timeout,
                    overall_deadline,
                )
                .await;
                match res {
                    Ok(raw) => return MetadataPeerAttempt::Ok(raw),
                    Err(e) if require_tls => {
                        return MetadataPeerAttempt::HandshakeOrProtoFailed(e);
                    }
                    Err(e) => {
                        // TLS itself succeeded, so the peer rejected the wire infohash or BT
                        // handshake (not TLS). No need to downgrade to plaintext for the same hash.
                        return MetadataPeerAttempt::HandshakeOrProtoFailed(e);
                    }
                }
            }
            Err(e) if require_tls => return MetadataPeerAttempt::Unreachable(e.into_bt_error()),
            Err(PqTlsConnectError::TcpConnect(_)) => {
                skip_plaintext_tcp = true;
            }
            Err(PqTlsConnectError::TlsHandshake(_)) => {}
        }
    }
    if !skip_plaintext_tcp {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(tcp_connect_timeout, TcpStream::connect(addr)).await
        {
            return match fetch_metadata_on_stream(
                stream,
                wire_hash,
                peer_id,
                listen_port,
                idle_timeout,
                overall_deadline,
            )
            .await
            {
                Ok(raw) => MetadataPeerAttempt::Ok(raw),
                Err(e) => MetadataPeerAttempt::HandshakeOrProtoFailed(e),
            };
        }
    }
    let remain = idle_timeout.min(overall_deadline.saturating_duration_since(Instant::now()));
    if remain.is_zero() {
        return MetadataPeerAttempt::Unreachable(BtError::Protocol(
            "ut_metadata connect timed out".into(),
        ));
    }
    let stream = match utp.connect(addr, remain).await {
        Ok(s) => s,
        Err(e) => return MetadataPeerAttempt::Unreachable(e),
    };
    match fetch_metadata_on_stream(
        stream,
        wire_hash,
        peer_id,
        listen_port,
        idle_timeout,
        overall_deadline,
    )
    .await
    {
        Ok(raw) => MetadataPeerAttempt::Ok(raw),
        Err(e) => MetadataPeerAttempt::HandshakeOrProtoFailed(e),
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_metadata_from_peer(
    addr: SocketAddr,
    wire_hashes: &[[u8; 20]],
    peer_id: [u8; 20],
    listen_port: u16,
    utp: &UtpSocket,
    node_tls: &std::sync::RwLock<PeerTlsMaterial>,
    peer_encryption: PeerEncryptionMode,
    allowed_peer_pubkeys: &HashSet<[u8; 32]>,
    idle_timeout: Duration,
    overall_deadline: Instant,
) -> Result<(Vec<u8>, [u8; 20])> {
    let mut last_err = BtError::Protocol("ut_metadata failed".into());
    for &wire_hash in wire_hashes {
        if overall_deadline
            .saturating_duration_since(Instant::now())
            .is_zero()
        {
            break;
        }
        match fetch_metadata_from_peer_single(
            addr,
            wire_hash,
            peer_id,
            listen_port,
            utp,
            node_tls,
            peer_encryption,
            allowed_peer_pubkeys,
            idle_timeout,
            overall_deadline,
        )
        .await
        {
            MetadataPeerAttempt::Ok(raw) => return Ok((raw, wire_hash)),
            MetadataPeerAttempt::Unreachable(e) => return Err(e),
            MetadataPeerAttempt::HandshakeOrProtoFailed(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

/// Cancel-safe BitTorrent peer-wire frame reader backed by a persistent `BytesMut` buffer.
/// Uses O(1) `split_to` head advances (avoiding quadratic `Vec::drain` `memmove` DoS under
/// `KeepAlive` floods) and preserves all partially read bytes across `tokio::time::timeout`.
async fn read_peer_message_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut bytes::BytesMut,
) -> Result<PeerMessage> {
    use tokio::io::AsyncReadExt as _;

    loop {
        if buf.len() >= 4 {
            let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if len > crate::peer_wire::MAX_PEER_MESSAGE_LEN {
                return Err(BtError::Protocol(format!(
                    "peer message length {len} exceeds maximum {}",
                    crate::peer_wire::MAX_PEER_MESSAGE_LEN
                )));
            }
            let total = 4usize
                .checked_add(len)
                .ok_or_else(|| BtError::Protocol("peer message length overflow".into()))?;
            if buf.len() >= total {
                let frame = buf.split_to(total);
                let mut cursor = std::io::Cursor::new(frame.as_ref());
                return read_message(&mut cursor).await;
            }
        }
        let n = stream.read_buf(buf).await?;
        if n == 0 {
            return Err(BtError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed connection during ut_metadata",
            )));
        }
    }
}

async fn fetch_metadata_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    wire_hash: [u8; 20],
    peer_id: [u8; 20],
    listen_port: u16,
    idle_timeout: Duration,
    overall_deadline: Instant,
) -> Result<Vec<u8>> {
    const MAX_METADATA_IN_FLIGHT: usize = 16;
    const CLIENT_METADATA_REQS_PER_SEC: usize = 128;
    const METADATA_PIECE_RETRY_AGE: Duration = Duration::from_secs(2);
    const MAX_METADATA_PIECE_RETRIES: u8 = 2;
    const MAX_NON_PROGRESS_MESSAGES: usize = 64;

    let step_timeout = |last_progress: Instant| -> Duration {
        let since_progress = last_progress.elapsed();
        let idle_rem = idle_timeout.saturating_sub(since_progress);
        let overall_rem = overall_deadline.saturating_duration_since(Instant::now());
        idle_rem.min(overall_rem)
    };

    let mut last_progress = Instant::now();
    let hs = Handshake::new(wire_hash, peer_id, true);
    let rem = step_timeout(last_progress);
    if rem.is_zero() {
        return Err(BtError::Protocol("metadata handshake write timeout".into()));
    }
    tokio::time::timeout(rem, write_handshake(&mut stream, &hs))
        .await
        .map_err(|_| BtError::Protocol("metadata handshake write timeout".into()))??;
    let rem = step_timeout(last_progress);
    if rem.is_zero() {
        return Err(BtError::Protocol("metadata handshake timeout".into()));
    }
    let remote = tokio::time::timeout(rem, read_handshake(&mut stream))
        .await
        .map_err(|_| BtError::Protocol("metadata handshake timeout".into()))??;
    if remote.info_hash != wire_hash || !remote.supports_extensions() {
        return Err(BtError::Protocol("peer does not support BEP-10".into()));
    }
    let rem = step_timeout(last_progress);
    if rem.is_zero() {
        return Err(BtError::Protocol("ut_metadata timed out".into()));
    }
    tokio::time::timeout(
        rem,
        write_message(
            &mut stream,
            &PeerMessage::Extended {
                ext_id: EXT_ID_HANDSHAKE,
                payload: encode_ext_handshake(None, listen_port),
            },
        ),
    )
    .await
    .map_err(|_| BtError::Protocol("metadata ext handshake write timeout".into()))??;

    let mut pieces: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut expected_total_size: Option<usize> = None;
    let mut remote_ut_metadata_id: Option<u8> = None;
    let mut received_ext_handshake = false;
    let mut next_piece_to_req: usize = 0;
    let mut total_pieces: usize = 0;
    let mut in_flight: BTreeMap<usize, (Instant, u8)> = BTreeMap::new();
    let mut req_window_start = Instant::now();
    let mut req_window_sent: usize = 0;
    let mut non_progress_msgs: usize = 0;
    // Persistent O(1)-split framing buffer so `tokio::time::timeout(METADATA_PIECE_RETRY_AGE, ...)`
    // cancelling mid-frame can never drop partially read prefix/payload bytes or incur quadratic
    // `memmove` work under `KeepAlive` floods.
    let mut read_buf = bytes::BytesMut::with_capacity(4096);

    while Instant::now() < overall_deadline {
        // Refill pipelined metadata requests (including retries of timed-out pieces) while staying
        // strictly under the peer's per-second metadata request cap.
        if let Some(mid) = remote_ut_metadata_id {
            let mut to_send: Vec<(usize, u8)> = Vec::new();
            let now = Instant::now();
            for (&p, &(sent_at, retries)) in &in_flight {
                if now.saturating_duration_since(sent_at) >= METADATA_PIECE_RETRY_AGE {
                    if retries >= MAX_METADATA_PIECE_RETRIES {
                        return Err(BtError::Protocol(format!(
                            "ut_metadata piece {p} timed out after retries"
                        )));
                    }
                    to_send.push((p, retries + 1));
                }
            }
            while in_flight.len() + to_send.len() < MAX_METADATA_IN_FLIGHT
                && next_piece_to_req < total_pieces
            {
                let p = next_piece_to_req;
                next_piece_to_req += 1;
                if !pieces.contains_key(&p) && !in_flight.contains_key(&p) {
                    to_send.push((p, 0));
                }
            }
            for (p, retry_count) in to_send {
                if req_window_start.elapsed() >= Duration::from_secs(1) {
                    req_window_start = Instant::now();
                    req_window_sent = 0;
                }
                if req_window_sent >= CLIENT_METADATA_REQS_PER_SEC {
                    let wait = Duration::from_secs(1)
                        .saturating_sub(req_window_start.elapsed())
                        .min(overall_deadline.saturating_duration_since(Instant::now()));
                    if wait.is_zero() {
                        break;
                    }
                    tokio::time::sleep(wait).await;
                    req_window_start = Instant::now();
                    req_window_sent = 0;
                }
                let write_rem = step_timeout(last_progress);
                if write_rem.is_zero() {
                    return Err(BtError::Protocol("ut_metadata timed out".into()));
                }
                tokio::time::timeout(
                    write_rem,
                    write_message(
                        &mut stream,
                        &PeerMessage::Extended {
                            ext_id: mid,
                            payload: MetadataMessage::Request { piece: p }.encode(),
                        },
                    ),
                )
                .await
                .map_err(|_| BtError::Protocol("ut_metadata write timeout".into()))??;
                req_window_sent += 1;
                in_flight.insert(p, (Instant::now(), retry_count));
            }
        }

        let mut read_rem = step_timeout(last_progress);
        if read_rem.is_zero() {
            return Err(BtError::Protocol("ut_metadata timed out".into()));
        }
        if !in_flight.is_empty() {
            read_rem = read_rem.min(METADATA_PIECE_RETRY_AGE);
        }
        let msg = match tokio::time::timeout(
            read_rem,
            read_peer_message_buffered(&mut stream, &mut read_buf),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                if step_timeout(last_progress).is_zero() {
                    return Err(BtError::Protocol("metadata read timeout".into()));
                }
                continue;
            }
        };
        let mut made_progress = false;
        if let PeerMessage::Extended { ext_id, payload } = msg {
            if ext_id == EXT_ID_HANDSHAKE {
                if received_ext_handshake {
                    return Err(BtError::Protocol(
                        "peer sent duplicate BEP-10 extension handshake".into(),
                    ));
                }
                received_ext_handshake = true;
                let eh = parse_ext_handshake(&payload)?;
                let (Some(mid), Some(total)) = (eh.ut_metadata, eh.metadata_size) else {
                    return Err(BtError::Protocol(
                        "peer does not advertise ut_metadata or metadata_size".into(),
                    ));
                };
                if total == 0 || total > MAX_METADATA_SIZE {
                    return Err(BtError::Protocol(
                        "peer advertised invalid ut_metadata size".into(),
                    ));
                }
                expected_total_size = Some(total);
                remote_ut_metadata_id = Some(mid);
                total_pieces = total.div_ceil(METADATA_PIECE_SIZE);
                last_progress = Instant::now();
                made_progress = true;
            } else if ext_id == LOCAL_EXT_UT_METADATA {
                match MetadataMessage::decode(&payload)? {
                    MetadataMessage::Reject { piece } => {
                        return Err(BtError::Protocol(format!(
                            "peer rejected ut_metadata piece {piece}"
                        )));
                    }
                    MetadataMessage::Data {
                        piece,
                        total_size,
                        data,
                    } => {
                        let Some(exp) = expected_total_size else {
                            return Err(BtError::Protocol(
                                "unsolicited ut_metadata Data before extension handshake".into(),
                            ));
                        };
                        if total_size == 0 || total_size > MAX_METADATA_SIZE || total_size != exp {
                            return Err(BtError::Protocol(
                                "ut_metadata total_size mismatch with handshake".into(),
                            ));
                        }
                        let num_pieces = total_size.div_ceil(METADATA_PIECE_SIZE);
                        if piece >= num_pieces {
                            return Err(BtError::Protocol(
                                "ut_metadata piece index out of bounds".into(),
                            ));
                        }
                        let expected_chunk_len = if piece + 1 == num_pieces {
                            let rem = total_size % METADATA_PIECE_SIZE;
                            if rem == 0 {
                                METADATA_PIECE_SIZE
                            } else {
                                rem
                            }
                        } else {
                            METADATA_PIECE_SIZE
                        };
                        if data.len() != expected_chunk_len {
                            return Err(BtError::Protocol(format!(
                                "ut_metadata chunk length {} != expected {expected_chunk_len}",
                                data.len()
                            )));
                        }
                        in_flight.remove(&piece);
                        if pieces.insert(piece, data).is_none() {
                            last_progress = Instant::now();
                            made_progress = true;
                        }
                        if pieces.len() == num_pieces {
                            let mut full = Vec::with_capacity(total_size);
                            for p in 0..num_pieces {
                                if let Some(chunk) = pieces.get(&p) {
                                    full.extend_from_slice(chunk);
                                }
                            }
                            if full.len() == total_size {
                                return Ok(full);
                            }
                        }
                    }
                    MetadataMessage::Request { .. } => {}
                }
            }
        }
        if made_progress {
            non_progress_msgs = 0;
        } else {
            non_progress_msgs = non_progress_msgs.saturating_add(1);
            if non_progress_msgs >= MAX_NON_PROGRESS_MESSAGES {
                return Err(BtError::Protocol(
                    "peer flooded non-progress messages during ut_metadata".into(),
                ));
            }
        }
    }
    Err(BtError::Protocol("ut_metadata timed out".into()))
}

#[allow(clippy::too_many_arguments)]
async fn fetch_piece_layers_from_peer(
    addr: SocketAddr,
    wire_hashes: &[[u8; 20]],
    peer_id: [u8; 20],
    utp: &UtpSocket,
    node_tls: &std::sync::RwLock<PeerTlsMaterial>,
    peer_encryption: PeerEncryptionMode,
    allowed_peer_pubkeys: &HashSet<[u8; 32]>,
    meta: &mut TorrentMeta,
    timeout: Duration,
) -> Result<()> {
    let blocks_per_piece = (meta.piece_length / BLOCK_SIZE as u64) as u32;
    let piece_layer_level = blocks_per_piece.trailing_zeros();

    let deadline = Instant::now() + timeout;
    let require_tls =
        peer_encryption == PeerEncryptionMode::Require || !allowed_peer_pubkeys.is_empty();
    let mut tcp_unreachable = false;

    for (idx, &wire_hash) in wire_hashes.iter().enumerate() {
        // Deduplicate by `pieces_root` so identical files sharing a BEP-52 Merkle root are never
        // enqueued twice in the same `pending` batch (which would drop half the requests).
        let mut seen_roots = HashSet::new();
        let needed: Vec<([u8; 32], u32)> = meta
            .files
            .iter()
            .filter(|f| f.length > meta.piece_length)
            .filter_map(|f| {
                let root = f.pieces_root?;
                if meta.piece_layers.contains_key(&root) || !seen_roots.insert(root) {
                    None
                } else {
                    Some((root, f.piece_count))
                }
            })
            .collect();
        if needed.is_empty() {
            return Ok(());
        }
        let remain_total = deadline.saturating_duration_since(Instant::now());
        if remain_total.is_zero() {
            return Ok(());
        }
        // Give each hybrid wire hash a bounded initial probe budget so a silent v1 handshake stall
        // on a v2-only peer never starves `v2_trunc`, while allowing a responsive hash to stream
        // verified piece layers until the full `deadline` (critical for 50-200 shard models).
        let hashes_left = (wire_hashes.len() - idx) as u32;
        let probe_budget = if hashes_left > 1 {
            (remain_total / hashes_left)
                .clamp(Duration::from_millis(750), Duration::from_secs(4))
                .min(remain_total)
        } else {
            remain_total
        };
        let probe_deadline = Instant::now() + probe_budget;
        let tcp_connect_timeout = (probe_budget / 2)
            .max(Duration::from_millis(500))
            .min(probe_budget);
        let mut skip_plaintext_tcp = tcp_unreachable;
        if !tcp_unreachable && (require_tls || peer_encryption == PeerEncryptionMode::Prefer) {
            match connect_tcp_pq_tls_with_material(
                addr,
                tcp_connect_timeout,
                node_tls,
                allowed_peer_pubkeys,
            )
            .await
            {
                Ok(mut stream) => {
                    if Instant::now() >= probe_deadline {
                        continue;
                    }
                    let _ = fetch_layers_on_stream(
                        &mut stream,
                        wire_hash,
                        peer_id,
                        meta,
                        &needed,
                        piece_layer_level,
                        probe_deadline,
                        deadline,
                    )
                    .await;
                    continue;
                }
                Err(e) if require_tls => return Err(e.into_bt_error()),
                Err(PqTlsConnectError::TcpConnect(_)) => {
                    // Remember TCP connect failure across hybrid hashes for the same `addr`,
                    // falling through to uTP so NAT-traversed / uTP-only peers work cleanly.
                    tcp_unreachable = true;
                    skip_plaintext_tcp = true;
                }
                Err(PqTlsConnectError::TlsHandshake(_)) => {}
            }
        }
        if !skip_plaintext_tcp {
            match tokio::time::timeout(tcp_connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(mut stream)) => {
                    if Instant::now() >= probe_deadline {
                        continue;
                    }
                    let _ = fetch_layers_on_stream(
                        &mut stream,
                        wire_hash,
                        peer_id,
                        meta,
                        &needed,
                        piece_layer_level,
                        probe_deadline,
                        deadline,
                    )
                    .await;
                    continue;
                }
                _ => {
                    tcp_unreachable = true;
                }
            }
        }
        {
            let remain = probe_deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                continue;
            }
            let mut stream = utp.connect(addr, remain).await?;
            if Instant::now() >= probe_deadline {
                continue;
            }
            let _ = fetch_layers_on_stream(
                &mut stream,
                wire_hash,
                peer_id,
                meta,
                &needed,
                piece_layer_level,
                probe_deadline,
                deadline,
            )
            .await;
        }
    }
    Ok(())
}

/// Split a BEP-52 piece layer of `pcount` hashes into aligned `<= 512`-hash `HashRequest` chunks.
/// Each tuple is `(start_index, request_length, expected_real_hashes)`.
fn plan_piece_layer_chunks(pcount: u32) -> Vec<(u32, u32, usize)> {
    if pcount == 0 || pcount > crate::pack::MAX_TORRENT_PIECES {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut offset = 0u32;
    while offset < pcount {
        let remain = pcount - offset;
        let req_len = if remain >= MAX_BEP52_HASH_CHUNK {
            MAX_BEP52_HASH_CHUNK
        } else {
            remain.next_power_of_two().clamp(2, MAX_BEP52_HASH_CHUNK)
        };
        let expected_real = remain.min(req_len) as usize;
        chunks.push((offset, req_len, expected_real));
        offset = offset.saturating_add(expected_real as u32);
    }
    chunks
}

#[allow(clippy::too_many_arguments)]
async fn fetch_layers_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire_hash: [u8; 20],
    peer_id: [u8; 20],
    meta: &mut TorrentMeta,
    needed: &[([u8; 32], u32)],
    piece_layer_level: u32,
    first_progress_deadline: Instant,
    full_deadline: Instant,
) -> Result<()> {
    let full_deadline = full_deadline.max(first_progress_deadline);
    let hs = Handshake::new(wire_hash, peer_id, true);
    let hs_write_rem = first_progress_deadline.saturating_duration_since(Instant::now());
    if hs_write_rem.is_zero() {
        return Err(BtError::Protocol(
            "hash_request handshake write timeout".into(),
        ));
    }
    tokio::time::timeout(hs_write_rem, write_handshake(stream, &hs))
        .await
        .map_err(|_| BtError::Protocol("hash_request handshake write timeout".into()))??;
    let remain = first_progress_deadline.saturating_duration_since(Instant::now());
    if remain.is_zero() {
        return Err(BtError::Protocol("hash_request handshake timeout".into()));
    }
    let remote = tokio::time::timeout(remain, read_handshake(stream))
        .await
        .map_err(|_| BtError::Protocol("hash_request handshake timeout".into()))??;
    if remote.info_hash != wire_hash || !remote.supports_v2() {
        return Ok(());
    }

    let mut target_counts: HashMap<[u8; 32], usize> = HashMap::new();
    let mut chunk_queue: Vec<([u8; 32], u32, u32, usize)> = Vec::new();
    let mut seen_roots = HashSet::new();
    for &(root, pcount) in needed {
        if !seen_roots.insert(root) {
            continue;
        }
        let plan = plan_piece_layer_chunks(pcount);
        if plan.is_empty() {
            continue;
        }
        target_counts.insert(root, pcount as usize);
        for (index, req_len, expected_real) in plan {
            chunk_queue.push((root, index, req_len, expected_real));
        }
    }
    if chunk_queue.is_empty() {
        return Ok(());
    }

    let mut collected: HashMap<[u8; 32], BTreeMap<u32, Vec<[u8; 32]>>> = HashMap::new();
    let mut rejected_retry: Vec<([u8; 32], u32, u32, usize)> = Vec::new();
    let mut stream_err = false;
    let mut made_progress = false;
    let mut window_start = Instant::now();
    let mut window_sent: u32 = 0;
    // Stay politely below remote peers' per-second piece-layer HashRequest rate limit so
    // >32-shard models (e.g., 37-191 safetensors shards) never trip peer HashReject/drop.
    const CLIENT_LAYER_REQS_PER_SEC: u32 = 64;

    for pass in 0..2 {
        let cur_deadline = if made_progress {
            full_deadline
        } else {
            first_progress_deadline
        };
        let queue: Vec<([u8; 32], u32, u32, usize)> = if pass == 0 {
            std::mem::take(&mut chunk_queue)
        } else {
            if rejected_retry.is_empty() || stream_err || Instant::now() >= cur_deadline {
                break;
            }
            let backoff = Duration::from_millis(1050)
                .min(cur_deadline.saturating_duration_since(Instant::now()));
            if !backoff.is_zero() {
                tokio::time::sleep(backoff).await;
            }
            window_start = Instant::now();
            window_sent = 0;
            std::mem::take(&mut rejected_retry)
        };

        for batch in queue.chunks(16) {
            let cur_deadline = if made_progress {
                full_deadline
            } else {
                first_progress_deadline
            };
            if Instant::now() >= cur_deadline || stream_err {
                break;
            }
            if window_start.elapsed() >= Duration::from_secs(1) {
                window_start = Instant::now();
                window_sent = 0;
            }
            if window_sent.saturating_add(batch.len() as u32) > CLIENT_LAYER_REQS_PER_SEC {
                let wait_next = Duration::from_secs(1)
                    .saturating_sub(window_start.elapsed())
                    .min(cur_deadline.saturating_duration_since(Instant::now()));
                if !wait_next.is_zero() {
                    tokio::time::sleep(wait_next).await;
                }
                if Instant::now() >= cur_deadline {
                    break;
                }
                window_start = Instant::now();
                window_sent = 0;
            }
            let mut pending: HashMap<([u8; 32], u32), (u32, usize)> =
                HashMap::with_capacity(batch.len());
            for &(root, index, req_len, expected_real) in batch {
                let write_rem = cur_deadline.saturating_duration_since(Instant::now());
                if write_rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(
                    write_rem,
                    write_message(
                        stream,
                        &PeerMessage::HashRequest {
                            pieces_root: root,
                            base_layer: piece_layer_level,
                            index,
                            length: req_len,
                            proof_layers: 0,
                        },
                    ),
                )
                .await
                {
                    Ok(Ok(())) => {
                        window_sent = window_sent.saturating_add(1);
                        pending.insert((root, index), (req_len, expected_real));
                    }
                    _ => {
                        stream_err = true;
                        break;
                    }
                }
            }
            if stream_err {
                break;
            }
            // Standard lazy-bitfield peers (e.g. libtorrent) commonly emit a burst of `Have` /
            // `Bitfield` / `Extended` state frames immediately after handshake before answering
            // `HashRequest`; give benign control frames a generous bounded budget while still
            // failing fast on unexpected or unmatched messages.
            const MAX_LAYER_CONTROL_MESSAGES: usize = 4_096;
            const MAX_LAYER_UNEXPECTED_MESSAGES: usize = 64;
            let mut control_msgs: usize = 0;
            let mut unexpected_msgs: usize = 0;
            while !pending.is_empty() {
                let active_deadline = if made_progress {
                    full_deadline
                } else {
                    first_progress_deadline
                };
                if Instant::now() >= active_deadline {
                    break;
                }
                let wait = active_deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(4));
                let msg = match tokio::time::timeout(wait, read_message(stream)).await {
                    Ok(Ok(m)) => m,
                    _ => {
                        stream_err = true;
                        break;
                    }
                };
                match msg {
                    PeerMessage::Hashes {
                        pieces_root,
                        base_layer,
                        index,
                        hashes,
                        ..
                    } if base_layer == piece_layer_level => {
                        if let Some((req_len, expected_real)) =
                            pending.remove(&(pieces_root, index))
                        {
                            control_msgs = 0;
                            unexpected_msgs = 0;
                            if hashes.len() % 32 == 0 {
                                let parsed: Vec<[u8; 32]> = hashes.as_chunks::<32>().0.to_vec();
                                if parsed.len() >= expected_real && parsed.len() <= req_len as usize
                                {
                                    made_progress = true;
                                    collected
                                        .entry(pieces_root)
                                        .or_default()
                                        .insert(index, parsed[..expected_real].to_vec());
                                }
                            }
                        } else {
                            unexpected_msgs += 1;
                            if unexpected_msgs >= MAX_LAYER_UNEXPECTED_MESSAGES {
                                stream_err = true;
                                break;
                            }
                        }
                    }
                    PeerMessage::HashReject {
                        pieces_root,
                        base_layer,
                        index,
                        ..
                    } if base_layer == piece_layer_level => {
                        if let Some((req_len, expected_real)) =
                            pending.remove(&(pieces_root, index))
                        {
                            control_msgs = 0;
                            unexpected_msgs = 0;
                            if pass == 0 {
                                rejected_retry.push((pieces_root, index, req_len, expected_real));
                            }
                        } else {
                            unexpected_msgs += 1;
                            if unexpected_msgs >= MAX_LAYER_UNEXPECTED_MESSAGES {
                                stream_err = true;
                                break;
                            }
                        }
                    }
                    PeerMessage::KeepAlive
                    | PeerMessage::Choke
                    | PeerMessage::Unchoke
                    | PeerMessage::Interested
                    | PeerMessage::NotInterested
                    | PeerMessage::Have(_)
                    | PeerMessage::Bitfield(_)
                    | PeerMessage::Port(_)
                    | PeerMessage::Extended { .. } => {
                        control_msgs += 1;
                        if control_msgs >= MAX_LAYER_CONTROL_MESSAGES {
                            stream_err = true;
                            break;
                        }
                    }
                    _ => {
                        unexpected_msgs += 1;
                        if unexpected_msgs >= MAX_LAYER_UNEXPECTED_MESSAGES {
                            stream_err = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    for (root, expected_total) in target_counts {
        if let Some(parts) = collected.remove(&root) {
            let mut full = Vec::with_capacity(expected_total);
            let mut expected_offset = 0u32;
            let mut contiguous = true;
            for (idx, chunk) in parts {
                if idx != expected_offset {
                    contiguous = false;
                    break;
                }
                expected_offset = expected_offset.saturating_add(chunk.len() as u32);
                full.extend_from_slice(&chunk);
            }
            if contiguous
                && full.len() == expected_total
                && crate::merkle::verify_piece_layer(&root, &full, meta.piece_length)
            {
                meta.piece_layers.insert(root, full);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{pack_path, PackOptions};
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    #[tokio::test]
    async fn tcp_and_utp_peers_transfer_verified_model_and_fetch_magnet_metadata() {
        let src_dir = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..96 * 1024).map(|i| (i % 233) as u8).collect();
        std::fs::write(src_dir.path().join("config.json"), b"{\"model\":\"tiny\"}").unwrap();
        std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();

        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        // 1. Start Seeder node
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _seeder_swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // 2. TCP Leecher pulls directly from Seeder + verifies magnet BEP-9 ut_metadata!
        let tcp_dst = tempfile::tempdir().unwrap();
        let tcp_leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let magnet = MagnetLink::parse(&packed.magnet_uri).unwrap();
        let fetched_meta = tcp_leecher
            .fetch_magnet_metadata(&magnet, &[seeder.tcp_addr()], Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(fetched_meta.infohash_v2, packed.meta.infohash_v2);
        assert!(!fetched_meta.piece_layers.is_empty());

        let tcp_swarm = tcp_leecher
            .add_torrent(
                packed.meta.clone(),
                tcp_dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    prefer_utp: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        tcp_swarm.add_peers([seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(8), tcp_swarm.wait_complete())
            .await
            .expect("TCP peer download timed out");
        assert_eq!(
            std::fs::read(tcp_dst.path().join("model.gguf")).unwrap(),
            weights
        );

        // 3. uTP (BEP-29) Leecher pulls directly from Seeder over UDP uTP!
        let utp_dst = tempfile::tempdir().unwrap();
        let utp_leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let utp_swarm = utp_leecher
            .add_torrent(
                packed.meta.clone(),
                utp_dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    prefer_utp: true,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        utp_swarm.add_peers([seeder.udp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(10), utp_swarm.wait_complete())
            .await
            .expect("uTP peer download timed out");
        assert_eq!(
            std::fs::read(utp_dst.path().join("model.gguf")).unwrap(),
            weights
        );

        seeder.shutdown().await;
        tcp_leecher.shutdown().await;
        utp_leecher.shutdown().await;
    }

    #[tokio::test]
    async fn zero_seeder_webseed_hydration_completes_and_verifies() {
        let server = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..70 * 1024).map(|i| (i % 173) as u8).collect();
        std::fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: vec![format!("{}/blobs/", server.uri())],
                ..PackOptions::default()
            },
        )
        .unwrap();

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

        let dst = tempfile::tempdir().unwrap();
        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = node
            .add_torrent(
                packed.meta.clone(),
                dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: true,
                    allow_insecure_loopback_webseed: true,
                    webseed_grace: Duration::from_millis(20),
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(8), swarm.wait_complete())
            .await
            .expect("WebSeed download timed out");
        assert_eq!(
            std::fs::read(dst.path().join("model.gguf")).unwrap(),
            weights
        );
        node.shutdown().await;
    }

    #[test]
    fn a_due_empty_pick_wakes_only_for_a_pick_that_will_run() {
        let at = Instant::now();
        assert!(EMPTY_PICK_MIN_GAP < EMPTY_PICK_RECHECK);
        assert_eq!(empty_pick_due(at, true), at + EMPTY_PICK_MIN_GAP);
        assert_eq!(empty_pick_due(at, false), at + EMPTY_PICK_RECHECK);
        // The timer is armed only when the pipeline has room whatever waits to be read, so the
        // pick it wakes for always runs (and resets the throttle): no wake can spin.
        for cap in 0..=2 * MAX_IN_FLIGHT_BLOCKS_PER_PEER {
            for in_flight in 0..=cap + 1 {
                if pick_pipeline_has_room(in_flight, cap, false) {
                    assert!(pick_pipeline_has_room(in_flight, cap, true));
                    assert!(in_flight < cap, "{in_flight} of {cap}");
                }
            }
        }
        // A full pipeline never picks; past half full it waits for the inbox to drain.
        let cap = INITIAL_IN_FLIGHT_BLOCKS_PER_PEER;
        assert!(!pick_pipeline_has_room(cap, cap, true));
        assert!(pick_pipeline_has_room(cap / 2, cap, false));
        assert!(!pick_pipeline_has_room(cap / 2 + 1, cap, false));
        assert!(pick_pipeline_has_room(cap / 2 + 1, cap, true));
        assert!(!pick_pipeline_has_room(0, 0, true), "no cap, no pick");
    }
    #[test]
    fn webseed_runs_fit_the_download_limit_and_shrink_after_failures() {
        const MIB: u64 = 1024 * 1024;
        // No limit: the full run.
        assert_eq!(webseed_run_budget(0, 4, 0), 4 * MIB);
        // 100 KB/s shared by 4 workers: what each gets in 30 s, so a run never nears the 120 s
        // request timeout (4 x 4 MiB at that rate would take 168 s, and every request would fail).
        assert_eq!(webseed_run_budget(100_000, 4, 0), 750_000);
        // A generous limit leaves the full run.
        assert_eq!(webseed_run_budget(100 * MIB, 4, 0), 4 * MIB);
        // A slow link with no limit: halved per failure in a row, down to single pieces.
        assert_eq!(webseed_run_budget(0, 4, 1), 2 * MIB);
        assert_eq!(webseed_run_budget(0, 4, 3), MIB / 2);
        assert!(webseed_run_budget(0, 4, 16) < 256 * 1024);
        assert_eq!(webseed_run_budget(0, 4, 400), webseed_run_budget(0, 4, 16));
    }

    #[tokio::test]
    async fn webseed_fetches_runs_of_small_pieces_and_a_bad_piece_costs_only_itself() {
        let server = MockServer::start().await;
        let src = tempfile::tempdir().unwrap();
        // 1 MiB in 32 KiB pieces: one piece per request would take 32 requests, and a free
        // WebSeed allows one a second.
        let weights: Vec<u8> = (0..1024 * 1024).map(|i| (i % 173) as u8).collect();
        std::fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: vec![format!("{}/blobs/", server.uri())],
                ..PackOptions::default()
            },
        )
        .unwrap();

        let served = weights.clone();
        let corrupted = Arc::new(AtomicBool::new(false));
        let corrupt_once = Arc::clone(&corrupted);
        Mock::given(method("GET"))
            .and(path("/blobs/model.gguf"))
            .and(header_exists("range"))
            .respond_with(move |req: &Request| {
                let hdr = req.headers.get("range").unwrap().to_str().unwrap();
                let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let start: usize = s.parse().unwrap();
                let end: usize = e.parse().unwrap();
                let mut body = served[start..=end].to_vec();
                // The first response covering piece 5 has one of its bytes flipped.
                let in_piece_5 = 5 * 32 * 1024 + 100;
                if (start..=end).contains(&in_piece_5) && !corrupt_once.swap(true, Ordering::SeqCst)
                {
                    body[in_piece_5 - start] ^= 0xff;
                }
                ResponseTemplate::new(206).set_body_bytes(body)
            })
            .mount(&server)
            .await;

        let dst = tempfile::tempdir().unwrap();
        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = node
            .add_torrent(
                packed.meta.clone(),
                dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: true,
                    allow_insecure_loopback_webseed: true,
                    webseed_grace: Duration::from_millis(20),
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), swarm.wait_complete())
            .await
            .expect("WebSeed download timed out");
        assert_eq!(
            std::fs::read(dst.path().join("model.gguf")).unwrap(),
            weights
        );
        assert!(corrupted.load(Ordering::SeqCst));
        // One run for everything, then piece 5 again: not one request per piece.
        let requests = server.received_requests().await.unwrap().len();
        assert!(requests <= 4, "{requests} WebSeed requests for 32 pieces");
        node.shutdown().await;
    }

    #[tokio::test]
    async fn bep52_mid_piece_tampered_16kib_block_is_rejected_immediately() {
        let src = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..64 * 1024).map(|i| (i % 199) as u8).collect();
        std::fs::write(src.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        // Spawn a malicious peer that completes handshake + bitfield, serves honest BEP-52
        // block hashes via HashRequest, then serves a TAMPERED first 16 KiB block.
        let mal_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mal_addr = mal_listener.local_addr().unwrap();
        let meta_for_mal = packed.meta.clone();
        let weights_for_mal = weights.clone();
        let mal_disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mal_disc_flag = mal_disconnected.clone();
        let mal_task = tokio::spawn(async move {
            let (mut stream, _) = mal_listener.accept().await.unwrap();
            let hs = read_handshake(&mut stream).await.unwrap();
            let our_hs = Handshake::new(hs.info_hash, *b"-ML0001-000000000000", true);
            write_handshake(&mut stream, &our_hs).await.unwrap();
            // Claim all pieces via bitfield (2 pieces -> 0b1100_0000)
            write_message(&mut stream, &PeerMessage::Bitfield(vec![0b1100_0000]))
                .await
                .unwrap();
            write_message(&mut stream, &PeerMessage::Unchoke)
                .await
                .unwrap();
            while let Ok(msg) = read_message(&mut stream).await {
                match msg {
                    PeerMessage::HashRequest {
                        pieces_root,
                        base_layer,
                        index,
                        length,
                        proof_layers,
                    } => {
                        let tf = &meta_for_mal.files[0];
                        let leaf_hashes: Vec<[u8; 32]> = weights_for_mal
                            .chunks(BLOCK_SIZE)
                            .map(crate::merkle::sha256_bytes)
                            .collect();
                        let start = index as usize;
                        let end = (start + length as usize).min(leaf_hashes.len());
                        let mut hashes = Vec::with_capacity((end - start) * 32);
                        for h in &leaf_hashes[start..end] {
                            hashes.extend_from_slice(h);
                        }
                        if tf.pieces_root == Some(pieces_root) {
                            let _ = write_message(
                                &mut stream,
                                &PeerMessage::Hashes {
                                    pieces_root,
                                    base_layer,
                                    index,
                                    length,
                                    proof_layers,
                                    hashes,
                                },
                            )
                            .await;
                        }
                    }
                    PeerMessage::Request {
                        index,
                        begin,
                        length,
                    } => {
                        // Send corrupted 16 KiB block immediately
                        let bad = vec![0xAAu8; length as usize];
                        let _ = write_message(
                            &mut stream,
                            &PeerMessage::Piece {
                                index,
                                begin,
                                block: bad,
                            },
                        )
                        .await;
                    }
                    _ => {}
                }
            }
            mal_disc_flag.store(true, Ordering::SeqCst);
        });

        // Also start an honest seeder so the leecher finishes cleanly after dropping the bad peer
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _seeder_swarm = seeder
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

        let dst = tempfile::tempdir().unwrap();
        let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = leecher
            .add_torrent(
                packed.meta.clone(),
                dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    prefer_utp: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        swarm.add_peers([mal_addr]).await;
        // Wait for malicious peer to be dropped on 16 KiB BEP-52 block verification failure
        let _ = tokio::time::timeout(Duration::from_secs(4), mal_task).await;
        assert!(
            mal_disconnected.load(Ordering::SeqCst),
            "malicious peer should be disconnected immediately on tampered 16 KiB block"
        );

        // Now connect honest seeder and confirm recovery & exact verified download
        swarm.add_peers([seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(6), swarm.wait_complete())
            .await
            .expect("leecher should recover from honest seeder");
        assert_eq!(
            std::fs::read(dst.path().join("model.gguf")).unwrap(),
            weights
        );

        seeder.shutdown().await;
        leecher.shutdown().await;
    }

    #[test]
    fn pex_filter_drops_private_loopback_metadata_and_zero_port_peers() {
        let input: Vec<SocketAddr> = vec![
            "127.0.0.1:6881".parse().unwrap(),
            "10.0.0.5:6881".parse().unwrap(),
            "192.168.1.10:6881".parse().unwrap(),
            "169.254.169.254:80".parse().unwrap(),
            "100.64.0.1:6881".parse().unwrap(),
            "198.51.100.10:0".parse().unwrap(),
            "198.51.100.10:6881".parse().unwrap(),
            "203.0.113.42:51413".parse().unwrap(),
        ];
        let safe = filter_public_pex_peers(input);
        assert_eq!(
            safe,
            vec![
                "198.51.100.10:6881".parse().unwrap(),
                "203.0.113.42:51413".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn picker_caps_in_flight_pieces_and_evicts_abandoned_buffers() {
        // 16 MiB pieces (70B model): 256 MiB / 16 MiB = 16 pieces max in flight
        assert_eq!(PickerState::in_flight_piece_cap(16 * 1024 * 1024), 16);
        // 64 MiB pieces: floor at MIN_IN_FLIGHT_P2P_PIECES = 4
        assert_eq!(PickerState::in_flight_piece_cap(64 * 1024 * 1024), 4);
        // 1 MiB pieces: capped at MAX_IN_FLIGHT_P2P_PIECES = 64
        assert_eq!(
            PickerState::in_flight_piece_cap(1024 * 1024),
            MAX_IN_FLIGHT_P2P_PIECES
        );

        // Abandoned zero-progress partial piece is freed immediately when peer releases its blocks
        let mut picker = PickerState::new(10);
        let mut p0 = PartialPiece::new(32 * 1024);
        p0.requested[0] = Some(Instant::now());
        picker.in_flight_p2p.insert(0, p0);

        let mut p1 = PartialPiece::new(32 * 1024);
        p1.received[0] = true;
        p1.requested[1] = Some(Instant::now());
        picker.in_flight_p2p.insert(1, p1);

        picker.release_peer_blocks([(0, 0), (1, 1)]);
        assert!(
            !picker.in_flight_p2p.contains_key(&0),
            "zero-progress abandoned piece must be evicted on disconnect/choke"
        );
        assert!(
            picker.in_flight_p2p.contains_key(&1),
            "piece with verified progress must be preserved"
        );
    }

    #[test]
    fn per_ip_connection_guard_caps_non_loopback_and_releases_on_drop() {
        let counts = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let pub_ip: IpAddr = "198.51.100.42".parse().unwrap();
        let g1 = IpConnGuard::try_acquire(&counts, pub_ip, 2).expect("1st slot");
        let g2 = IpConnGuard::try_acquire(&counts, pub_ip, 2).expect("2nd slot");
        assert!(
            IpConnGuard::try_acquire(&counts, pub_ip, 2).is_none(),
            "3rd connection from same public IP must be rejected"
        );
        drop(g1);
        let g3 = IpConnGuard::try_acquire(&counts, pub_ip, 2).expect("slot freed after drop");
        drop(g2);
        drop(g3);
        assert!(counts.lock().unwrap().is_empty());

        // Loopback is exempt so local test suites can connect multiple peers on 127.0.0.1
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let _l1 = IpConnGuard::try_acquire(&counts, lo, 1).unwrap();
        let _l2 = IpConnGuard::try_acquire(&counts, lo, 1).unwrap();

        // Multiple addresses inside the same IPv6 /64 share a single per-IP cap
        let v6_a: IpAddr = "2001:db8:feed:1::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:feed:1::2".parse().unwrap();
        let v6_c: IpAddr = "2001:db8:feed:1::3".parse().unwrap();
        let _va = IpConnGuard::try_acquire(&counts, v6_a, 2).expect("1st /64 slot");
        let _vb = IpConnGuard::try_acquire(&counts, v6_b, 2).expect("2nd /64 slot");
        assert!(
            IpConnGuard::try_acquire(&counts, v6_c, 2).is_none(),
            "3rd address in the same IPv6 /64 must be rejected"
        );
    }

    #[test]
    fn piece_leaf_hash_validation_rejects_root_and_internal_node_shortcuts() {
        // 64 KiB piece (4 blocks of 16 KiB) inside a multi-piece file
        let piece_len = 64 * 1024u64;
        let data: Vec<u8> = (0..piece_len as usize).map(|i| (i % 211) as u8).collect();
        let leaves: Vec<[u8; 32]> = data
            .chunks(BLOCK_SIZE)
            .map(crate::merkle::sha256_bytes)
            .collect();
        assert_eq!(leaves.len(), 4);
        let expected_piece_hash = crate::merkle::fold_balanced(&leaves, crate::merkle::ZERO_HASH);

        // Full 4 leaves accepted
        assert!(validate_piece_leaf_hashes(
            &leaves,
            &expected_piece_hash,
            piece_len,
            piece_len,
            false
        ));
        // 1-hash root shortcut MUST be rejected (would poison block 0 and kick honest peers)
        assert!(!validate_piece_leaf_hashes(
            &[expected_piece_hash],
            &expected_piece_hash,
            piece_len,
            piece_len,
            false
        ));
        // 2-hash internal-node shortcut MUST be rejected
        let internal = [
            crate::merkle::hash_pair(&leaves[0], &leaves[1]),
            crate::merkle::hash_pair(&leaves[2], &leaves[3]),
        ];
        assert!(!validate_piece_leaf_hashes(
            &internal,
            &expected_piece_hash,
            piece_len,
            piece_len,
            false
        ));

        // Single-piece 48 KiB file (3 blocks) inside 64 KiB piece_length: accepts 3 or 4 leaves, rejects 1 or 2
        let small = &data[..48 * 1024];
        let small_leaves: Vec<[u8; 32]> = small
            .chunks(BLOCK_SIZE)
            .map(crate::merkle::sha256_bytes)
            .collect();
        let small_root = crate::merkle::fold_balanced(&small_leaves, crate::merkle::ZERO_HASH);
        assert!(validate_piece_leaf_hashes(
            &small_leaves,
            &small_root,
            small.len() as u64,
            piece_len,
            true
        ));
        assert!(!validate_piece_leaf_hashes(
            &[small_root],
            &small_root,
            small.len() as u64,
            piece_len,
            true
        ));
    }

    #[tokio::test]
    async fn malicious_peer_wrong_length_piece_block_is_disconnected_and_recovered() {
        let src_dir = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..64 * 1024).map(|i| (i % 181) as u8).collect();
        std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let mal_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mal_addr = mal_listener.local_addr().unwrap();
        let mal_dropped = Arc::new(AtomicBool::new(false));
        let mal_dropped_flag = mal_dropped.clone();
        let mal_task = tokio::spawn(async move {
            let (mut stream, _) = mal_listener.accept().await.unwrap();
            let hs = read_handshake(&mut stream).await.unwrap();
            write_handshake(
                &mut stream,
                &Handshake::new(hs.info_hash, *b"-ML0002-000000000000", false),
            )
            .await
            .unwrap();
            write_message(&mut stream, &PeerMessage::Bitfield(vec![0b1100_0000]))
                .await
                .unwrap();
            write_message(&mut stream, &PeerMessage::Unchoke)
                .await
                .unwrap();
            while let Ok(msg) = read_message(&mut stream).await {
                if let PeerMessage::Request { index, begin, .. } = msg {
                    // Send a 1-byte truncated block to try marking block received with zeroed data
                    let _ = write_message(
                        &mut stream,
                        &PeerMessage::Piece {
                            index,
                            begin,
                            block: vec![0x42],
                        },
                    )
                    .await;
                }
            }
            mal_dropped_flag.store(true, Ordering::SeqCst);
        });

        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _seeder_swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = leecher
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

        swarm.add_peers([mal_addr]).await;
        let _ = tokio::time::timeout(Duration::from_secs(4), mal_task).await;
        assert!(
            mal_dropped.load(Ordering::SeqCst),
            "peer sending truncated 1-byte Piece block must be disconnected immediately"
        );

        swarm.add_peers([seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(6), swarm.wait_complete())
            .await
            .expect("leecher should finish cleanly from honest seeder");
        assert_eq!(
            std::fs::read(dst.path().join("model.gguf")).unwrap(),
            weights
        );
        seeder.shutdown().await;
        leecher.shutdown().await;
    }

    #[test]
    fn outbound_pex_filters_private_and_self_addresses_for_public_peers() {
        let mut known = HashSet::new();
        let pub_a: SocketAddr = "198.51.100.10:6881".parse().unwrap();
        let pub_b: SocketAddr = "203.0.113.20:6881".parse().unwrap();
        let lan: SocketAddr = "192.168.1.42:6881".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:6882".parse().unwrap();
        let cgnat: SocketAddr = "100.64.0.9:6881".parse().unwrap();
        known.insert(pub_a);
        known.insert(pub_b);
        known.insert(lan);
        known.insert(loopback);
        known.insert(cgnat);

        // Public remote peer `pub_a` must only receive other public peers (no LAN/loopback/CGNAT/self).
        let for_public = select_outbound_pex_peers(&known, pub_a);
        assert_eq!(for_public, vec![pub_b]);

        // Loopback remote peer can receive local test peers, but still excludes itself.
        let for_loopback = select_outbound_pex_peers(&known, loopback);
        assert!(for_loopback.contains(&lan));
        assert!(for_loopback.contains(&pub_a));
        assert!(!for_loopback.contains(&loopback));
    }

    #[tokio::test]
    async fn piece_layer_chunk_planner_and_stream_fetch_handle_over_512_pieces() {
        // Planner must never panic on huge/overflow inputs and must stay <= 512 with BEP-52 alignment.
        assert!(plan_piece_layer_chunks(0).is_empty());
        assert!(plan_piece_layer_chunks(u32::MAX).is_empty());
        let plan_700 = plan_piece_layer_chunks(700);
        assert_eq!(plan_700, vec![(0, 512, 512), (512, 256, 188)]);
        for &(idx, len, _) in &plan_700 {
            assert!(len <= 512 && len.is_power_of_two() && idx % len == 0);
        }

        // End-to-end duplex stream test for a 600-piece file (2 chunks: 512 + 88).
        let piece_length = 32 * 1024u64; // 2 blocks per piece -> piece_layer_level = 1
        let piece_hashes: Vec<[u8; 32]> = (0..600u32)
            .map(|i| crate::merkle::sha256_bytes(&i.to_be_bytes()))
            .collect();
        let pad = crate::merkle::subtree_zero_hash((piece_length / BLOCK_SIZE as u64) as usize);
        let root = crate::merkle::fold_balanced(&piece_hashes, pad);
        assert!(crate::merkle::verify_piece_layer(
            &root,
            &piece_hashes,
            piece_length
        ));

        let mut meta = TorrentMeta {
            name: "big-model".into(),
            infohash_v2: Some([0xAAu8; 32]),
            infohash_v1: Some([0xBBu8; 20]),
            piece_length,
            total_bytes: 600 * piece_length,
            stream_bytes: 600 * piece_length,
            files: vec![crate::pack::TorrentFile {
                path: "weights.safetensors".into(),
                length: 600 * piece_length,
                stream_offset: 0,
                first_piece: 0,
                piece_count: 600,
                pieces_root: Some(root),
            }],
            piece_layers: BTreeMap::new(),
            v1_pieces: Vec::new(),
            trackers: Vec::new(),
            webseeds: Vec::new(),
            raw_info: Vec::new(),
            is_private: false,
            is_hybrid: true,
        };

        let wire_hash = meta.wire_infohash();
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let server_hashes = piece_hashes.clone();
        let srv_task = tokio::spawn(async move {
            let hs = read_handshake(&mut server).await.unwrap();
            write_handshake(
                &mut server,
                &Handshake::new(hs.info_hash, *b"-SR0001-000000000000", true),
            )
            .await
            .unwrap();
            let mut seen_chunks = 0usize;
            while let Ok(msg) = read_message(&mut server).await {
                if let PeerMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                } = msg
                {
                    assert!(
                        length <= 512 && length.is_power_of_two() && index % length == 0,
                        "client must send BEP-52 aligned <= 512 chunks"
                    );
                    seen_chunks += 1;
                    let start = index as usize;
                    let end = (start + length as usize).min(server_hashes.len());
                    let mut raw = Vec::with_capacity((end - start) * 32);
                    for h in &server_hashes[start..end] {
                        raw.extend_from_slice(h);
                    }
                    write_message(
                        &mut server,
                        &PeerMessage::Hashes {
                            pieces_root,
                            base_layer,
                            index,
                            length,
                            proof_layers,
                            hashes: raw,
                        },
                    )
                    .await
                    .unwrap();
                    if seen_chunks == 2 {
                        break;
                    }
                }
            }
            seen_chunks
        });

        let dl = Instant::now() + Duration::from_secs(4);
        fetch_layers_on_stream(
            &mut client,
            wire_hash,
            *b"-CL0001-000000000000",
            &mut meta,
            &[(root, 600)],
            1,
            dl,
            dl,
        )
        .await
        .unwrap();
        assert_eq!(srv_task.await.unwrap(), 2);
        assert_eq!(meta.piece_layers.get(&root), Some(&piece_hashes));
    }

    #[tokio::test]
    async fn seeder_rejects_mid_piece_tiny_requests_and_rate_limits_leaf_hash_requests() {
        let src_dir = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..64 * 1024).map(|i| (i % 199) as u8).collect();
        std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let mut stream = TcpStream::connect(seeder.tcp_addr()).await.unwrap();
        write_handshake(
            &mut stream,
            &Handshake::new(packed.meta.wire_infohash(), *b"-AT0001-000000000000", true),
        )
        .await
        .unwrap();
        let _remote_hs = read_handshake(&mut stream).await.unwrap();

        // Drain initial Bitfield / Extended / Unchoke
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_message(&mut stream))
                .await
                .unwrap()
                .unwrap()
            {
                PeerMessage::Unchoke => break,
                _ => continue,
            }
        }

        // 1. Send abusive 1-byte mid-piece request followed by a legitimate 16 KiB request.
        // The seeder MUST ignore the 1-byte mid-piece request and reply with the 16 KiB block.
        write_message(
            &mut stream,
            &PeerMessage::Request {
                index: 0,
                begin: 0,
                length: 1,
            },
        )
        .await
        .unwrap();
        write_message(
            &mut stream,
            &PeerMessage::Request {
                index: 0,
                begin: 0,
                length: BLOCK_SIZE as u32,
            },
        )
        .await
        .unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(2), read_message(&mut stream))
            .await
            .unwrap()
            .unwrap();
        match msg {
            PeerMessage::Piece {
                index,
                begin,
                block,
            } => {
                assert_eq!(index, 0);
                assert_eq!(begin, 0);
                assert_eq!(block.len(), BLOCK_SIZE);
                assert_eq!(block, &weights[..BLOCK_SIZE]);
            }
            other => panic!("expected 16 KiB Piece reply, got {other:?}"),
        }

        // 2. Send `MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC + 2` base_layer=0 HashRequests in 1 second:
        // first `MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC` succeed, trailing 2 get HashReject.
        let root = packed.meta.files[0].pieces_root.unwrap();
        let total_reqs = MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC as usize + 2;
        for _ in 0..total_reqs {
            write_message(
                &mut stream,
                &PeerMessage::HashRequest {
                    pieces_root: root,
                    base_layer: 0,
                    index: 0,
                    length: 2,
                    proof_layers: 0,
                },
            )
            .await
            .unwrap();
        }
        let mut ok_count = 0usize;
        let mut reject_count = 0usize;
        for _ in 0..total_reqs {
            match tokio::time::timeout(Duration::from_secs(2), read_message(&mut stream))
                .await
                .unwrap()
                .unwrap()
            {
                PeerMessage::Hashes { .. } => ok_count += 1,
                PeerMessage::HashReject { .. } => reject_count += 1,
                other => panic!("unexpected message: {other:?}"),
            }
        }
        assert_eq!(ok_count, MAX_LEAF_HASH_REQUESTS_PER_PEER_PER_SEC as usize);
        assert_eq!(reject_count, 2);

        // 3. A burst far past the allowance, as a released client without its own budget sends
        // on a fast link, is dropped but does not cost the connection: blocks are still served.
        for _ in 0..1000 {
            write_message(
                &mut stream,
                &PeerMessage::HashRequest {
                    pieces_root: root,
                    base_layer: 0,
                    index: 0,
                    length: 2,
                    proof_layers: 0,
                },
            )
            .await
            .unwrap();
        }
        write_message(
            &mut stream,
            &PeerMessage::Request {
                index: 0,
                begin: 0,
                length: BLOCK_SIZE as u32,
            },
        )
        .await
        .unwrap();
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_message(&mut stream))
                .await
                .expect("the seeder went quiet")
                .expect("the seeder dropped the connection after a hash request burst")
            {
                PeerMessage::Hashes { .. } | PeerMessage::HashReject { .. } => continue,
                PeerMessage::Piece { block, .. } => {
                    assert_eq!(block, &weights[..BLOCK_SIZE]);
                    break;
                }
                other => panic!("unexpected message: {other:?}"),
            }
        }

        seeder.shutdown().await;
    }

    #[test]
    fn stalled_partial_eviction_hash_retry_and_anti_framing_protect_downloader() {
        let mut picker = PickerState::new(4);
        let t0 = Instant::now();
        let mut partial = PartialPiece::new(32 * 1024);
        partial.received[0] = true;
        partial.last_progress = t0;
        partial.hash_requested_at = Some(t0);
        // HashRequest retry blocked within HASH_REQUEST_RETRY_TIMEOUT, allowed after timeout
        assert!(!partial.can_request_hashes(t0 + Duration::from_secs(1)));
        assert!(partial.can_request_hashes(t0 + HASH_REQUEST_RETRY_TIMEOUT));
        picker.in_flight_p2p.insert(0, partial);

        // Fresh 1-block partial stays alive; stalled 1-block partial is evicted after stall_timeout
        picker.prune_abandoned_pieces(
            t0 + Duration::from_secs(5),
            Duration::from_secs(6),
            PARTIAL_PIECE_STALL_TIMEOUT,
        );
        assert!(picker.in_flight_p2p.contains_key(&0));
        picker.prune_abandoned_pieces(
            t0 + PARTIAL_PIECE_STALL_TIMEOUT,
            Duration::from_secs(6),
            PARTIAL_PIECE_STALL_TIMEOUT,
        );
        assert!(
            picker.in_flight_p2p.is_empty(),
            "stalled 1-block partial must be evicted so in_flight_p2p cannot deadlock"
        );

        // Multi-peer piece hash mismatch must not disconnect an honest finisher on strike 1
        let honest: SocketAddr = "198.51.100.1:6881".parse().unwrap();
        let attacker: SocketAddr = "198.51.100.2:6881".parse().unwrap();
        let contributors = HashSet::from([honest, attacker]);
        assert_eq!(
            picker.record_multi_peer_corruption(&contributors, honest),
            1
        );
        assert_eq!(
            picker.record_multi_peer_corruption(&contributors, honest),
            2
        );
        assert_eq!(
            picker.record_multi_peer_corruption(&contributors, honest),
            MULTI_PEER_CORRUPTION_DISCONNECT_STRIKES
        );
    }

    #[tokio::test]
    async fn verified_peer_cache_pex_cap_and_write_shutdown_abort_work() {
        // 1. VerifiedPeerCache enforces MAX_KNOWN_PEERS_PER_SWARM FIFO cap
        let mut cache = VerifiedPeerCache::default();
        for i in 0..(MAX_KNOWN_PEERS_PER_SWARM + 50) {
            let ip = std::net::Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            cache.insert(SocketAddr::from((ip, 6881)));
        }
        assert_eq!(cache.as_set().len(), MAX_KNOWN_PEERS_PER_SWARM);

        // 2. filter_public_pex_peers caps at MAX_PEX_PEERS_PER_MSG and excludes non-public IPs
        let mut raw_pex = vec![
            "127.0.0.1:6881".parse().unwrap(),
            "10.0.0.1:6881".parse().unwrap(),
            "198.51.100.1:0".parse().unwrap(),
        ];
        for i in 1..=100u8 {
            raw_pex.push(SocketAddr::from((
                std::net::Ipv4Addr::new(203, 0, 113, i),
                6881,
            )));
        }
        let filtered = filter_public_pex_peers(raw_pex);
        assert_eq!(filtered.len(), MAX_PEX_PEERS_PER_MSG);

        // 3. write_message_bounded exits promptly on shutdown even against a full/stalled pipe
        let (mut writer, _stalled_reader) = tokio::io::duplex(64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut stop = PeerStop {
            shutdown: shutdown_rx,
            evicted: Arc::new(EvictSignal::default()),
        };
        let payload = vec![0xABu8; 32 * 1024];
        let trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = shutdown_tx.send(true);
        });
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            write_message_bounded(
                &mut writer,
                &PeerMessage::Piece {
                    index: 0,
                    begin: 0,
                    block: payload,
                },
                &mut stop,
            ),
        )
        .await
        .expect("write_message_bounded must abort on shutdown rather than hanging");
        assert!(res.is_err());
        let _ = trigger.await;

        // 4. ...and as soon as the session is evicted: a victim that reads slowly must not keep
        //    its slot for a whole PEER_WRITE_TIMEOUT.
        let (mut writer, _stalled_reader) = tokio::io::duplex(64);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let evicted = Arc::new(EvictSignal::default());
        let mut stop = PeerStop {
            shutdown: shutdown_rx,
            evicted: evicted.clone(),
        };
        let trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            evicted.fire();
        });
        let started = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            write_bytes_bounded(&mut writer, &[0xCDu8; 32 * 1024], &mut stop),
        )
        .await
        .expect("a stalled write must end when the session is evicted");
        assert!(res.unwrap_err().to_string().contains("evicted"));
        assert!(started.elapsed() < Duration::from_secs(1));
        // An evicted session writes nothing more at all.
        assert!(write_bytes_bounded(&mut writer, b"x", &mut stop)
            .await
            .is_err());
        let _ = trigger.await;
    }

    #[tokio::test]
    async fn inbound_hashes_flood_disconnects_peer_without_blocking_seeder() {
        let src_dir = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..64 * 1024).map(|i| (i % 197) as u8).collect();
        std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let mut stream = TcpStream::connect(seeder.tcp_addr()).await.unwrap();
        write_handshake(
            &mut stream,
            &Handshake::new(packed.meta.wire_infohash(), *b"-FL0001-000000000000", true),
        )
        .await
        .unwrap();
        let _remote_hs = read_handshake(&mut stream).await.unwrap();

        // Drain initial Bitfield / Extended / Unchoke
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_message(&mut stream))
                .await
                .unwrap()
                .unwrap()
            {
                PeerMessage::Unchoke => break,
                _ => continue,
            }
        }

        // Flood 80 unsolicited Hashes frames (> MAX_INBOUND_HASHES_FLOOD_DISCONNECT = 64)
        let root = packed.meta.files[0].pieces_root.unwrap();
        let fake_hashes = vec![0x11u8; 64];
        for _ in 0..80 {
            if write_message(
                &mut stream,
                &PeerMessage::Hashes {
                    pieces_root: root,
                    base_layer: 0,
                    index: 0,
                    length: 2,
                    proof_layers: 0,
                    hashes: fake_hashes.clone(),
                },
            )
            .await
            .is_err()
            {
                break;
            }
        }

        // Peer must be disconnected cleanly (EOF/error) shortly after flooding
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match read_message(&mut stream).await {
                    Ok(_) => continue,
                    Err(_) => return true,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            closed,
            "node must disconnect peer flooding unsolicited Hashes"
        );

        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn seeder_disconnects_repeat_block_spam_and_computes_fair_upload_share() {
        // 1. Unit check on repeat-block tracker & fair-share calculation
        let mut tracker = PeerRepeatBlockTracker::default();
        let t0 = Instant::now();
        for _ in 0..MAX_REPEAT_BLOCK_REQUESTS_PER_BLOCK {
            assert!(tracker.record_and_check((0, 0, 16_384), t0));
        }
        assert!(
            !tracker.record_and_check((0, 0, 16_384), t0 + Duration::from_secs(1)),
            "5th identical block request within 10s must be rejected"
        );
        assert!(
            tracker.record_and_check((0, 0, 16_384), t0 + MAX_REPEAT_BLOCK_REQUESTS_WINDOW),
            "window must reset after 10s"
        );
        assert_eq!(compute_peer_fair_upload_bps(0, 4), 0);
        assert_eq!(compute_peer_fair_upload_bps(10_000_000, 1), 0);
        assert_eq!(compute_peer_fair_upload_bps(10_000_000, 4), 2_500_000);
        assert_eq!(
            compute_peer_fair_upload_bps(100_000, 10),
            MIN_FAIR_SHARE_UPLOAD_BPS
        );

        // 2. Live seeder disconnects a peer repeatedly hammering the exact same 16 KiB block
        let src_dir = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..64 * 1024).map(|i| (i % 223) as u8).collect();
        std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let mut stream = TcpStream::connect(seeder.tcp_addr()).await.unwrap();
        write_handshake(
            &mut stream,
            &Handshake::new(packed.meta.wire_infohash(), *b"-SP0001-000000000000", true),
        )
        .await
        .unwrap();
        let _ = read_handshake(&mut stream).await.unwrap();
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_message(&mut stream))
                .await
                .unwrap()
                .unwrap()
            {
                PeerMessage::Unchoke => break,
                _ => continue,
            }
        }
        for _ in 0..8 {
            if write_message(
                &mut stream,
                &PeerMessage::Request {
                    index: 0,
                    begin: 0,
                    length: 16_384,
                },
            )
            .await
            .is_err()
            {
                break;
            }
        }
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match read_message(&mut stream).await {
                    Ok(_) => continue,
                    Err(_) => return true,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            closed,
            "seeder must disconnect greedy peer repeatedly requesting identical block"
        );
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn concurrent_webseed_and_p2p_hydration_completes_without_lock_deadlock() {
        use wiremock::matchers::{header_exists, method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let ws_server = MockServer::start().await;
        let payload: Vec<u8> = (0..512 * 1024).map(|i| (i % 193) as u8).collect();
        let src_dir = tempfile::tempdir().unwrap();
        std::fs::write(src_dir.path().join("weights.gguf"), &payload).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: vec![format!("{}/blobs/", ws_server.uri())],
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
            .mount(&ws_server)
            .await;

        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _seed_sw = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let dst_dir = tempfile::tempdir().unwrap();
        let dl = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dl_sw = dl
            .add_torrent(
                packed.meta.clone(),
                dst_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: true,
                    allow_insecure_loopback_webseed: true,
                    webseed_grace: Duration::ZERO,
                    webseed_concurrency: 8,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        dl_sw.add_peers([seeder.tcp_addr()]).await;

        tokio::time::timeout(Duration::from_secs(10), dl_sw.wait_complete())
            .await
            .expect("concurrent WebSeed + P2P swarm must complete without AB-BA deadlock");
        assert_eq!(
            std::fs::read(dst_dir.path().join("weights.gguf")).unwrap(),
            payload
        );
        dl.shutdown().await;
        seeder.shutdown().await;
    }

    #[test]
    fn install_and_retroverify_hashes_evicts_poisoned_blocks_and_identifies_only_culprit() {
        let honest_peer: SocketAddr = "198.51.100.10:6881".parse().unwrap();
        let poison_peer: SocketAddr = "198.51.100.99:6881".parse().unwrap();
        let blk0 = vec![0x11u8; BLOCK_SIZE];
        let blk1_good = vec![0x22u8; BLOCK_SIZE];
        let blk1_bad = vec![0xFFu8; BLOCK_SIZE];

        let mut pp = PartialPiece::new(2 * BLOCK_SIZE);
        // Both blocks land BEFORE BEP-52 leaf hashes arrive
        pp.data[..BLOCK_SIZE].copy_from_slice(&blk0);
        pp.received[0] = true;
        pp.block_sources[0] = Some(honest_peer);

        pp.data[BLOCK_SIZE..].copy_from_slice(&blk1_bad);
        pp.received[1] = true;
        pp.block_sources[1] = Some(poison_peer);

        let leaves = vec![
            crate::merkle::sha256_bytes(&blk0),
            crate::merkle::sha256_bytes(&blk1_good),
        ];
        let (culprits, verified) = pp.install_and_retroverify_hashes(leaves);
        assert_eq!(culprits, vec![poison_peer]);
        assert_eq!(verified, vec![honest_peer]);
        assert!(pp.received[0], "honest block must be preserved");
        assert!(
            !pp.received[1],
            "poisoned block must be cleared for re-request"
        );
        assert_eq!(pp.block_sources[0], Some(honest_peer));
        assert_eq!(pp.block_sources[1], None);
    }

    #[test]
    fn endgame_mode_duplicates_tail_blocks_across_peers_without_self_duplication() {
        let dir = tempfile::tempdir().unwrap();
        let payload = vec![0x42u8; 32 * 1024]; // 1 piece = 2 x 16 KiB blocks
        std::fs::write(dir.path().join("model.gguf"), &payload).unwrap();
        let packed = pack_path(
            dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let dst = tempfile::tempdir().unwrap();
        let storage = TorrentStorage::open(dst.path(), packed.meta, &[]).unwrap();
        let mut picker = PickerState::new(storage.piece_count());
        let peer_has = vec![true; storage.piece_count()];
        assert!(!picker.is_endgame(&storage));

        // Peer A claims all blocks of the sole piece
        let mut peer_a_in_flight = HashMap::new();
        let a_blocks = picker.pick_blocks_for_peer(&storage, &peer_has, &peer_a_in_flight, 16);
        assert_eq!(a_blocks.len(), 2);
        for &(idx, begin, _) in &a_blocks {
            peer_a_in_flight.insert((idx, begin as usize / BLOCK_SIZE), Instant::now());
        }
        assert!(picker.is_endgame(&storage));

        // Peer A must NOT duplicate blocks already in flight on itself
        let a_again = picker.pick_blocks_for_peer(&storage, &peer_has, &peer_a_in_flight, 16);
        assert!(a_again.is_empty());
        assert!(!picker.endgame_active);

        // Peer B enters Endgame Mode and races the tail blocks in parallel
        let peer_b_in_flight: HashMap<(u32, usize), Instant> = HashMap::new();
        let b_blocks = picker.pick_blocks_for_peer(&storage, &peer_has, &peer_b_in_flight, 16);
        assert_eq!(b_blocks.len(), 2);
        assert!(picker.endgame_active);
    }

    #[tokio::test]
    async fn endgame_mode_races_straggler_peer_and_dispatches_cancel() {
        use tokio::sync::Notify;

        let src_dir = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..(32 * 1024))
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();
        std::fs::write(src_dir.path().join("tail.gguf"), &payload).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let wire_ih = packed.meta.wire_infohash();

        // Slow straggler mock peer: advertises full bitfield, accepts block requests without
        // answering them, and records whether it receives `PeerMessage::Cancel`.
        let straggler_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let straggler_addr = straggler_listener.local_addr().unwrap();
        let straggler_requested = Arc::new(Notify::new());
        let cancel_received = Arc::new(Notify::new());
        let req_notify = straggler_requested.clone();
        let cancel_notify = cancel_received.clone();
        let straggler_task = tokio::spawn(async move {
            let (mut s, _) = straggler_listener.accept().await.unwrap();
            let peer_hs = read_handshake(&mut s).await.unwrap();
            let our_hs = Handshake::new(peer_hs.info_hash, *b"-SLOW000000000000001", false);
            write_handshake(&mut s, &our_hs).await.unwrap();
            write_message(&mut s, &PeerMessage::Bitfield(vec![0x80]))
                .await
                .unwrap();
            write_message(&mut s, &PeerMessage::Unchoke).await.unwrap();
            let mut saw_req = false;
            while let Ok(msg) = read_message(&mut s).await {
                match msg {
                    PeerMessage::Request { .. } => {
                        if !saw_req {
                            saw_req = true;
                            req_notify.notify_one();
                        }
                        // Deliberately stall (never send Piece)
                    }
                    PeerMessage::Cancel { .. } => {
                        cancel_notify.notify_one();
                        break;
                    }
                    _ => {}
                }
            }
        });

        // Fast honest seeder on IPv4 loopback
        let fast_seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let _fast_sw = fast_seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let dst_dir = tempfile::tempdir().unwrap();
        let dl = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dl_sw = dl
            .add_torrent(
                packed.meta.clone(),
                dst_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    prefer_utp: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // Connect ONLY the straggler first so it holds the tail blocks in flight
        dl_sw.add_peers([straggler_addr]).await;
        tokio::time::timeout(Duration::from_secs(3), straggler_requested.notified())
            .await
            .expect("straggler should receive initial block requests");

        // Now add the fast peer: Endgame Mode must immediately duplicate the tail blocks to the
        // fast peer (well under the 6s request timeout!) and send Cancel to the straggler.
        dl_sw.add_peers([fast_seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(3), dl_sw.wait_complete())
            .await
            .expect(
                "endgame mode must complete via fast peer without waiting for 6s straggler timeout",
            );
        tokio::time::timeout(Duration::from_secs(2), cancel_received.notified())
            .await
            .expect("straggler peer must receive PeerMessage::Cancel once block lands");

        assert_eq!(wire_ih, packed.meta.wire_infohash());
        assert_eq!(
            std::fs::read(dst_dir.path().join("tail.gguf")).unwrap(),
            payload
        );
        straggler_task.abort();
        dl.shutdown().await;
        fast_seeder.shutdown().await;
    }

    #[tokio::test]
    async fn swarm_node_binds_and_transfers_over_ipv6_loopback() {
        let Ok(seeder_start) = SwarmNode::bind("[::1]:0".parse().unwrap(), 0, 0).await else {
            // Skip gracefully on IPv6-disabled hosts
            return;
        };
        let src_dir = tempfile::tempdir().unwrap();
        let payload = vec![0x7Au8; 40 * 1024];
        std::fs::write(src_dir.path().join("v6.gguf"), &payload).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let seeder = seeder_start.node;
        assert!(seeder.tcp_addr().is_ipv6());
        let _seed_sw = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let dst_dir = tempfile::tempdir().unwrap();
        let dl = SwarmNode::bind("[::1]:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dl_sw = dl
            .add_torrent(
                packed.meta,
                dst_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        dl_sw.add_peers([seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(5), dl_sw.wait_complete())
            .await
            .expect("IPv6 peer transfer must complete");
        assert_eq!(
            std::fs::read(dst_dir.path().join("v6.gguf")).unwrap(),
            payload
        );
        dl.shutdown().await;
        seeder.shutdown().await;
    }

    #[test]
    fn select_diverse_magnet_peers_caps_single_sybil_ip_port_spam() {
        let mut peers: Vec<SocketAddr> = (1000u16..1012)
            .map(|p| SocketAddr::new("203.0.113.5".parse().unwrap(), p))
            .collect();
        // Honest public peer after 12 Sybil ports from one attacker IP
        let honest: SocketAddr = "198.51.100.7:6881".parse().unwrap();
        peers.push(honest);
        // Two IPv6 peers inside the same /48 prefix collapse to 1 slot
        peers.push("[2001:db8:cafe:1::1]:6881".parse().unwrap());
        peers.push("[2001:db8:cafe:2::9]:6882".parse().unwrap());
        // Loopback test peers allow multiple distinct ports
        peers.push("127.0.0.1:7001".parse().unwrap());
        peers.push("127.0.0.1:7002".parse().unwrap());

        let selected = select_diverse_magnet_peers(&peers, MAX_MAGNET_METADATA_PEERS);
        assert_eq!(selected.len(), 5);
        assert_eq!(selected[0], "203.0.113.5:1000".parse().unwrap());
        assert!(selected.contains(&honest));
        assert!(selected.contains(&"127.0.0.1:7001".parse().unwrap()));
        assert!(selected.contains(&"127.0.0.1:7002".parse().unwrap()));
    }

    #[test]
    fn peer_snub_tracker_evicts_silent_oscillator_and_burst_but_preserves_choked_seeder() {
        let t0 = Instant::now();
        let grace = Duration::from_secs(40);

        // 1. Silent unchoked peer with 15s timeout reaping (`had_expired = true`) is evicted at >= 25s
        let mut silent = PeerSnubTracker::new(t0);
        let mut evicted_at = None;
        for secs in (2u64..=30).step_by(2) {
            let now = t0 + Duration::from_secs(secs);
            if silent.on_progress_tick(now, t0, t0, false, false, true, true, grace) {
                evicted_at = Some(secs);
                break;
            }
        }
        assert_eq!(
            evicted_at,
            Some(26),
            "silent unchoked peer must be deterministically evicted once unverified_wait >= 25s"
        );

        // 2. Choke/Unchoke oscillator accumulates unverified_wait across unchoked intervals
        //    (0s while choked, never resetting on Choke) and is evicted once cumulative wait >= 25s.
        let mut osc = PeerSnubTracker::new(t0);
        let mut osc_evicted_at = None;
        for step in 1u64..=30 {
            let secs = step * 2;
            let now = t0 + Duration::from_secs(secs);
            // 10s unchoked (5 ticks), 6s choked (3 ticks), repeating
            let phase = (step - 1) % 8;
            let choked = phase >= 5;
            if osc.on_progress_tick(now, t0, t0, false, choked, true, !choked, grace) {
                osc_evicted_at = Some(secs);
                break;
            }
        }
        assert_eq!(
            osc_evicted_at,
            Some(38),
            "Choke/Unchoke oscillator must accumulate unverified wait and be evicted (10+0+10+0+6=26s at t=38s)"
        );

        // 3. Unverified garbage-burst peer streaming blocks without passing verification is evicted at `grace`
        let mut burst = PeerSnubTracker::new(t0);
        let mut burst_evicted_at = None;
        for secs in (2u64..=50).step_by(2) {
            let now = t0 + Duration::from_secs(secs);
            // Actively receiving unverified blocks (`last_block_rx = now`), zero verified progress
            if burst.on_progress_tick(now, t0, now, false, false, true, true, grace) {
                burst_evicted_at = Some(secs);
                break;
            }
        }
        assert_eq!(
            burst_evicted_at,
            Some(40),
            "unverified burst peer must be evicted once unverified_wait reaches unverified_grace"
        );

        // 4. Honest seeder that keeps us choked for 36s accumulates 0s while choked, is NOT
        //    falsely evicted right after unchoking, and resets `unverified_wait` upon verified data.
        let mut honest = PeerSnubTracker::new(t0);
        for secs in (2u64..=36).step_by(2) {
            let now = t0 + Duration::from_secs(secs);
            assert!(
                !honest.on_progress_tick(now, t0, t0, false, true, true, false, grace),
                "choked honest seeder must never be evicted at t={secs}s"
            );
        }
        assert_eq!(honest.unverified_wait, Duration::ZERO);
        // Unchokes at t=36s: 2s and 4s later still well below 25s threshold
        assert!(!honest.on_progress_tick(
            t0 + Duration::from_secs(38),
            t0,
            t0,
            false,
            false,
            true,
            true,
            grace,
        ));
        assert_eq!(honest.unverified_wait, Duration::from_secs(2));
        // Verified download arrives at t=39s -> resets `unverified_wait` to 0
        assert!(!honest.on_progress_tick(
            t0 + Duration::from_secs(40),
            t0 + Duration::from_secs(39),
            t0 + Duration::from_secs(39),
            false,
            false,
            true,
            true,
            grace,
        ));
        assert_eq!(honest.unverified_wait, Duration::ZERO);
    }

    #[tokio::test]
    async fn webseed_worker_exits_promptly_on_shutdown_during_stalled_fetch() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let connected = Arc::new(Notify::new());
        let closed = Arc::new(Notify::new());
        let connected_tx = connected.clone();
        let closed_tx = closed.clone();

        let tarpit = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            connected_tx.notify_one();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        closed_tx.notify_one();
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });

        let src_dir = tempfile::tempdir().unwrap();
        std::fs::write(src_dir.path().join("model.gguf"), vec![0x5Au8; 32 * 1024]).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: vec![format!("http://{server_addr}/blobs/")],
                ..PackOptions::default()
            },
        )
        .unwrap();

        let dst_dir = tempfile::tempdir().unwrap();
        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let sw = node
            .add_torrent(
                packed.meta,
                dst_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: true,
                    allow_insecure_loopback_webseed: true,
                    webseed_grace: Duration::ZERO,
                    webseed_concurrency: 1,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), connected.notified())
            .await
            .expect("WebSeed worker should connect to tarpit server");

        let shutdown_started = Instant::now();
        sw.shutdown();
        tokio::time::timeout(Duration::from_secs(2), closed.notified())
            .await
            .expect("WebSeed worker must abort stalled fetch promptly on shutdown");
        assert!(shutdown_started.elapsed() < Duration::from_secs(2));

        tarpit.abort();
        node.shutdown().await;
    }

    #[tokio::test]
    async fn add_torrent_drains_previous_swarm_before_reopening_storage() {
        let src_dir = tempfile::tempdir().unwrap();
        std::fs::write(src_dir.path().join("model.gguf"), vec![0x3Cu8; 32 * 1024]).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(32 * 1024),
                trackers: Vec::new(),
                webseeds: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();

        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let sw1 = node
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // Simulate an active storage I/O job on `sw1` lasting 150ms
        let io_guard = IoJobGuard::enter(sw1.active_io_jobs.clone(), sw1.io_drain_notify.clone());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(io_guard);
        });

        let start = Instant::now();
        let sw2 = node
            .add_torrent(
                packed.meta,
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(120),
            "add_torrent must drain previous swarm's active I/O jobs before reopening storage (elapsed={elapsed:?})"
        );
        assert_eq!(sw1.active_io_jobs.load(Ordering::Acquire), 0);
        assert!(*sw1.shutdown_tx.borrow());
        assert!(!Arc::ptr_eq(&sw1, &sw2));
        node.shutdown().await;
    }

    // ---- peer-slot fairness, uTP source proof, seeder identity proof -------------------

    const MIB: u64 = 1024 * 1024;

    fn cand(id: u64, ip: &str, secs: u64, window_bytes: u64) -> EvictionCandidate {
        EvictionCandidate {
            id,
            group: peer_prefix_group(ip.parse().unwrap()),
            connected_for: Duration::from_secs(secs),
            window_bytes,
        }
    }

    fn evict_req(since_last: Option<u64>) -> EvictionRequest {
        EvictionRequest {
            tuning: EvictionTuning::default(),
            since_last_eviction: since_last.map(Duration::from_secs),
            max_tier: EvictTier::Healthy,
            healthy_window_bytes: EVICT_HEALTHY_WINDOW_BYTES,
        }
    }

    #[test]
    fn transfer_window_measures_bytes_over_time_not_single_blocks() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut w = TransferWindow::new(t0);
        assert_eq!(w.sum(at(0), PEER_VALUE_WINDOW), 0);
        w.add(at(1), 1000);
        w.add(at(9), 24);
        w.add(at(35), 500);
        assert_eq!(w.sum(at(35), PEER_VALUE_WINDOW), 1524);
        assert_eq!(w.sum(at(59), PEER_VALUE_WINDOW), 1524);
        // The first bucket (0..10 s) has left the 60 s window, not the 180 s one.
        assert_eq!(w.sum(at(61), PEER_VALUE_WINDOW), 500);
        assert_eq!(w.sum(at(61), PRESSURE_IDLE_EVICT_TIMEOUT), 1524);
        assert_eq!(w.sum(at(95), PEER_VALUE_WINDOW), 0);
        assert_eq!(w.sum(at(179), PRESSURE_IDLE_EVICT_TIMEOUT), 1524);
        assert_eq!(w.sum(at(185), PRESSURE_IDLE_EVICT_TIMEOUT), 500);
        assert_eq!(w.sum(at(400), PRESSURE_IDLE_EVICT_TIMEOUT), 0);
        // Buckets are reused cleanly after long silences and after wrapping the ring.
        w.add(at(1000), 7);
        assert_eq!(w.sum(at(1000), PRESSURE_IDLE_EVICT_TIMEOUT), 7);
        w.add(at(1000 + 185), 9);
        assert_eq!(w.sum(at(1000 + 185), PRESSURE_IDLE_EVICT_TIMEOUT), 9);

        // The slow-trickle requester from the review: one 16 KiB block every 25 s, forever.
        // It refreshes a "last useful upload" timestamp every time, but its windowed byte
        // count never leaves the idle tier.
        let mut trickle = TransferWindow::new(t0);
        let mut healthy = TransferWindow::new(t0);
        for sec in 0..=1000u64 {
            if sec % 25 == 0 {
                trickle.add(at(sec), BLOCK_SIZE as u64);
            }
            healthy.add(at(sec), 64 * 1024);
            if sec < 60 || sec % 7 != 0 {
                continue;
            }
            let t = trickle.sum(at(sec), PEER_VALUE_WINDOW);
            assert!(t > 0 && t <= 3 * BLOCK_SIZE as u64, "{sec}: {t}");
            assert_eq!(evict_tier(t, EVICT_HEALTHY_WINDOW_BYTES), EvictTier::Idle);
            let h = healthy.sum(at(sec), PEER_VALUE_WINDOW);
            assert_eq!(
                evict_tier(h, EVICT_HEALTHY_WINDOW_BYTES),
                EvictTier::Healthy
            );
            if sec >= 180 {
                assert!(
                    trickle.sum(at(sec), PRESSURE_IDLE_EVICT_TIMEOUT) < PRESSURE_MIN_USEFUL_BYTES
                );
                assert!(
                    healthy.sum(at(sec), PRESSURE_IDLE_EVICT_TIMEOUT) >= PRESSURE_MIN_USEFUL_BYTES
                );
            }
        }
        assert_eq!(evict_tier(0, MIB), EvictTier::Idle);
        assert_eq!(evict_tier(EVICT_IDLE_WINDOW_BYTES, MIB), EvictTier::Slow);
        assert_eq!(evict_tier(MIB - 1, MIB), EvictTier::Slow);
        assert_eq!(evict_tier(MIB, MIB), EvictTier::Healthy);
        // A tiny "healthy" threshold (heavily throttled node) never collapses into the idle tier.
        assert_eq!(evict_tier(EVICT_IDLE_WINDOW_BYTES, 1), EvictTier::Slow);
        assert_eq!(
            evict_tier(EVICT_IDLE_WINDOW_BYTES * 2, 1),
            EvictTier::Healthy
        );
    }

    #[test]
    fn eviction_choice_takes_lowest_value_peer_with_hysteresis() {
        // A full seeder: three healthy downloaders and one slow-trickle requester.
        let peers = vec![
            cand(1, "198.51.100.1", 600, 8 * MIB),
            cand(2, "203.0.113.1", 600, 6 * MIB),
            cand(3, "192.0.2.1", 600, 4 * MIB),
            cand(4, "100.50.1.1", 600, 3 * BLOCK_SIZE as u64),
        ];
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(None), |_| true),
            Some(4)
        );
        // At most one eviction per PEER_EVICT_COOLDOWN per swarm.
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(Some(0)), |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(Some(9)), |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(Some(10)), |_| true),
            Some(4)
        );

        // Peers connected for less than PEER_EVICT_MIN_CONNECTED are never evicted.
        let mut young = peers.clone();
        young[3].connected_for = Duration::from_secs(59);
        // (peer 3 is in the bottom half and healthy: evictable only without a recent eviction)
        assert_eq!(
            choose_eviction_victim(&young, &evict_req(Some(30)), |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&young, &evict_req(None), |_| true),
            Some(3)
        );
        young[2].connected_for = Duration::from_secs(10);
        assert_eq!(
            choose_eviction_victim(&young, &evict_req(None), |_| true),
            None
        );
        young[3].connected_for = Duration::from_secs(60);
        assert_eq!(
            choose_eviction_victim(&young, &evict_req(Some(10)), |_| true),
            Some(4)
        );

        // The top half by recent transfer is never evicted, even if it is all that is old
        // enough and even without any recent eviction.
        let only_top_old = vec![
            cand(1, "198.51.100.1", 6000, 8 * MIB),
            cand(2, "203.0.113.1", 6000, 6 * MIB),
            cand(3, "192.0.2.1", 5, 0),
            cand(4, "100.50.1.1", 5, 0),
        ];
        assert_eq!(
            choose_eviction_victim(&only_top_old, &evict_req(None), |_| true),
            None
        );

        // Healthy peers in the bottom half rotate slowly: at most one per
        // PEER_EVICT_HEALTHY_COOLDOWN, lowest rate first.
        let all_healthy = vec![
            cand(1, "198.51.100.1", 600, 8 * MIB),
            cand(2, "203.0.113.1", 600, 6 * MIB),
            cand(3, "192.0.2.1", 600, 4 * MIB),
            cand(4, "100.50.1.1", 600, 2 * MIB),
        ];
        assert_eq!(
            choose_eviction_victim(&all_healthy, &evict_req(Some(10)), |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&all_healthy, &evict_req(Some(59)), |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&all_healthy, &evict_req(Some(60)), |_| true),
            Some(4)
        );
        assert_eq!(
            choose_eviction_victim(&all_healthy, &evict_req(None), |_| true),
            Some(4)
        );
        // ...and never for a newcomer that may only displace idle peers (we are leeching).
        let mut idle_only = evict_req(None);
        idle_only.max_tier = EvictTier::Idle;
        assert_eq!(
            choose_eviction_victim(&all_healthy, &idle_only, |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&peers, &idle_only, |_| true),
            Some(4)
        );

        // Peers that moved nothing are never "top half"; identical counters do not let every
        // peer claim protection (16 synchronized tricklers cannot pin 16 slots).
        let idle = vec![
            cand(1, "198.51.100.1", 600, 0),
            cand(2, "203.0.113.1", 900, 0),
        ];
        assert_eq!(
            choose_eviction_victim(&idle, &evict_req(None), |_| true),
            Some(2)
        );
        let tricklers: Vec<_> = (0..16u64)
            .map(|i| cand(i, &format!("198.51.{i}.1"), 600, 2 * BLOCK_SIZE as u64))
            .collect();
        assert!(choose_eviction_victim(&tricklers, &evict_req(Some(10)), |_| true).is_some());
        // A single transferring peer is the top half of a swarm of one.
        let single = vec![cand(1, "198.51.100.1", 600, MIB)];
        assert_eq!(
            choose_eviction_victim(&single, &evict_req(None), |_| true),
            None
        );
        assert_eq!(
            choose_eviction_victim(&[], &evict_req(None), |_| true),
            None
        );

        // Only a peer whose departure makes room may go (e.g. only an inbound peer frees an
        // inbound slot); the top-half protection still counts the whole swarm.
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(None), |c| c.id != 4),
            Some(3)
        );
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(None), |c| c.id <= 2),
            None
        );

        // On a throttled seeder the healthy threshold scales down, so honest peers at the
        // (low) fair share are not treated like tricklers.
        let throttled = vec![
            cand(1, "198.51.100.1", 600, 500 * 1024),
            cand(2, "203.0.113.1", 600, 480 * 1024),
            cand(3, "192.0.2.1", 600, 470 * 1024),
            cand(4, "100.50.1.1", 600, 460 * 1024),
        ];
        let mut req = evict_req(Some(10));
        assert_eq!(choose_eviction_victim(&throttled, &req, |_| true), Some(4));
        req.healthy_window_bytes = 240 * 1024;
        assert_eq!(choose_eviction_victim(&throttled, &req, |_| true), None);
    }

    #[test]
    fn eviction_choice_prefers_the_prefix_group_holding_the_most_slots() {
        // Idle candidates: one alone in its /24, three sharing 203.0.113.0/24, plus two
        // protected healthy peers (one of them in the big group, which counts towards its size).
        let peers = vec![
            cand(1, "198.51.100.1", 600, 0),
            cand(2, "203.0.113.10", 600, 20_000),
            cand(3, "203.0.113.20", 600, 10_000),
            cand(4, "203.0.113.30", 600, 9 * MIB),
            cand(5, "192.0.2.1", 600, 8 * MIB),
            cand(6, "100.50.1.1", 600, 7 * MIB),
        ];
        // The loner has the fewest bytes, but the crowded /24 gives up a slot first; within
        // it, the lowest-value peer goes.
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(None), |_| true),
            Some(3)
        );

        // Value tier still comes first: an idle loner goes before a slow (but really
        // transferring) member of a crowded group.
        let peers = vec![
            cand(1, "198.51.100.1", 600, 0),
            cand(2, "203.0.113.10", 600, 500 * 1024),
            cand(3, "203.0.113.20", 600, 600 * 1024),
            cand(4, "203.0.113.30", 600, 9 * MIB),
            cand(5, "192.0.2.1", 600, 8 * MIB),
            cand(6, "100.50.1.1", 600, 7 * MIB),
        ];
        assert_eq!(
            choose_eviction_victim(&peers, &evict_req(None), |_| true),
            Some(1)
        );

        // IPv6 groups by /48; loopback peers are never grouped.
        assert_eq!(
            peer_prefix_group("2001:db8:1:2::3".parse().unwrap()),
            peer_prefix_group("2001:db8:1:ffff::9".parse().unwrap())
        );
        assert_ne!(
            peer_prefix_group("2001:db8:1::1".parse().unwrap()),
            peer_prefix_group("2001:db8:2::1".parse().unwrap())
        );
        assert_eq!(
            peer_prefix_group("203.0.113.77".parse().unwrap()),
            Some("203.0.113.0".parse().unwrap())
        );
        assert_eq!(peer_prefix_group("127.0.0.1".parse().unwrap()), None);
        let v6 = vec![
            cand(1, "198.51.100.1", 600, 0),
            cand(2, "2001:db8:1:1::1", 600, 0),
            cand(3, "2001:db8:1:2::1", 600, 0),
        ];
        assert_eq!(
            choose_eviction_victim(&v6, &evict_req(None), |_| true),
            Some(2)
        );
    }

    fn limits(max_peers: usize) -> SlotLimits {
        SlotLimits {
            max_peers,
            max_inbound: max_peers,
        }
    }

    fn seed_policy() -> Option<EvictionPolicy> {
        Some(EvictionPolicy {
            seeding: true,
            max_tier: EvictTier::Healthy,
            healthy_window_bytes: MIB,
        })
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Admit `addr` (inbound, probation allowed); returns `(id, on_probation)`.
    fn admit_at(
        reg: &mut PeerRegistry,
        addr: &str,
        lim: SlotLimits,
        now: Instant,
    ) -> Option<(u64, bool)> {
        reg.admit(sa(addr), true, true, lim, now)
            .map(|a| (a.id, a.probation))
    }

    fn is_evicted(reg: &PeerRegistry, id: u64) -> bool {
        reg.slots[&id].evicted.is_fired()
    }

    #[test]
    fn peer_registry_caps_regular_slots_and_admits_one_probation_per_group() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let roomy = limits(64);

        // Per-/24 cap alongside the per-IP cap.
        let mut reg = PeerRegistry::default();
        for host in 1..=MAX_PEERS_PER_PREFIX_PER_SWARM {
            let addr = format!("198.51.100.{host}:6881");
            assert_eq!(
                admit_at(&mut reg, &addr, roomy, t0).map(|a| a.1),
                Some(false)
            );
        }
        // A 5th peer of one /24 is no regular peer; without probation it is turned away...
        assert!(reg
            .admit(sa("198.51.100.99:6881"), true, false, roomy, t0)
            .is_none());
        // ...with probation it is served at once, and a second /24 sibling is not.
        let (fifth, probation) = admit_at(&mut reg, "198.51.100.99:6881", roomy, t0).unwrap();
        assert!(probation);
        assert!(admit_at(&mut reg, "198.51.100.100:6881", roomy, t0).is_none());
        // Per-IP cap: two regular sessions, the third on probation.
        assert_eq!(
            admit_at(&mut reg, "198.51.101.1:6881", roomy, t0).map(|a| a.1),
            Some(false)
        );
        assert_eq!(
            admit_at(&mut reg, "198.51.101.1:7000", roomy, t0).map(|a| a.1),
            Some(false)
        );
        assert!(
            admit_at(&mut reg, "198.51.101.1:7001", roomy, t0)
                .unwrap()
                .1
        );
        // Private/LAN and loopback ranges are exempt from the per-IP and per-prefix caps.
        for host in 1..=10 {
            assert_eq!(
                admit_at(&mut reg, &format!("10.0.0.{host}:6881"), roomy, t0).map(|a| a.1),
                Some(false)
            );
            assert_eq!(
                admit_at(&mut reg, &format!("127.0.0.1:{}", 7000 + host), roomy, t0).map(|a| a.1),
                Some(false)
            );
        }
        // A regular slot frees its place in the prefix: the probation session takes it.
        let first = *reg
            .slots
            .iter()
            .find(|(_, s)| s.addr == sa("198.51.100.1:6881"))
            .unwrap()
            .0;
        assert_eq!(
            reg.promote(fifth, roomy, seed_policy(), at(1)),
            Promotion::Waiting
        );
        reg.release(first, at(1));
        assert_eq!(
            reg.promote(fifth, roomy, seed_policy(), at(2)),
            Promotion::Regular
        );
        assert_eq!(
            reg.promote(fifth, roomy, seed_policy(), at(3)),
            Promotion::Regular,
            "settled for good"
        );

        // Probation is bounded swarm-wide; a fresh probation session is never displaced, a
        // stale one (it had PROBATION_EVICT_AFTER to find a slot) may be.
        let mut reg = PeerRegistry::default();
        let full = limits(1);
        assert_eq!(
            admit_at(&mut reg, "203.0.113.1:1", full, t0).map(|a| a.1),
            Some(false)
        );
        let probation: Vec<u64> = (0..PROBATION_SLOTS_PER_SWARM as u64)
            .map(|i| {
                let addr = format!("198.51.{}.1:1", 10 + i);
                let (id, probation) = admit_at(&mut reg, &addr, full, at(i)).unwrap();
                assert!(probation);
                id
            })
            .collect();
        let late = PROBATION_EVICT_AFTER.as_secs();
        assert!(admit_at(&mut reg, "192.0.2.9:1", full, at(late - 1)).is_none());
        let admitted = reg
            .admit(sa("192.0.2.9:1"), true, true, full, at(late))
            .unwrap();
        assert_eq!(
            admitted.displaced,
            Some(probation[0]),
            "the oldest stale one"
        );
        assert!(is_evicted(&reg, probation[0]));
        // Displacement from probation is no eviction: no cooldown, no grace penalty.
        assert!(reg.last_eviction.is_none());
        assert!(reg.buckets.values().all(|b| b.evicted_at.is_none()));
        // The same group may replace its own stale probation session (and only a stale one).
        let mut reg = PeerRegistry::default();
        admit_at(&mut reg, "203.0.113.1:1", full, t0).unwrap();
        let (old, _) = admit_at(&mut reg, "198.51.100.7:1", full, t0).unwrap();
        assert!(admit_at(&mut reg, "198.51.100.8:1", full, at(late - 1)).is_none());
        let admitted = reg
            .admit(sa("198.51.100.8:1"), true, true, full, at(late))
            .unwrap();
        assert_eq!(admitted.displaced, Some(old));

        // Value direction: seeding ranks by bytes the peer downloaded from us, leeching by
        // bytes it gave us.
        let mut reg = PeerRegistry::default();
        let (a, _) = admit_at(&mut reg, "198.51.100.1:1", roomy, t0).unwrap();
        let (b, _) = admit_at(&mut reg, "203.0.113.1:1", roomy, t0).unwrap();
        reg.note_transfer(a, at(5), 3 * MIB, 0);
        reg.note_transfer(b, at(5), 0, 2 * MIB);
        reg.note_transfer(a, at(65), MIB, 0);
        let value = |reg: &PeerRegistry, id: u64, seeding: bool| {
            reg.candidates(at(6), seeding)
                .into_iter()
                .find(|c| c.id == id)
                .unwrap()
                .window_bytes
        };
        assert_eq!(value(&reg, a, true), 3 * MIB);
        assert_eq!(value(&reg, b, true), 0);
        assert_eq!(value(&reg, a, false), 0);
        assert_eq!(value(&reg, b, false), 2 * MIB);
        assert_eq!(
            reg.recent_transfer(a, at(6), PRESSURE_IDLE_EVICT_TIMEOUT),
            3 * MIB
        );
        assert_eq!(
            reg.recent_transfer(999, at(6), PRESSURE_IDLE_EVICT_TIMEOUT),
            0
        );

        // The bucket memory is bounded.
        let mut reg = PeerRegistry::default();
        for i in 0..(MAX_SLOT_GRACE_ENTRIES as u32 + 500) {
            let ip = std::net::Ipv4Addr::from(0x0B00_0000u32 + i * 256);
            let admitted = reg
                .admit(
                    SocketAddr::new(IpAddr::V4(ip), 6881),
                    true,
                    false,
                    roomy,
                    t0,
                )
                .unwrap();
            reg.release(admitted.id, t0);
            assert!(reg.buckets.len() <= MAX_SLOT_GRACE_ENTRIES);
        }
        assert!(reg.slots.is_empty());
    }

    #[test]
    fn probation_newcomer_evicts_only_once_it_stays_and_takes_the_freed_slot() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let full = limits(2);
        let mut reg = PeerRegistry::default();
        let (a, _) = admit_at(&mut reg, "198.51.100.1:1", full, t0).unwrap();
        let (b, _) = admit_at(&mut reg, "203.0.113.1:1", full, t0).unwrap();
        reg.note_transfer(a, at(75), 3 * MIB, 0);

        // A newcomer that leaves again before PROBATION_EVICT_AFTER (a storage challenge, or
        // somebody who handshakes and hangs up) evicts nobody and burns no cooldown.
        let (gone, probation) = admit_at(&mut reg, "192.0.2.50:1", full, at(70)).unwrap();
        assert!(probation);
        assert_eq!(
            reg.promote(gone, full, seed_policy(), at(72)),
            Promotion::Waiting
        );
        reg.release(gone, at(74));
        assert!(!is_evicted(&reg, a) && !is_evicted(&reg, b));
        assert!(reg.last_eviction.is_none());

        // A newcomer that stays: nothing during its first PROBATION_EVICT_AFTER, then the
        // lowest-value peer (idle `b`, not the downloader) goes and the newcomer holds its slot
        // at once; the swarm-wide cooldown starts only now.
        let (n, _) = admit_at(&mut reg, "100.50.1.1:1", full, at(80)).unwrap();
        assert_eq!(
            reg.promote(n, full, seed_policy(), at(89)),
            Promotion::Waiting
        );
        assert!(!is_evicted(&reg, b));
        assert_eq!(
            reg.promote(n, full, seed_policy(), at(90)),
            Promotion::Evicted(b)
        );
        assert!(is_evicted(&reg, b));
        assert_eq!(reg.last_eviction, Some(at(90)));
        assert!(reg.slots[&n].probation_since.is_none());
        // The evicted session no longer counts while it winds down: the swarm is exactly full.
        assert!(!reg.fits_regular(sa("192.0.2.77:1"), true, full, &[]));
        assert!(reg.fits_regular(sa("192.0.2.77:1"), true, full, &[n]));
        reg.release(b, at(90));

        // The next newcomer waits: `n` is young (its own grace period), `a` is the top half.
        let (m, _) = admit_at(&mut reg, "100.60.1.1:1", full, at(95)).unwrap();
        assert_eq!(
            reg.promote(m, full, seed_policy(), at(105)),
            Promotion::Waiting
        );
        // Without an evictable peer (here: no eviction policy, as for a seeder's own dials)
        // the probation ends after PROBATION_MAX.
        assert_eq!(
            reg.promote(
                m,
                full,
                None,
                at(95) + PROBATION_MAX - Duration::from_secs(1)
            ),
            Promotion::Waiting
        );
        assert_eq!(
            reg.promote(m, full, None, at(95) + PROBATION_MAX),
            Promotion::Expired
        );
        reg.release(m, at(155));

        // One bucket causes at most one eviction per PEER_SLOT_GRACE_MEMORY per swarm.
        let mut reg = PeerRegistry::default();
        let (a, _) = admit_at(&mut reg, "198.51.100.1:1", full, t0).unwrap();
        let (b, _) = admit_at(&mut reg, "203.0.113.1:1", full, t0).unwrap();
        let (x, _) = admit_at(&mut reg, "192.0.2.50:1", full, at(100)).unwrap();
        assert!(matches!(
            reg.promote(x, full, seed_policy(), at(110)),
            Promotion::Evicted(_)
        ));
        let victim = if is_evicted(&reg, a) { a } else { b };
        reg.release(victim, at(110));
        let (x2, probation) = admit_at(&mut reg, "192.0.2.50:2", full, at(200)).unwrap();
        assert!(probation);
        assert_eq!(
            reg.promote(x2, full, seed_policy(), at(230)),
            Promotion::Waiting,
            "the same bucket triggered an eviction 2 minutes ago"
        );
        // No eviction policy (an outbound dial of a seeder): free slots only.
        assert_eq!(reg.promote(x2, full, None, at(231)), Promotion::Waiting);
    }

    #[test]
    fn review_returning_verifier_is_not_an_eviction_victim() {
        // Regression: the grace clock used to be per address bucket and reset only after 1 MiB
        // or 10 minutes, so a storage challenge (48 KiB) repeated one heartbeat later counted
        // as connected for 5 minutes and was the first victim.
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let roomy = limits(64);
        let mut reg = PeerRegistry::default();
        // The control plane challenged this archive 5 minutes ago (~48 KiB), then left.
        let (v1, _) = admit_at(&mut reg, "203.0.113.50:40000", roomy, at(0)).unwrap();
        reg.note_transfer(v1, at(2), 48 * 1024, 0);
        reg.release(v1, at(4));
        // A healthy downloader and an honest peer connected for 2 minutes, idle right now.
        let (busy, _) = admit_at(&mut reg, "198.51.100.1:6881", roomy, at(100)).unwrap();
        let (honest_idle, _) = admit_at(&mut reg, "192.0.2.1:6881", roomy, at(180)).unwrap();
        reg.note_transfer(busy, at(295), 8 * MIB, 0);
        // The next challenge of the same archive, one heartbeat later; one second into it the
        // swarm looks for a victim.
        let (verifier, _) = admit_at(&mut reg, "203.0.113.50:40001", roomy, at(300)).unwrap();
        let candidates = reg.candidates(at(301), true);
        let grace = |id: u64| {
            candidates
                .iter()
                .find(|c| c.id == id)
                .unwrap()
                .connected_for
        };
        assert_eq!(grace(verifier), Duration::from_secs(1));
        let req = reg.eviction_request(at(301), seed_policy().unwrap());
        assert_eq!(
            choose_eviction_victim(&candidates, &req, |_| true),
            Some(honest_idle)
        );
        // Its immediate retry (back within PEER_PRESENCE_GAP) is still young.
        reg.release(verifier, at(305));
        let (retry, _) = admit_at(&mut reg, "203.0.113.50:40002", roomy, at(308)).unwrap();
        let retry_grace = reg
            .candidates(at(309), true)
            .into_iter()
            .find(|c| c.id == retry)
            .unwrap()
            .connected_for;
        assert_eq!(retry_grace, Duration::from_secs(9));
        assert!(retry_grace < PEER_EVICT_MIN_CONNECTED);

        // A peer that reconnects back-to-back every 59 s keeps one clock and is not "too young
        // to evict" forever.
        let mut reg = PeerRegistry::default();
        let (c1, _) = admit_at(&mut reg, "198.51.100.7:1000", roomy, t0).unwrap();
        reg.release(c1, at(59));
        let (c2, _) = admit_at(&mut reg, "198.51.100.7:2000", roomy, at(61)).unwrap();
        let req = reg.eviction_request(at(62), seed_policy().unwrap());
        assert_eq!(
            choose_eviction_victim(&reg.candidates(at(62), true), &req, |_| true),
            Some(c2)
        );

        // A bucket evicted recently gets no grace when it comes back...
        let mut reg = PeerRegistry::default();
        let full = limits(1);
        let (old, _) = admit_at(&mut reg, "198.51.100.9:1", full, t0).unwrap();
        let (newcomer, _) = admit_at(&mut reg, "192.0.2.10:1", full, at(100)).unwrap();
        assert_eq!(
            reg.promote(newcomer, full, seed_policy(), at(110)),
            Promotion::Evicted(old)
        );
        reg.release(old, at(110));
        reg.release(newcomer, at(111));
        let (back, _) = admit_at(&mut reg, "198.51.100.9:2", full, at(200)).unwrap();
        let req = reg.eviction_request(at(201), seed_policy().unwrap());
        assert_eq!(
            choose_eviction_victim(&reg.candidates(at(201), true), &req, |_| true),
            Some(back)
        );
        reg.release(back, at(202));
        // ...but does after PEER_SLOT_GRACE_MEMORY.
        let later = 110 + PEER_SLOT_GRACE_MEMORY.as_secs() + 1;
        let (fresh, _) = admit_at(&mut reg, "198.51.100.9:3", full, at(later)).unwrap();
        let req = reg.eviction_request(at(later + 5), seed_policy().unwrap());
        assert_eq!(
            choose_eviction_victim(&reg.candidates(at(later + 5), true), &req, |_| true),
            None
        );
        reg.release(fresh, at(later + 6));
    }

    #[test]
    fn full_prefix_or_ip_newcomer_evicts_within_its_own_group() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let roomy = limits(64);
        let mut reg = PeerRegistry::default();
        // Four keep-alive sessions park in 203.0.113.0/24; elsewhere an idle peer that has
        // been there even longer.
        let elsewhere = admit_at(&mut reg, "198.51.100.1:1", roomy, t0).unwrap().0;
        let parked: Vec<u64> = (1..=4)
            .map(|h| {
                admit_at(&mut reg, &format!("203.0.113.{h}:1"), roomy, at(10))
                    .unwrap()
                    .0
            })
            .collect();
        // A newcomer from that /24 is served at once on probation...
        let (n, probation) = admit_at(&mut reg, "203.0.113.50:1", roomy, at(100)).unwrap();
        assert!(probation);
        // ...and once it stays, one of the parked sessions (never a peer elsewhere, which
        // would not make room) gives up its slot.
        let res = reg.promote(n, roomy, seed_policy(), at(110));
        let Promotion::Evicted(victim) = res else {
            panic!("expected an eviction, got {res:?}");
        };
        assert!(parked.contains(&victim));
        assert!(!is_evicted(&reg, elsewhere));
        // Still subject to the per-session minimum connected time.
        let mut reg = PeerRegistry::default();
        for h in 1..=4 {
            admit_at(&mut reg, &format!("203.0.113.{h}:1"), roomy, at(100)).unwrap();
        }
        let (n, _) = admit_at(&mut reg, "203.0.113.50:1", roomy, at(100)).unwrap();
        assert_eq!(
            reg.promote(n, roomy, seed_policy(), at(150)),
            Promotion::Waiting
        );
        // Per-IP (IPv6 /48) cap: the victim shares the newcomer's bucket.
        let mut reg = PeerRegistry::default();
        let other = admit_at(&mut reg, "[2001:db8:9::1]:1", roomy, t0)
            .unwrap()
            .0;
        let same: Vec<u64> = ["[2001:db8:5:1::1]:1", "[2001:db8:5:2::1]:1"]
            .iter()
            .map(|a| admit_at(&mut reg, a, roomy, t0).unwrap().0)
            .collect();
        let (n, probation) = admit_at(&mut reg, "[2001:db8:5:3::1]:1", roomy, at(100)).unwrap();
        assert!(probation);
        let Promotion::Evicted(victim) = reg.promote(n, roomy, seed_policy(), at(110)) else {
            panic!("expected an eviction");
        };
        assert!(same.contains(&victim));
        assert!(!is_evicted(&reg, other));
    }

    #[tokio::test]
    async fn a_full_inbound_pool_evicts_the_connection_stuck_longest_before_its_handshake() {
        let pool = Arc::new(InboundPool::new(2));
        let t0 = Instant::now();
        let older = pool.await_handshake(t0);
        let newer = pool.await_handshake(t0 + Duration::from_millis(300));
        // Nobody has waited long enough yet.
        assert!(!pool.evict_stale_handshake(t0 + HANDSHAKE_EVICT_MIN_AGE / 2));
        let later = t0 + HANDSHAKE_EVICT_MIN_AGE + Duration::from_millis(10);
        assert!(pool.evict_stale_handshake(later));
        tokio::time::timeout(Duration::from_secs(1), older.evicted.notified())
            .await
            .expect("the oldest is told to leave");
        // The newer one is not old enough, and one that finished its handshake is gone.
        assert!(!pool.evict_stale_handshake(later));
        drop(newer);
        assert!(!pool.evict_stale_handshake(later + Duration::from_secs(10)));
        drop(older);
        assert!(pool.awaiting_handshake.lock().unwrap().entries.is_empty());

        // The arrival that evicted gets the permit the evicted connection gives back.
        let held = pool.sem.clone().try_acquire_owned().unwrap();
        let _other = pool.sem.clone().try_acquire_owned().unwrap();
        let waiter = tokio::spawn({
            let pool = pool.clone();
            async move { inbound_permit(&pool, None).await }
        });
        drop(held);
        let _taken = waiter.await.unwrap().expect("the freed permit");
        // Without a permit coming back it gives up.
        let started = Instant::now();
        assert!(inbound_permit(&pool, None).await.is_none());
        assert!(started.elapsed() >= EVICTED_PERMIT_WAIT);
    }

    #[test]
    fn inbound_pool_pressure_counts_established_sessions_and_sheds_one_at_a_time() {
        let pool = InboundPool::new(8);
        assert!(!pool.under_pressure());
        // Permits alone (connections that never finish a handshake) are no pressure.
        let permits: Vec<_> = (0..8)
            .map(|_| pool.sem.clone().try_acquire_owned().unwrap())
            .collect();
        assert!(!pool.under_pressure());
        drop(permits);
        let mut held = Vec::new();
        for _ in 0..5 {
            held.push(pool.enter_session());
        }
        assert!(!pool.under_pressure(), "5 of 8 is below 75%");
        held.push(pool.enter_session());
        assert!(pool.under_pressure(), "6 of 8 is 75%");
        held.clear();
        assert!(!pool.under_pressure());
        // One shed per PRESSURE_SHED_INTERVAL per pool.
        let t0 = Instant::now();
        assert!(pool.try_claim_shed(t0));
        assert!(!pool.try_claim_shed(t0));
        assert!(!pool.try_claim_shed(t0 + PRESSURE_SHED_INTERVAL - Duration::from_millis(1)));
        assert!(pool.try_claim_shed(t0 + PRESSURE_SHED_INTERVAL));

        let old = PRESSURE_IDLE_EVICT_TIMEOUT;
        let young = PRESSURE_IDLE_EVICT_TIMEOUT - Duration::from_secs(1);
        let min = PRESSURE_MIN_USEFUL_BYTES;
        // Keep-alive only for minutes while the pool is under pressure: evictable.
        assert!(pressure_idle_evictable(true, old, 0, min));
        // So is the one-block-every-25-s requester (7 blocks in 3 minutes).
        assert!(pressure_idle_evictable(
            true,
            old,
            7 * BLOCK_SIZE as u64,
            min
        ));
        // Not without pressure, not while young, not while really transferring.
        assert!(!pressure_idle_evictable(false, old, 0, min));
        assert!(!pressure_idle_evictable(true, young, 0, min));
        assert!(!pressure_idle_evictable(true, old, min, min));
        assert!(!pressure_idle_evictable(true, old, 50 * MIB, min));

        // The threshold scales with the node's fair share: unlimited or generous limits keep
        // the constant; a throttled seeder with many sessions asks for a quarter of what each
        // can get, so its leechers at fair share are never "idle"; keep-alive-only never passes.
        assert_eq!(pressure_min_useful_bytes(0, 0, 150), min);
        assert_eq!(pressure_min_useful_bytes(10_000_000, 0, 150), min);
        let throttled = pressure_min_useful_bytes(256 * 1024, 0, 150);
        let fair_share = 256 * 1024 * PRESSURE_IDLE_EVICT_TIMEOUT.as_secs() / 150;
        assert!(throttled < min && throttled <= fair_share / 4);
        assert!(!pressure_idle_evictable(true, old, fair_share, throttled));
        assert_eq!(pressure_min_useful_bytes(1024, 0, 500), BLOCK_SIZE as u64);
        assert!(pressure_idle_evictable(
            true,
            old,
            0,
            pressure_min_useful_bytes(1024, 0, 500)
        ));
        assert_eq!(
            pressure_min_useful_bytes(0, 256 * 1024, 150),
            throttled,
            "download limits scale it too"
        );
    }

    #[test]
    fn unpaid_hash_computes_are_capped_swarm_wide_across_sessions() {
        // Sessions that leave before paying cannot get free piece reads forever: past the burst
        // only the refill rate stays unpaid, however many sessions ask.
        let t0 = Instant::now();
        let mut allowance = UnpaidComputeAllowance::new(t0);
        let burst = UNPAID_HASH_COMPUTES_BURST as usize;
        assert!((0..burst).all(|_| allowance.try_take(t0)));
        assert!(!allowance.try_take(t0));
        let mut granted = 0;
        for ms in (0..10_000u64).step_by(50) {
            if allowance.try_take(t0 + Duration::from_millis(ms)) {
                granted += 1;
            }
        }
        let expected = (10.0 * UNPAID_HASH_COMPUTES_PER_SEC) as usize;
        assert!(
            granted <= expected + 1,
            "{granted} unpaid computes in 10 s, expected at most {expected}"
        );
        // A storage challenge's 3 computes fit once the swarm has been quiet for a moment.
        let later = t0 + Duration::from_secs(60);
        assert!((0..3).all(|_| allowance.try_take(later)));
    }

    #[tokio::test]
    async fn hash_compute_debt_answers_first_and_keeps_the_long_run_rate_bounded() {
        let t0 = Instant::now();
        let cost = 1024 * 1024;
        // A storage challenge: three computes 1.1 s apart, each with a block request. Nothing
        // is charged before any of them.
        let mut debt = HashComputeDebt::default();
        for i in 0..3u64 {
            let now = t0 + Duration::from_millis(1100 * i);
            assert_eq!(debt.due_before_compute(), 0);
            debt.record(cost, now);
            assert_eq!(debt.due_with_upload(now + Duration::from_millis(50)), 0);
        }
        // Later uploads of that peer pay for all of it once the debt is HASH_DEBT_GRACE old.
        assert_eq!(debt.due_with_upload(t0 + HASH_DEBT_GRACE), 3 * cost);
        assert_eq!(debt.due_with_upload(t0 + HASH_DEBT_GRACE), 0);

        // A peer that only ever asks for hashes, at the per-connection maximum, for an hour:
        // everything beyond HASH_DEBT_MAX_COMPUTES computes is charged before it is computed.
        let mut debt = HashComputeDebt::default();
        let (mut computed, mut charged) = (0usize, 0usize);
        for i in 0..(3600 * MAX_UNCACHED_LEAF_COMPUTES_PER_PEER_PER_SEC as u64) {
            let now = t0 + Duration::from_millis(1000 / 2 * i);
            charged += debt.due_before_compute();
            debt.record(cost, now);
            computed += cost;
        }
        assert!(computed - charged <= HASH_DEBT_MAX_COMPUTES as usize * cost);

        // Through a real limiter that is a long-run rate of at most the limit, beyond the
        // limiter's burst and the allowance: 40 computes of 64 KiB at 1 MiB/s (1 MiB burst)
        // take at least ~1.25 s.
        let started = Instant::now();
        let limiter = RateLimiter::new(1024 * 1024);
        let mut debt = HashComputeDebt::default();
        for _ in 0..40 {
            limiter.acquire_uncounted(debt.due_before_compute()).await;
            debt.record(64 * 1024, Instant::now());
        }
        let owed_beyond_burst = (40 - HASH_DEBT_MAX_COMPUTES as u64) * 64 * 1024 - 1024 * 1024;
        let floor = Duration::from_millis(owed_beyond_burst * 1000 / (1024 * 1024) - 50);
        assert!(
            started.elapsed() >= floor,
            "{:?} < {floor:?}",
            started.elapsed()
        );
    }

    #[test]
    fn seeder_proof_limiter_caps_proofs_per_source_bucket_per_minute() {
        let t0 = Instant::now();
        let mut lim = SeederProofLimiter::default();
        let a: IpAddr = "198.51.100.7".parse().unwrap();
        // Headroom over the verifier's maximum rate (a few challenges per minute).
        const { assert!(MAX_SEEDER_PROOFS_PER_IP_PER_WINDOW >= 12) };
        for _ in 0..MAX_SEEDER_PROOFS_PER_IP_PER_WINDOW {
            assert!(lim.allow(a, t0));
        }
        assert!(!lim.allow(a, t0 + Duration::from_secs(1)));
        assert!(!lim.allow(a, t0 + Duration::from_secs(59)));
        assert!(lim.allow("198.51.100.8".parse().unwrap(), t0));
        assert!(lim.allow(a, t0 + SEEDER_PROOF_RATE_WINDOW));
        // One IPv6 /48 is one bucket; loopback is exempt (local verifiers and tests).
        for host in 1..=MAX_SEEDER_PROOFS_PER_IP_PER_WINDOW {
            assert!(lim.allow(format!("2001:db8:5:{host}::1").parse().unwrap(), t0));
        }
        assert!(!lim.allow("2001:db8:5:ffff::1".parse().unwrap(), t0));
        assert!(lim.allow("2001:db8:6::1".parse().unwrap(), t0));
        for _ in 0..100 {
            assert!(lim.allow("127.0.0.1".parse().unwrap(), t0));
        }
        // Bounded table that never fails closed: while it is full of live windows an unseen
        // source (say, the control plane's verifier) still gets its proof, and the oldest
        // window is forgotten instead.
        let mut lim = SeederProofLimiter::default();
        for i in 0..MAX_SEEDER_PROOF_TRACKED_IPS as u32 {
            let at = t0 + Duration::from_micros(u64::from(i));
            assert!(lim.allow(IpAddr::V4(std::net::Ipv4Addr::from(0x0B00_0000 + i)), at));
        }
        let fresh: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(lim.allow(fresh, t0 + Duration::from_secs(1)));
        assert_eq!(lim.windows.len(), MAX_SEEDER_PROOF_TRACKED_IPS);
        assert!(lim.windows.contains_key(&fresh));
        assert!(!lim
            .windows
            .contains_key(&IpAddr::V4(std::net::Ipv4Addr::from(0x0B00_0000))));
        for _ in 1..MAX_SEEDER_PROOFS_PER_IP_PER_WINDOW {
            assert!(lim.allow(fresh, t0 + Duration::from_secs(2)));
        }
        assert!(!lim.allow(fresh, t0 + Duration::from_secs(2)));
    }

    async fn pack_test_torrent(len: usize) -> (tempfile::TempDir, crate::pack::PackedArchive) {
        pack_test_torrent_with_pieces(len, 32 * 1024).await
    }

    async fn pack_test_torrent_with_pieces(
        len: usize,
        piece_length: u64,
    ) -> (tempfile::TempDir, crate::pack::PackedArchive) {
        let src_dir = tempfile::tempdir().unwrap();
        let weights: Vec<u8> = (0..len).map(|i| (i % 241) as u8).collect();
        std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();
        let packed = pack_path(
            src_dir.path(),
            &PackOptions {
                override_piece_length: Some(piece_length),
                trackers: Vec::new(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        (src_dir, packed)
    }

    /// Handshake as a raw BitTorrent peer on `stream` and read up to our Unchoke. Returns the
    /// parsed extension handshake the node sent, or `None` if the node closed the connection
    /// instead of answering the handshake.
    async fn raw_peer_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        infohash: [u8; 20],
        peer_id: &[u8; 20],
    ) -> Option<crate::peer_wire::ExtHandshake> {
        write_handshake(stream, &Handshake::new(infohash, *peer_id, true))
            .await
            .ok()?;
        match tokio::time::timeout(Duration::from_secs(5), read_handshake(stream)).await {
            Ok(Ok(_)) => {}
            _ => return None,
        }
        let mut ext = crate::peer_wire::ExtHandshake::default();
        loop {
            match tokio::time::timeout(Duration::from_secs(5), read_message(stream)).await {
                Ok(Ok(PeerMessage::Unchoke)) => return Some(ext),
                Ok(Ok(PeerMessage::Extended {
                    ext_id: EXT_ID_HANDSHAKE,
                    payload,
                })) => ext = parse_ext_handshake(&payload).unwrap(),
                Ok(Ok(_)) => continue,
                _ => return None,
            }
        }
    }

    /// Connect as a raw BitTorrent peer over TCP (see `raw_peer_handshake`).
    async fn raw_peer_connect(
        to: SocketAddr,
        infohash: [u8; 20],
        peer_id: &[u8; 20],
    ) -> Option<(TcpStream, crate::peer_wire::ExtHandshake)> {
        let mut stream = TcpStream::connect(to).await.unwrap();
        let ext = raw_peer_handshake(&mut stream, infohash, peer_id).await?;
        Some((stream, ext))
    }

    /// An inbound connection to `node` that the node sees as coming from `from` (any address,
    /// public ones included), carried over an in-memory stream.
    fn inbound_from(node: &SwarmNode, from: &str) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(1 << 20);
        let swarms = node.swarms.clone();
        let addr: SocketAddr = from.parse().unwrap();
        tokio::spawn(async move {
            let _ = dispatch_inbound(server, addr, swarms, InboundConn::default()).await;
        });
        client
    }

    async fn stream_is_closed<S: AsyncRead + Unpin>(stream: &mut S, within: Duration) -> bool {
        tokio::time::timeout(within, async {
            loop {
                if read_message(stream).await.is_err() {
                    return;
                }
            }
        })
        .await
        .is_ok()
    }

    async fn request_block<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, index: u32) -> bool {
        if write_message(
            stream,
            &PeerMessage::Request {
                index,
                begin: 0,
                length: 16_384,
            },
        )
        .await
        .is_err()
        {
            return false;
        }
        loop {
            match tokio::time::timeout(Duration::from_secs(5), read_message(stream)).await {
                Ok(Ok(PeerMessage::Piece { index: got, .. })) if got == index => return true,
                Ok(Ok(_)) => continue,
                _ => return false,
            }
        }
    }

    /// One storage-challenge round as the control plane runs it: a BEP-52 leaf-pair
    /// `HashRequest` and the 16 KiB block request for `global_piece`, both answered within
    /// `deadline` from the moment the hash request is sent. Returns how long each answer took.
    async fn challenge_round<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        meta: &TorrentMeta,
        global_piece: u32,
        deadline: Duration,
    ) -> (Duration, Duration) {
        let tf = &meta.files[0];
        let blocks_per_piece = (meta.piece_length / BLOCK_SIZE as u64) as u32;
        let local_piece = global_piece - tf.first_piece;
        let proof_layers = blocks_per_piece.trailing_zeros().saturating_sub(1);
        let started = Instant::now();
        write_message(
            stream,
            &PeerMessage::HashRequest {
                pieces_root: tf.pieces_root.unwrap(),
                base_layer: 0,
                index: local_piece * blocks_per_piece,
                length: 2,
                proof_layers,
            },
        )
        .await
        .unwrap();
        write_message(
            stream,
            &PeerMessage::Request {
                index: global_piece,
                begin: 0,
                length: 16_384,
            },
        )
        .await
        .unwrap();
        let (mut hashes_at, mut piece_at) = (None, None);
        while hashes_at.is_none() || piece_at.is_none() {
            let left = deadline.saturating_sub(started.elapsed());
            match tokio::time::timeout(left, read_message(stream)).await {
                Ok(Ok(PeerMessage::Hashes { .. })) => hashes_at = Some(started.elapsed()),
                Ok(Ok(PeerMessage::HashReject { .. })) => panic!("hash request rejected"),
                Ok(Ok(PeerMessage::Piece { index, .. })) if index == global_piece => {
                    piece_at = Some(started.elapsed())
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => panic!("challenge connection failed: {e}"),
                Err(_) => panic!(
                    "piece {global_piece}: hashes {hashes_at:?}, block {piece_at:?} not within {deadline:?}"
                ),
            }
        }
        (hashes_at.unwrap(), piece_at.unwrap())
    }

    /// Advertise `pipe_id` (id 77) and ask for an identity proof; returns the signer's key.
    async fn challenge_identity<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        within: Duration,
    ) -> [u8; 32] {
        write_message(
            stream,
            &PeerMessage::Extended {
                ext_id: EXT_ID_HANDSHAKE,
                payload: b"d1:md7:pipe_idi77eee".to_vec(),
            },
        )
        .await
        .unwrap();
        write_message(
            stream,
            &PeerMessage::Extended {
                ext_id: LOCAL_EXT_PIPE_ID,
                payload: crate::peer_wire::encode_seeder_proof_request(&[9u8; 32]),
            },
        )
        .await
        .unwrap();
        loop {
            match tokio::time::timeout(within, read_message(stream))
                .await
                .expect("identity proof within the verifier's step timeout")
                .unwrap()
            {
                PeerMessage::Extended {
                    ext_id: 77,
                    payload,
                } => {
                    return crate::peer_wire::decode_seeder_proof_response(&payload)
                        .expect("well-formed proof")
                        .0
                }
                _ => continue,
            }
        }
    }

    #[tokio::test]
    async fn full_seeder_swarm_evicts_idle_peer_for_newcomer_but_keeps_downloader() {
        let (src_dir, packed) = pack_test_torrent(256 * 1024).await;
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    max_peers_per_swarm: 2,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let ih = packed.meta.wire_infohash();

        // Two peers fill the swarm: one only ever sends keep-alives, one downloads.
        let (mut idle, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-idle00000000")
            .await
            .unwrap();
        let (mut busy, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-busy00000000")
            .await
            .unwrap();
        for piece in 0..5 {
            assert!(request_block(&mut busy, piece).await);
        }
        assert_eq!(swarm.stats().await.connected_peers, 2);

        // A newcomer to the full swarm is served at once, on probation. Nobody has been
        // connected for PEER_EVICT_MIN_CONNECTED, so nobody is evicted for it, and when its
        // probation runs out (shortened here) it is the one that goes.
        {
            let mut reg = swarm.peer_slots.lock().unwrap();
            reg.tuning.probation_evict_after = Duration::ZERO;
            reg.tuning.probation_max = Duration::from_secs(3);
        }
        let (mut new1, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-new100000000")
            .await
            .expect("a full swarm serves a newcomer on probation");
        assert!(request_block(&mut new1, 0).await);
        assert_eq!(swarm.stats().await.connected_peers, 3);
        assert!(stream_is_closed(&mut new1, Duration::from_secs(6)).await);
        assert!(swarm.peer_slots.lock().unwrap().last_eviction.is_none());
        assert!(request_block(&mut busy, 5).await);
        write_message(&mut idle, &PeerMessage::KeepAlive)
            .await
            .unwrap();

        // Once the peers are old enough (shortened here), a newcomer that stays takes the slot
        // of the lowest-value peer - the keep-alive one - and the downloader is untouched.
        {
            let mut reg = swarm.peer_slots.lock().unwrap();
            reg.tuning.min_connected = Duration::ZERO;
            reg.tuning.probation_max = PROBATION_MAX;
        }
        let (mut newcomer, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-new200000000")
            .await
            .expect("newcomer must be admitted");
        assert!(stream_is_closed(&mut idle, Duration::from_secs(5)).await);
        assert!(request_block(&mut busy, 6).await);
        assert!(request_block(&mut newcomer, 0).await);
        assert_eq!(swarm.stats().await.connected_peers, 2);
        assert!(swarm.peer_slots.lock().unwrap().last_eviction.is_some());

        // The next newcomer is served too (probation), but within PEER_EVICT_COOLDOWN of that
        // eviction nobody makes room for it.
        let (mut new3, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-new300000000")
            .await
            .expect("served on probation while the cooldown runs");
        assert!(request_block(&mut new3, 1).await);
        assert!(!stream_is_closed(&mut busy, Duration::from_millis(2500)).await);
        assert!(request_block(&mut busy, 7).await);
        assert!(request_block(&mut newcomer, 1).await);
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn review_newcomer_that_leaves_immediately_evicts_nobody() {
        // Regression: the eviction (and the swarm-wide cooldown) used to be committed when a
        // newcomer arrived, so one address that handshakes and hangs up every 10 s kept
        // disconnecting the lowest-value peers of a full swarm and kept newcomers out.
        let (src_dir, packed) = pack_test_torrent(256 * 1024).await;
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    max_peers_per_swarm: 2,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let ih = packed.meta.wire_infohash();
        let (mut a, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-peera0000000")
            .await
            .unwrap();
        let (mut b, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-peerb0000000")
            .await
            .unwrap();
        assert!(request_block(&mut b, 0).await);
        assert_eq!(swarm.stats().await.connected_peers, 2);
        {
            let mut reg = swarm.peer_slots.lock().unwrap();
            reg.tuning.min_connected = Duration::ZERO;
            reg.tuning.probation_evict_after = Duration::from_secs(1);
        }
        // Attacker: handshake, then close the socket at once, several times.
        for i in 0..3u8 {
            let mut s = TcpStream::connect(seeder.tcp_addr()).await.unwrap();
            let mut id = *b"-SP0001-evictleave00";
            id[19] = b'0' + i;
            write_handshake(&mut s, &Handshake::new(ih, id, true))
                .await
                .unwrap();
            drop(s);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !stream_is_closed(&mut a, Duration::from_secs(3)).await,
            "nobody is evicted for a newcomer that already left"
        );
        assert!(request_block(&mut b, 1).await);
        assert_eq!(swarm.stats().await.connected_peers, 2);
        assert!(swarm.peer_slots.lock().unwrap().last_eviction.is_none());
        // No cooldown was burned: a real newcomer right now is served at once.
        let (mut c, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-peerc0000000")
            .await
            .expect("served on probation");
        assert!(request_block(&mut c, 2).await);
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn full_swarm_and_full_prefix_still_admit_a_storage_challenger() {
        let (src_dir, packed) = pack_test_torrent(256 * 1024).await;
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        assert!(seeder.set_identity_key(Arc::new(key.clone())));
        let swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    max_peers_per_swarm: 4,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let ih = packed.meta.wire_infohash();

        // An attacker with addresses in the control plane's /24 parks four keep-alive sessions:
        // the swarm AND the /24 are full. They have been there long enough to be evictable.
        swarm.peer_slots.lock().unwrap().tuning.min_connected = Duration::ZERO;
        let mut parked = Vec::new();
        for host in 1..=4u8 {
            let mut s = inbound_from(&seeder, &format!("203.0.113.{host}:40000"));
            let mut id = *b"-SP0001-parked000000";
            id[19] = b'0' + host;
            assert!(raw_peer_handshake(&mut s, ih, &id).await.is_some());
            parked.push(s);
        }
        assert_eq!(swarm.stats().await.connected_peers, 4);
        let challenger_addr = "203.0.113.50:41000";
        assert!(!swarm.peer_slots.lock().unwrap().fits_regular(
            sa(challenger_addr),
            true,
            swarm.slot_limits(true),
            &[]
        ));

        // The control plane's challenge from that /24: handshake answered at once, identity
        // proof, three hash + block rounds on distinct pieces, each well inside the verifier's
        // minimum per-block deadline, then it hangs up.
        let mut challenger = inbound_from(&seeder, challenger_addr);
        let started = Instant::now();
        let ext = raw_peer_handshake(&mut challenger, ih, b"-LT0001-challenger00")
            .await
            .expect("a full swarm and a full /24 still answer the challenger");
        assert!(started.elapsed() < Duration::from_secs(1), "no slot wait");
        assert_eq!(ext.pipe_id, Some(LOCAL_EXT_PIPE_ID));
        assert_eq!(swarm.stats().await.connected_peers, 5, "on probation");
        let signer = challenge_identity(&mut challenger, Duration::from_millis(1500)).await;
        assert_eq!(signer, key.verifying_key().to_bytes());
        for (round, piece) in [1u32, 4, 6].into_iter().enumerate() {
            // Like the verifier, stay inside the node's 2-per-second uncached leaf-hash rate.
            if round > 0 {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            let (hashes, block) = challenge_round(
                &mut challenger,
                &packed.meta,
                piece,
                Duration::from_millis(800),
            )
            .await;
            assert!(hashes < Duration::from_millis(800) && block < Duration::from_millis(800));
        }
        drop(challenger);

        // It cost nobody their slot, and its probation slot is free again.
        for s in parked.iter_mut() {
            assert!(!stream_is_closed(s, Duration::from_millis(100)).await);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while swarm.stats().await.connected_peers != 4 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(swarm.stats().await.connected_peers, 4);
        assert!(swarm.peer_slots.lock().unwrap().last_eviction.is_none());

        // A newcomer from that /24 that stays does get a slot: one of the parked sessions in
        // its own /24 makes room (once it has stayed `probation_evict_after`, shortened here).
        swarm
            .peer_slots
            .lock()
            .unwrap()
            .tuning
            .probation_evict_after = Duration::ZERO;
        let mut stayer = inbound_from(&seeder, "203.0.113.60:42000");
        assert!(raw_peer_handshake(&mut stayer, ih, b"-SP0001-stayer000000")
            .await
            .is_some());
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut closed = 0;
        while closed == 0 && Instant::now() < deadline {
            for s in parked.iter_mut() {
                if stream_is_closed(s, Duration::from_millis(50)).await {
                    closed += 1;
                }
            }
        }
        assert_eq!(closed, 1, "exactly one parked session made room");
        assert!(request_block(&mut stayer, 3).await);
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn idle_connections_do_not_slow_the_peer_that_downloads() {
        // A 256 KiB/s seeder with seven idle connections. Splitting the rate over every connected
        // peer left the downloader 64 KiB/s (12 s for these 768 KiB); split over the peers that
        // ask for data, and only when they compete, it gets the whole rate (about 2 s).
        let (src_dir, packed) = pack_test_torrent(2 * 1024 * 1024).await;
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 256 * 1024, 0)
            .await
            .unwrap()
            .node;
        let swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let ih = packed.meta.wire_infohash();
        let mut idle = Vec::new();
        for i in 0..7u8 {
            let mut id = *b"-SP0001-idlepeer0000";
            id[19] = b'0' + i;
            idle.push(
                raw_peer_connect(seeder.tcp_addr(), ih, &id)
                    .await
                    .unwrap()
                    .0,
            );
        }
        let (mut busy, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-busy00000000")
            .await
            .unwrap();
        assert_eq!(swarm.stats().await.connected_peers, 8);
        let started = Instant::now();
        for piece in 0..48 {
            assert!(request_block(&mut busy, piece).await, "block {piece}");
        }
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(5),
            "768 KiB at a 256 KiB/s seeder took {took:?} with idle peers connected"
        );
        drop(idle);
    }

    #[test]
    fn only_recent_requesters_count_toward_the_upload_split() {
        let t0 = Instant::now();
        let mut active = ActiveUploaders::default();
        assert_eq!(active.touch(1, t0), 1);
        assert_eq!(active.touch(2, t0 + Duration::from_secs(1)), 2);
        assert_eq!(active.touch(1, t0 + Duration::from_secs(2)), 2);
        // Session 2 has not asked for ACTIVE_UPLOADER_WINDOW: it no longer takes a share.
        assert_eq!(
            active.touch(1, t0 + Duration::from_secs(1) + ACTIVE_UPLOADER_WINDOW),
            1
        );
    }

    #[tokio::test]
    async fn hash_requests_are_answered_first_even_with_a_near_empty_fair_share() {
        // A large-piece archive (2 MiB pieces: 128 KiB charged per uncached leaf-hash compute)
        // on a node whose upload limit leaves each peer 64 KiB/s. Charging the compute before
        // answering took ~2 s per request; the verifier allows 800 ms from its HashRequest.
        let piece = 2 * 1024 * 1024;
        let (src_dir, packed) = pack_test_torrent_with_pieces(3 * piece as usize, piece).await;
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 64 * 1024, 0)
            .await
            .unwrap()
            .node;
        let swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let ih = packed.meta.wire_infohash();
        let mut idle = Vec::new();
        for i in 0..3u8 {
            let mut id = *b"-SP0001-idlepeer0000";
            id[19] = b'0' + i;
            idle.push(
                raw_peer_connect(seeder.tcp_addr(), ih, &id)
                    .await
                    .unwrap()
                    .0,
            );
        }
        let (mut verifier, _) = raw_peer_connect(seeder.tcp_addr(), ih, b"-LT0001-challenger01")
            .await
            .unwrap();
        assert_eq!(swarm.stats().await.connected_peers, 4);
        assert_eq!(
            compute_peer_fair_upload_bps(seeder.upload_limiter().rate_bps(), 4),
            64 * 1024
        );
        for (round, global_piece) in [2u32, 0, 1].into_iter().enumerate() {
            if round > 0 {
                tokio::time::sleep(Duration::from_millis(1100)).await;
            }
            let (hashes, block) = challenge_round(
                &mut verifier,
                &packed.meta,
                global_piece,
                Duration::from_millis(800),
            )
            .await;
            assert!(
                hashes < Duration::from_millis(800),
                "round {round}: {hashes:?}"
            );
            assert!(
                block < Duration::from_millis(800),
                "round {round}: {block:?}"
            );
        }
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn seeder_answers_pipe_id_identity_proof_within_limits() {
        let (src_dir, packed) = pack_test_torrent(96 * 1024).await;
        let infohash_v2_hex = packed.meta.infohash_v2_hex().expect("v2/hybrid torrent");
        let ih = packed.meta.wire_infohash();
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        assert!(seeder.set_identity_key(Arc::new(key.clone())));
        assert!(
            !seeder.set_identity_key(Arc::new(SigningKey::from_bytes(&[6u8; 32]))),
            "the identity key cannot be swapped"
        );
        let _swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let (mut stream, ext) = raw_peer_connect(seeder.tcp_addr(), ih, b"-SP0001-verifier0000")
            .await
            .unwrap();
        assert_eq!(
            ext.pipe_id,
            Some(LOCAL_EXT_PIPE_ID),
            "public v2 torrent with a node key advertises pipe_id"
        );

        async fn ask(stream: &mut TcpStream, payload: Vec<u8>) {
            write_message(
                stream,
                &PeerMessage::Extended {
                    ext_id: LOCAL_EXT_PIPE_ID,
                    payload,
                },
            )
            .await
            .unwrap();
        }
        /// Next `pipe_id` response (on the id WE advertised: 77), or `None` if a Piece for
        /// `sentinel_piece` arrives first.
        async fn next_proof(
            stream: &mut TcpStream,
            sentinel_piece: u32,
        ) -> Option<([u8; 32], [u8; 64])> {
            write_message(
                stream,
                &PeerMessage::Request {
                    index: sentinel_piece,
                    begin: 0,
                    length: 16_384,
                },
            )
            .await
            .unwrap();
            let mut proof = None;
            loop {
                match tokio::time::timeout(Duration::from_secs(5), read_message(stream))
                    .await
                    .unwrap()
                    .unwrap()
                {
                    PeerMessage::Extended {
                        ext_id: 77,
                        payload,
                    } => {
                        assert!(proof.is_none(), "one response per request");
                        proof = Some(
                            crate::peer_wire::decode_seeder_proof_response(&payload)
                                .expect("well-formed proof response"),
                        );
                    }
                    PeerMessage::Piece { index, .. } if index == sentinel_piece => return proof,
                    _ => continue,
                }
            }
        }
        let nonce = |n: u8| [n; 32];
        let request = |n: u8| crate::peer_wire::encode_seeder_proof_request(&nonce(n));

        // 1. Before the peer has advertised `pipe_id` there is no id to answer on: ignored.
        ask(&mut stream, request(1)).await;
        assert!(next_proof(&mut stream, 0).await.is_none());

        // 2. The verifier advertises its own id (77) and asks: we answer on that id with a
        //    signature by the node identity key over the fixed message.
        write_message(
            &mut stream,
            &PeerMessage::Extended {
                ext_id: EXT_ID_HANDSHAKE,
                payload: b"d1:md7:pipe_idi77eee".to_vec(),
            },
        )
        .await
        .unwrap();
        ask(&mut stream, request(2)).await;
        let (pk, sig) = next_proof(&mut stream, 1).await.expect("proof response");
        assert_eq!(pk, key.verifying_key().to_bytes());
        assert!(crate::peer_wire::verify_seeder_proof(
            &infohash_v2_hex,
            &nonce(2),
            &pk,
            &sig
        ));
        use ed25519_dalek::Verifier;
        let msg = crate::peer_wire::seeder_proof_signing_message(&infohash_v2_hex, &nonce(2));
        assert!(key
            .verifying_key()
            .verify(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
            .is_ok());

        // 3. Malformed requests are ignored without a disconnect: wrong nonce length, wrong
        //    verb, not bencode, oversized.
        let mut short = BTreeMap::new();
        short.insert(b"nonce".to_vec(), BValue::Bytes(vec![7u8; 31]));
        short.insert(b"q".to_vec(), BValue::str("proof"));
        ask(&mut stream, bencode::encode(&BValue::Dict(short))).await;
        let mut wrong_verb = BTreeMap::new();
        wrong_verb.insert(b"nonce".to_vec(), BValue::Bytes(vec![7u8; 32]));
        wrong_verb.insert(b"q".to_vec(), BValue::str("sign"));
        ask(&mut stream, bencode::encode(&BValue::Dict(wrong_verb))).await;
        ask(&mut stream, b"not bencode".to_vec()).await;
        let mut oversized = BTreeMap::new();
        oversized.insert(b"nonce".to_vec(), BValue::Bytes(vec![7u8; 32]));
        oversized.insert(b"pad".to_vec(), BValue::Bytes(vec![0u8; 400]));
        oversized.insert(b"q".to_vec(), BValue::str("proof"));
        ask(&mut stream, bencode::encode(&BValue::Dict(oversized))).await;
        assert!(next_proof(&mut stream, 2).await.is_none());

        // 4. A second valid request is answered (fresh nonce, fresh signature)...
        ask(&mut stream, request(3)).await;
        let (pk3, sig3) = next_proof(&mut stream, 0).await.expect("second proof");
        assert!(crate::peer_wire::verify_seeder_proof(
            &infohash_v2_hex,
            &nonce(3),
            &pk3,
            &sig3
        ));
        assert!(!crate::peer_wire::verify_seeder_proof(
            &infohash_v2_hex,
            &nonce(2),
            &pk3,
            &sig3
        ));
        // 5. ...and that is all for this connection (MAX_SEEDER_PROOFS_PER_CONN), which
        //    nevertheless keeps serving blocks.
        ask(&mut stream, request(4)).await;
        assert!(next_proof(&mut stream, 1).await.is_none());

        // 6. A private torrent never advertises or answers the extension, key or not.
        let mut private_meta = packed.meta.clone();
        private_meta.is_private = true;
        let private_dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            src_dir.path().join("model.gguf"),
            private_dir.path().join("model.gguf"),
        )
        .unwrap();
        let private_node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        private_node.set_identity_key(Arc::new(key.clone()));
        let _private_swarm = private_node
            .add_torrent(
                private_meta,
                private_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let (mut pstream, pext) =
            raw_peer_connect(private_node.tcp_addr(), ih, b"-SP0001-verifier0001")
                .await
                .unwrap();
        assert_eq!(pext.pipe_id, None);
        write_message(
            &mut pstream,
            &PeerMessage::Extended {
                ext_id: EXT_ID_HANDSHAKE,
                payload: b"d1:md7:pipe_idi77eee".to_vec(),
            },
        )
        .await
        .unwrap();
        ask(&mut pstream, request(5)).await;
        assert!(next_proof(&mut pstream, 0).await.is_none());

        // 7. A node without an identity key (CLI pull client, tests) does neither.
        let keyless = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let keyless_dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            src_dir.path().join("model.gguf"),
            keyless_dir.path().join("model.gguf"),
        )
        .unwrap();
        let _keyless_swarm = keyless
            .add_torrent(
                packed.meta.clone(),
                keyless_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let (mut kstream, kext) = raw_peer_connect(keyless.tcp_addr(), ih, b"-SP0001-verifier0002")
            .await
            .unwrap();
        assert_eq!(kext.pipe_id, None);
        write_message(
            &mut kstream,
            &PeerMessage::Extended {
                ext_id: EXT_ID_HANDSHAKE,
                payload: b"d1:md7:pipe_idi77eee".to_vec(),
            },
        )
        .await
        .unwrap();
        ask(&mut kstream, request(6)).await;
        assert!(next_proof(&mut kstream, 0).await.is_none());

        keyless.shutdown().await;
        private_node.shutdown().await;
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn inbound_utp_peer_gets_its_session_without_waiting_for_acks() {
        // Inbound uTP sessions used to wait (holding an inbound pool permit for up to 10 s)
        // until the remote acknowledged our handshake, as proof that it sees what we send. That
        // proved nothing: our first data packet is numbered `init_seq`, which a sender that
        // guessed the handshake already knows, so it can acknowledge our data without ever
        // seeing it. The session now starts at once, as it does over TCP.
        use crate::utp::test_wire;
        let (src_dir, packed) = pack_test_torrent(96 * 1024).await;
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let swarm = seeder
            .add_torrent(
                packed.meta.clone(),
                src_dir.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = seeder.udp_addr();
        async fn recv(
            peer: &tokio::net::UdpSocket,
            wait: Duration,
        ) -> Option<test_wire::RawPacket> {
            let mut buf = [0u8; 2048];
            match tokio::time::timeout(wait, peer.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => test_wire::decode(&buf[..n]),
                _ => None,
            }
        }

        // uTP handshake, then a complete BitTorrent handshake as the first data packet.
        peer.send_to(&test_wire::encode(test_wire::SYN, 900, 1, 0, b""), to)
            .await
            .unwrap();
        let syn_ack = recv(&peer, Duration::from_secs(2)).await.unwrap();
        assert_eq!(syn_ack.pkt_type, test_wire::STATE);
        let init_seq = syn_ack.seq_nr;
        let hs = Handshake::new(packed.meta.wire_infohash(), *b"-SP0001-utppeer00000", true);
        peer.send_to(
            &test_wire::encode(
                test_wire::DATA,
                901,
                2,
                init_seq.wrapping_sub(1),
                &hs.encode(),
            ),
            to,
        )
        .await
        .unwrap();

        // Without acknowledging anything, the peer receives our handshake AND the session's
        // opening messages (bitfield, extension handshake, unchoke), and holds a slot.
        let mut payload_by_seq: BTreeMap<u16, usize> = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline
            && payload_by_seq.values().sum::<usize>() <= crate::peer_wire::HANDSHAKE_LEN
        {
            if let Some(pkt) = recv(&peer, Duration::from_millis(100)).await {
                if pkt.pkt_type == test_wire::DATA {
                    payload_by_seq.insert(pkt.seq_nr, pkt.payload.len());
                }
            }
        }
        assert_eq!(payload_by_seq.keys().next(), Some(&init_seq));
        assert!(
            payload_by_seq.values().sum::<usize>() > crate::peer_wire::HANDSHAKE_LEN,
            "session data follows the handshake without any ACK"
        );
        assert_eq!(swarm.stats().await.connected_peers, 1);
        assert_eq!(swarm.peer_slots.lock().unwrap().slots.len(), 1);
        seeder.shutdown().await;
    }

    #[tokio::test]
    async fn bep55_ut_holepunch_relay_connects_peers_over_utp_and_transfers_model() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..64 * 1024u32)
            .map(|i| ((i * 29 + 11) % 251) as u8)
            .collect();
        std::fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = crate::pack::pack_path(
            src.path(),
            &crate::pack::PackOptions {
                override_piece_length: Some(32 * 1024),
                ..crate::pack::PackOptions::default()
            },
        )
        .unwrap();

        // Relay R holds 0 pieces; Seeder B holds all pieces; Leecher A holds 0 pieces.
        // Both A and B connect ONLY to Relay R (never directly to each other).
        let relay = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;

        let relay_dir = tempfile::tempdir().unwrap();
        let leech_dir = tempfile::tempdir().unwrap();
        let cfg = SwarmConfig {
            allow_webseed: false,
            ..SwarmConfig::default()
        };
        let relay_swarm = relay
            .add_torrent(packed.meta.clone(), relay_dir.path(), &[], cfg.clone())
            .await
            .unwrap();
        let seed_swarm = seeder
            .add_torrent(packed.meta.clone(), src.path(), &[], cfg.clone())
            .await
            .unwrap();
        let leech_swarm = leecher
            .add_torrent(packed.meta.clone(), leech_dir.path(), &[], cfg)
            .await
            .unwrap();

        // Connect Seeder B -> Relay R and Leecher A -> Relay R (B does NOT push pieces to R?
        // Wait: R wants pieces too unless we pause R? Even simpler: B has `max_upload_bps`? No,
        // connect B and A to R, and give R a slice filter? Or check that A directly connects to B!)
        seed_swarm.add_peers([relay.tcp_addr()]).await;
        leech_swarm.add_peers([relay.tcp_addr()]).await;

        let wait_relay = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let both_registered = {
                    let m = relay_swarm.holepunch_peers.lock().unwrap();
                    m.get(&seeder.tcp_addr())
                        .is_some_and(|h| h.remote_ext_id > 0)
                        && m.get(&leecher.tcp_addr())
                            .is_some_and(|h| h.remote_ext_id > 0)
                };
                if both_registered {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            wait_relay.is_ok(),
            "both peers must register ut_holepunch with relay"
        );

        // Leecher A asks Relay R to holepunch to Seeder B's address!
        leech_swarm
            .request_holepunch(relay.tcp_addr(), seeder.tcp_addr())
            .await
            .unwrap();

        // Verify Leecher A & Seeder B establish a direct uTP connection (not just via Relay R)
        // AND Leecher A finishes verifying the full model!
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if leech_swarm.stats().await.connected_peers >= 2
                    && seed_swarm.stats().await.connected_peers >= 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("BEP-55 ut_holepunch must connect Leecher A and Seeder B directly over uTP");

        tokio::time::timeout(Duration::from_secs(10), leech_swarm.wait_complete())
            .await
            .expect("model download must complete");
        assert_eq!(
            std::fs::read(leech_dir.path().join("model.gguf")).unwrap(),
            data
        );

        leecher.shutdown().await;
        seeder.shutdown().await;
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn pq_tls13_peer_transport_coexists_with_plaintext_and_enforces_require_and_allowlist() {
        let src = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..64 * 1024u32)
            .map(|i| ((i * 37 + 13) % 251) as u8)
            .collect();
        std::fs::write(src.path().join("model.gguf"), &data).unwrap();
        let packed = crate::pack::pack_path(
            src.path(),
            &crate::pack::PackOptions {
                override_piece_length: Some(32 * 1024),
                ..crate::pack::PackOptions::default()
            },
        )
        .unwrap();

        // 1. Public seeder in `Prefer` mode serves BOTH PQ TLS 1.3 peers AND legacy plaintext peers
        //    on the exact same TCP listen port!
        let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let seed_sw = seeder
            .add_torrent(
                packed.meta.clone(),
                src.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Prefer,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        let tls_leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dst_tls = tempfile::tempdir().unwrap();
        let tls_sw = tls_leecher
            .add_torrent(
                packed.meta.clone(),
                dst_tls.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Prefer,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        tls_sw.add_peers([seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(10), tls_sw.wait_complete())
            .await
            .expect("PQ TLS 1.3 transfer must complete");
        assert!(
            tls_sw.stats().await.encrypted_peers >= 1 && seed_sw.stats().await.encrypted_peers >= 1,
            "Pipe-to-Pipe Prefer transfer must negotiate PQ TLS 1.3"
        );
        assert_eq!(
            std::fs::read(dst_tls.path().join("model.gguf")).unwrap(),
            data
        );

        let plain_leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dst_plain = tempfile::tempdir().unwrap();
        let plain_sw = plain_leecher
            .add_torrent(
                packed.meta.clone(),
                dst_plain.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Plaintext,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        plain_sw.add_peers([seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(10), plain_sw.wait_complete())
            .await
            .expect("plaintext standard BitTorrent client must coexist on same TCP port");
        assert_eq!(plain_sw.stats().await.encrypted_peers, 0);
        assert_eq!(
            std::fs::read(dst_plain.path().join("model.gguf")).unwrap(),
            data
        );

        tls_leecher.shutdown().await;
        plain_leecher.shutdown().await;
        seeder.shutdown().await;

        // 2. Private/team swarm (`Require` + mutual-TLS Ed25519 allowlist):
        //    rejects plaintext AND rejects unauthorized TLS peers, accepts allowlisted peer!
        let priv_seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let allowed_leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let rogue_leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        priv_seeder.set_identity_key(Arc::new(SigningKey::from_bytes(&[0x51u8; 32])));
        allowed_leecher.set_identity_key(Arc::new(SigningKey::from_bytes(&[0x52u8; 32])));
        rogue_leecher.set_identity_key(Arc::new(SigningKey::from_bytes(&[0x53u8; 32])));

        let mut priv_meta = packed.meta.clone();
        priv_meta.is_private = true;
        let mut allow_for_seeder = HashSet::new();
        allow_for_seeder.insert(allowed_leecher.tls_pubkey());
        let _priv_seed_sw = priv_seeder
            .add_torrent(
                priv_meta.clone(),
                src.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Require,
                    allowed_peer_pubkeys: allow_for_seeder,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // Rogue peer with valid PQ TLS 1.3 cert (but NOT in allowlist) MUST fail to download!
        let dst_rogue = tempfile::tempdir().unwrap();
        let rogue_sw = rogue_leecher
            .add_torrent(
                priv_meta.clone(),
                dst_rogue.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Require,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        rogue_sw.add_peers([priv_seeder.tcp_addr()]).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            rogue_sw.stats().await.have_pieces,
            0,
            "unauthorized TLS peer must be rejected by private allowlisted swarm"
        );

        // Allowlisted peer pinning the seeder's Ed25519 pubkey MUST succeed over mutual PQ TLS 1.3!
        let mut allow_for_leecher = HashSet::new();
        allow_for_leecher.insert(priv_seeder.tls_pubkey());
        let dst_ok = tempfile::tempdir().unwrap();
        let ok_sw = allowed_leecher
            .add_torrent(
                priv_meta,
                dst_ok.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    peer_encryption: PeerEncryptionMode::Require,
                    allowed_peer_pubkeys: allow_for_leecher,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();
        ok_sw.add_peers([priv_seeder.tcp_addr()]).await;
        tokio::time::timeout(Duration::from_secs(10), ok_sw.wait_complete())
            .await
            .expect("allowlisted mutual-TLS peer must complete private swarm download");
        assert!(ok_sw.stats().await.encrypted_peers >= 1);
        assert_eq!(
            std::fs::read(dst_ok.path().join("model.gguf")).unwrap(),
            data
        );

        rogue_leecher.shutdown().await;
        allowed_leecher.shutdown().await;
        priv_seeder.shutdown().await;
    }

    #[tokio::test]
    async fn webseed_worker_target_clamps_to_free_cap_on_disabled_lease_without_respawn_livelock() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("model.gguf"), vec![0x42u8; 32 * 1024]).unwrap();
        let packed = crate::pack::pack_path(
            src.path(),
            &crate::pack::PackOptions {
                source: crate::pack::ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "lease-cap-test".into(),
                webseeds: vec!["http://127.0.0.1:9/blobs/".into()],
                override_piece_length: Some(16 * 1024),
                ..Default::default()
            },
        )
        .unwrap();

        let dst = tempfile::tempdir().unwrap();
        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let lease = crate::webseed::WebSeedLease::for_api_url(
            "http://127.0.0.1:9",
            "tok-turbo-1",
            "paid_turbo",
            32,
        )
        .unwrap();
        let sw = node
            .add_torrent(
                packed.meta.clone(),
                dst.path(),
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    allow_insecure_loopback_webseed: true,
                    // Deliberately set high config concurrency (32) to prove disabled-lease
                    // target_webseed_workers still clamps to free_cap (<= 4) so workers and
                    // spawner agree and never livelock.
                    webseed_concurrency: 32,
                    webseed_lease: Some(lease),
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(sw.target_webseed_workers(), 32);
        sw.webseed_client.mark_lease_exhausted();
        assert_eq!(
            sw.target_webseed_workers(),
            4,
            "exhausted lease must clamp target_webseed_workers to free_cap (4)"
        );

        // Rotating to a fresh lease clears the exhausted state and restores Turbo concurrency.
        let fresh = crate::webseed::WebSeedLease::for_api_url(
            "http://127.0.0.1:9",
            "tok-turbo-2",
            "pipe_boost",
            12,
        )
        .unwrap();
        sw.update_webseed_lease(Some(fresh)).await;
        assert_eq!(sw.target_webseed_workers(), 12);

        // Shutting down the swarm MUST immediately reject subsequent `add_peers` / `announce_trackers`
        // calls so evicted swarms never dial peers post-eviction.
        sw.shutdown();
        let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();
        sw.add_peers([probe_addr]).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(120), probe_listener.accept())
                .await
                .is_err(),
            "shut-down swarm must not dial newly added peers"
        );

        node.shutdown().await;
    }

    #[tokio::test]
    async fn fetch_layers_on_stream_handles_duplicate_pieces_root_and_lazy_have_burst() {
        let src = tempfile::tempdir().unwrap();
        let identical = vec![0x77u8; 40 * 1024];
        std::fs::write(src.path().join("dup_a.bin"), &identical).unwrap();
        std::fs::write(src.path().join("dup_b.bin"), &identical).unwrap();
        let packed = crate::pack::pack_path(
            src.path(),
            &crate::pack::PackOptions {
                source: crate::pack::ArchiveSource::Pipe,
                namespace: "acme".into(),
                name: "dup-roots".into(),
                override_piece_length: Some(16 * 1024),
                ..Default::default()
            },
        )
        .unwrap();

        let orig_layers = packed.meta.piece_layers.clone();
        let mut meta = packed.meta.clone();
        meta.piece_layers.clear();
        let root = meta.files[0].pieces_root.unwrap();
        assert_eq!(meta.files[0].pieces_root, meta.files[1].pieces_root);
        let pcount = meta.files[0].piece_count;
        let blocks_per_piece = (meta.piece_length / BLOCK_SIZE as u64) as u32;
        let piece_layer_level = blocks_per_piece.trailing_zeros();
        let wire_hash = meta.wire_infohash();

        let (mut client_stream, mut peer_stream) = tokio::io::duplex(256 * 1024);
        let expected_layer = orig_layers.get(&root).unwrap().clone();
        let peer_task = tokio::spawn(async move {
            let client_hs = read_handshake(&mut peer_stream).await.unwrap();
            let peer_hs = Handshake::new(client_hs.info_hash, *b"-PI0001-PEER00000001", true);
            write_handshake(&mut peer_stream, &peer_hs).await.unwrap();
            // Simulate a lazy-bitfield peer bursting 100 `Have` frames before serving `Hashes`.
            for i in 0..100u32 {
                write_message(&mut peer_stream, &PeerMessage::Have(i))
                    .await
                    .unwrap();
            }
            let req = read_message(&mut peer_stream).await.unwrap();
            match req {
                PeerMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    ..
                } => {
                    assert_eq!(pieces_root, root);
                    assert_eq!(base_layer, piece_layer_level);
                    let mut raw = Vec::with_capacity(expected_layer.len() * 32);
                    for h in &expected_layer {
                        raw.extend_from_slice(h);
                    }
                    write_message(
                        &mut peer_stream,
                        &PeerMessage::Hashes {
                            pieces_root,
                            base_layer,
                            index,
                            length,
                            proof_layers: 0,
                            hashes: raw,
                        },
                    )
                    .await
                    .unwrap();
                }
                other => panic!("expected HashRequest, got {other:?}"),
            }
        });

        let now = Instant::now();
        // Deliberately pass the same `(root, pcount)` twice to verify dedup inside `fetch_layers_on_stream`.
        fetch_layers_on_stream(
            &mut client_stream,
            wire_hash,
            *b"-PI0001-CLNT00000001",
            &mut meta,
            &[(root, pcount), (root, pcount)],
            piece_layer_level,
            now + Duration::from_secs(5),
            now + Duration::from_secs(10),
        )
        .await
        .unwrap();
        peer_task.await.unwrap();
        assert_eq!(
            meta.piece_layers.get(&root),
            Some(&orig_layers[&root]),
            "duplicate pieces_root + >64 lazy Have frames must still yield verified piece layer"
        );
    }
}
