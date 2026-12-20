//! Pure-Rust BEP-29 uTP v1 (Micro Transport Protocol) over `UdpMux`.
//!
//! Provides `UtpSocket` (multiplexed outbound `connect` and inbound `accept`) and `UtpStream`
//! implementing `tokio::io::AsyncRead + AsyncWrite`, with BEP-29 connection ID framing,
//! selective ACKs (SACK extension), out-of-order reassembly, retransmission timeouts, and
//! LEDBAT delay-based congestion control.

use crate::error::{BtError, Result};
use crate::udp_mux::UdpMux;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::ops::Bound;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex};

const UTP_VERSION: u8 = 1;
const ST_DATA: u8 = 0;
const ST_FIN: u8 = 1;
const ST_STATE: u8 = 2;
const ST_RESET: u8 = 3;
const ST_SYN: u8 = 4;

const EXT_NONE: u8 = 0;
const EXT_SACK: u8 = 1;

const HEADER_LEN: usize = 20;
const MAX_PAYLOAD: usize = 1380;
const INITIAL_CWND: u32 = 128 * 1024;
const MIN_CWND: u32 = 3_000;
const MAX_CWND: u32 = 8 * 1024 * 1024;
const RECV_WINDOW: u32 = 4 * 1024 * 1024;
const UTP_DUPLEX_BUF_BYTES: usize = 2 * 1024 * 1024;
const UTP_PKT_CHANNEL_CAP: usize = 4096;
const MAX_IN_FLIGHT_PACKETS: usize = 4096;
const SEND_BURST_PACKETS: usize = 64;
const TARGET_DELAY_US: i64 = 100_000; // 100 ms LEDBAT target queuing delay
const LEDBAT_BASE_DELAY_WINDOW: Duration = Duration::from_secs(120);
const MAX_RETRIES: u32 = 8;
const MAX_ACTIVE_CONNS: usize = 256;
/// Reserve at least 64 slots out of `MAX_ACTIVE_CONNS` exclusively for outbound dials so an
/// inbound flood can never prevent outbound uTP connections.
const MAX_INBOUND_CONNS: usize = 192;
const MAX_CONNS_PER_IP: usize = 8;
const MAX_HALF_OPEN_SYNS: usize = 512;
const MAX_HALF_OPEN_PER_IP: usize = 8;
const HALF_OPEN_TTL: Duration = Duration::from_secs(4);
const MAX_SYN_PER_IP_PER_SEC: u32 = 16;
const MAX_GLOBAL_SYNS_PER_SEC: u32 = 512;
const MAX_SYN_RATE_ENTRIES: usize = 8_192;
const MAX_RECV_BUF_PACKETS: usize = 4096;
/// Out-of-order bytes held across every connection of the process, beyond each connection's
/// own `OUT_OF_ORDER_FLOOR_BYTES`. Each connection may hold about `RECV_WINDOW` past a gap, and
/// a peer can leave the gap open until the idle timeout: without this, `MAX_ACTIVE_CONNS` such
/// peers could pin half a gigabyte. Past it, out-of-order packets are dropped (the sender
/// retransmits them); in-order data is always taken.
const MAX_GLOBAL_OUT_OF_ORDER_BYTES: usize = 64 * 1024 * 1024;
/// Out-of-order bytes every connection may hold whatever the others do, so peers that fill the
/// shared budget cannot turn every other connection's single lost packet into a timeout.
const OUT_OF_ORDER_FLOOR_BYTES: usize = 256 * 1024;
static OUT_OF_ORDER_BYTES: AtomicUsize = AtomicUsize::new(0);

/// One connection's out-of-order bytes: the first `floor` are its own, the rest are charged to
/// a process-wide budget of `cap`; released on drop.
struct OutOfOrderCharge {
    total: &'static AtomicUsize,
    cap: usize,
    floor: usize,
    bytes: usize,
}

impl OutOfOrderCharge {
    fn new(total: &'static AtomicUsize, cap: usize, floor: usize) -> Self {
        Self {
            total,
            cap,
            floor,
            bytes: 0,
        }
    }

    /// Of `bytes` held by this connection, those charged to the shared budget.
    fn shared(&self, bytes: usize) -> usize {
        bytes.saturating_sub(self.floor)
    }

    /// Charge `n` bytes; `in_order` data is charged even past the cap (it leaves at once).
    fn try_add(&mut self, n: usize, in_order: bool) -> bool {
        let extra = self.shared(self.bytes + n) - self.shared(self.bytes);
        if extra > 0 {
            let before = self.total.fetch_add(extra, Ordering::Relaxed);
            if !in_order && before.saturating_add(extra) > self.cap {
                self.total.fetch_sub(extra, Ordering::Relaxed);
                return false;
            }
        }
        self.bytes += n;
        true
    }

    fn release(&mut self, n: usize) {
        let n = n.min(self.bytes);
        let freed = self.shared(self.bytes) - self.shared(self.bytes - n);
        self.bytes -= n;
        self.total.fetch_sub(freed, Ordering::Relaxed);
    }
}

impl Drop for OutOfOrderCharge {
    fn drop(&mut self) {
        self.total
            .fetch_sub(self.shared(self.bytes), Ordering::Relaxed);
    }
}
const UTP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UTP_FIN_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RTO_RETRANSMITS_PER_TICK: usize = 4;
const MAX_FAST_RESENDS_PER_BURST: usize = 8;
const MAX_FAST_RESENDS_PER_PACKET: u8 = 3;
/// Wrong `ack_nr` guesses against half-open entries tolerated per source bucket (IPv4 address /
/// IPv6 /48) within `FAILED_PROMOTION_WINDOW` before new SYNs from that bucket are slowed down.
const MAX_FAILED_PROMOTIONS: u32 = 3;
const FAILED_PROMOTION_WINDOW: Duration = Duration::from_secs(300);
const FAILED_PROMOTION_BLOCK: Duration = Duration::from_secs(600);
const MAX_FAILED_PROMOTION_ENTRIES: usize = 4096;
/// While a bucket is penalized it gets one new half-open handshake per this interval.
///
/// This slows the bucket down; it does not tell senders apart. The source of a UDP packet is
/// forgeable and the one slot per interval goes to whichever SYN arrives first, so a spoofer
/// that keeps sending SYNs in a victim's name takes nearly every slot and the victim's inbound
/// uTP handshakes fail for as long as the spoofer keeps the bucket penalized. That is a
/// refusal of uTP in practice, but a bounded one: TCP is unaffected (our own dialler falls back
/// to TCP after 4 s), and the older cap of `MAX_HALF_OPEN_PER_IP` half-open entries per bucket
/// already let a spoofer crowd a victim out the same way. What the interval does guarantee is
/// that nobody, spoofer included, gets more than one `init_seq` guess per interval against the
/// bucket: ~36 hours of sustained spoofing per expected lucky guess.
const FAILED_PROMOTION_SYN_INTERVAL: Duration = Duration::from_secs(2);
/// SYNs a second from sources the failure table cannot track while it is full of penalized
/// buckets (`PromotionFailureTracker::saturated_until`), shared by all of them. Low enough that
/// a sweeper gains no real guessing rate (about 1000 s per expected blind handshake), high
/// enough that crowding honest peers out of it costs about as much spoofed traffic as the
/// global SYN cap (`MAX_GLOBAL_SYNS_PER_SEC`) already does.
const MAX_UNTRACKED_SYNS_PER_SEC: u32 = 64;

/// The single `ack_nr` a conforming initiator puts in its first packet after our SYN-ACK.
///
/// Our ST_STATE reply to a SYN carries `seq_nr = init_seq` and, like every ST_STATE, does not
/// consume a sequence number: the first ST_DATA we send is numbered `init_seq` as well. An
/// initiator therefore has received nothing numbered `init_seq` yet, and acknowledges the
/// packet before it. That is exactly what the reference implementation does on a SYN-ACK
/// (libutp `utp_process_incoming`, state `CS_SYN_SENT`: `ack_nr = (pk_seq_nr - 1) & 0xFFFF`),
/// what libtorrent does (`m_ack_nr = (ph->seq_nr - 1) & ACK_MASK`), and what our own
/// `run_connection` does when dialling (`expected_recv_seq = seq_nr`, every packet carries
/// `ack_nr = expected_recv_seq - 1`). The BEP-29 prose diagram suggests `ack_nr = seq_nr`, but
/// a peer built that way would be acknowledging data we never sent and could not interoperate
/// with this implementation anyway (`process_acks` rejects ACKs for unsent packets).
/// Accepting both values, as before, halved the off-path guessing space for nothing.
fn expected_first_ack(init_seq: u16) -> u16 {
    init_seq.wrapping_sub(1)
}

struct PromotionFailures {
    window_start: Instant,
    count: u32,
    blocked_until: Option<Instant>,
    /// Last SYN admitted while penalized (see `FAILED_PROMOTION_SYN_INTERVAL`).
    last_penalized_syn: Option<Instant>,
}

/// Counts wrong `ack_nr` guesses against half-open inbound handshakes per normalized source
/// bucket. The 16-bit `init_seq` is the only secret in the handshake and the SYN rate limit is
/// keyed on a spoofable source, so without this an off-path attacker could keep retrying
/// SYN + guess pairs in the name of one victim address until a guess lands. A wrong guess comes
/// from somebody who did not receive our SYN-ACK: `init_seq` is derived from the SYN itself
/// (`InitSeqKey`), so a retransmitted SYN whose half-open entry was evicted or expired gets the
/// same `init_seq` again and an honest initiator's ACK still matches.
struct PromotionFailureTracker {
    entries: HashMap<IpAddr, PromotionFailures>,
    order: VecDeque<IpAddr>,
    /// Until when the table is full of penalized buckets (a wide spoofed-source sweep). Sources
    /// it cannot track meanwhile share one lane of `MAX_UNTRACKED_SYNS_PER_SEC`, or the sweep
    /// would hand a forger the full SYN rate for guesses in any victim's name.
    saturated_until: Option<Instant>,
    /// That shared lane: (start of the current second, SYNs admitted in it).
    untracked_syns: (Option<Instant>, u32),
}

impl PromotionFailureTracker {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            saturated_until: None,
            untracked_syns: (None, 0),
        }
    }

    /// Is the bucket of `raw_ip` currently slowed down?
    fn is_penalized(&self, raw_ip: IpAddr, now: Instant) -> bool {
        if raw_ip.is_loopback() {
            return false;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        self.entries
            .get(&ip)
            .is_some_and(|e| e.blocked_until.is_some_and(|until| now < until))
    }

    /// May a new SYN claiming to come from `raw_ip` open a half-open handshake now? Always for
    /// a bucket in good standing; once per `FAILED_PROMOTION_SYN_INTERVAL` for a penalized one.
    /// While the table is saturated, buckets it does not track share `MAX_UNTRACKED_SYNS_PER_SEC`.
    fn admit_syn(&mut self, raw_ip: IpAddr, now: Instant) -> bool {
        if !self.is_penalized(raw_ip, now) {
            let untracked = !raw_ip.is_loopback()
                && self.saturated_until.is_some_and(|until| now < until)
                && !self
                    .entries
                    .contains_key(&crate::webseed::normalize_rate_limit_ip(raw_ip));
            if !untracked {
                return true;
            }
            let (start, count) = &mut self.untracked_syns;
            if start.is_none_or(|s| now.saturating_duration_since(s) >= Duration::from_secs(1)) {
                *start = Some(now);
                *count = 0;
            }
            if *count >= MAX_UNTRACKED_SYNS_PER_SEC {
                return false;
            }
            *count += 1;
            return true;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let Some(e) = self.entries.get_mut(&ip) else {
            return true;
        };
        if e.last_penalized_syn
            .is_some_and(|last| now.saturating_duration_since(last) < FAILED_PROMOTION_SYN_INTERVAL)
        {
            return false;
        }
        e.last_penalized_syn = Some(now);
        true
    }

    fn record_failure(&mut self, raw_ip: IpAddr, now: Instant) {
        if raw_ip.is_loopback() {
            return;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        if let Some(e) = self.entries.get_mut(&ip) {
            if e.blocked_until.is_some_and(|until| now < until) {
                // Still guessing while slowed down: the slow-down lasts as long as the guessing.
                e.blocked_until = Some(now + FAILED_PROMOTION_BLOCK);
                return;
            }
            if e.blocked_until.is_some()
                || now.saturating_duration_since(e.window_start) >= FAILED_PROMOTION_WINDOW
            {
                e.window_start = now;
                e.count = 0;
                e.blocked_until = None;
                e.last_penalized_syn = None;
            }
            e.count += 1;
            if e.count >= MAX_FAILED_PROMOTIONS {
                e.blocked_until = Some(now + FAILED_PROMOTION_BLOCK);
            }
            return;
        }
        if self.entries.len() >= MAX_FAILED_PROMOTION_ENTRIES && !self.make_room(now) {
            // Every tracked bucket is penalized: a wide spoofed-source sweep. Leave this source
            // untracked rather than refuse everybody, which would hand the sweeper an off switch
            // for inbound uTP; until the sweep stops, untracked sources share one bounded lane
            // (`admit_syn`), so the sweeper's guess rate does not go back up to the global one.
            self.saturated_until = Some(now + FAILED_PROMOTION_BLOCK);
            return;
        }
        self.order.push_back(ip);
        self.entries.insert(
            ip,
            PromotionFailures {
                window_start: now,
                count: 1,
                blocked_until: None,
                last_penalized_syn: None,
            },
        );
    }

    /// Free one slot: expired records first, else the oldest bucket that is not currently
    /// blocked. Blocked buckets are never evicted early (that would reset their guess budget).
    fn make_room(&mut self, now: Instant) -> bool {
        self.entries.retain(|_, e| match e.blocked_until {
            Some(until) => now < until,
            None => now.saturating_duration_since(e.window_start) < FAILED_PROMOTION_WINDOW,
        });
        if self.entries.len() >= MAX_FAILED_PROMOTION_ENTRIES {
            let victim = self.order.iter().copied().find(|ip| {
                self.entries
                    .get(ip)
                    .is_some_and(|e| e.blocked_until.is_none())
            });
            if let Some(ip) = victim {
                self.entries.remove(&ip);
            }
        }
        let entries = &self.entries;
        self.order.retain(|ip| entries.contains_key(ip));
        self.entries.len() < MAX_FAILED_PROMOTION_ENTRIES
    }
}

/// Keyed derivation of the `init_seq` we answer an inbound SYN with: SipHash under a random
/// per-socket key of the SYN's source, connection id and sequence number, and the current
/// `INIT_SEQ_EPOCH`. Unpredictable to an off-path sender, and stable for a retransmitted SYN,
/// so re-creating a half-open entry that was evicted under a SYN flood (or expired) does not
/// change the value the initiator already received and acknowledges (except across an epoch
/// boundary). The epoch keeps a SYN-ACK observed once from being replayable for good.
struct InitSeqKey(std::collections::hash_map::RandomState);

const INIT_SEQ_EPOCH: Duration = Duration::from_secs(64);

impl InitSeqKey {
    fn new() -> Self {
        Self(std::collections::hash_map::RandomState::new())
    }

    fn init_seq(&self, from: SocketAddr, conn_id: u16, syn_seq: u16, since_start: Duration) -> u16 {
        use std::hash::BuildHasher;
        let epoch = since_start.as_secs() / INIT_SEQ_EPOCH.as_secs();
        self.0.hash_one((from, conn_id, syn_seq, epoch)) as u16
    }
}

struct SynRateLimiter {
    per_ip: HashMap<IpAddr, (Instant, u32)>,
    order: VecDeque<IpAddr>,
    global_window: Instant,
    global_count: u32,
}

impl SynRateLimiter {
    fn new() -> Self {
        Self {
            per_ip: HashMap::new(),
            order: VecDeque::new(),
            global_window: Instant::now(),
            global_count: 0,
        }
    }

    fn allow(&mut self, raw_ip: IpAddr) -> bool {
        if raw_ip.is_loopback() {
            return true;
        }
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let now = Instant::now();
        // Check existing per-IP cap first so one flooding IP cannot exhaust the global SYN cap.
        if let Some(entry) = self.per_ip.get_mut(&ip) {
            if now.duration_since(entry.0) >= Duration::from_secs(1) {
                entry.0 = now;
                entry.1 = 0;
            }
            if entry.1 >= MAX_SYN_PER_IP_PER_SEC {
                return false;
            }
        }
        if now.duration_since(self.global_window) >= Duration::from_secs(1) {
            self.global_window = now;
            self.global_count = 0;
        }
        if self.global_count >= MAX_GLOBAL_SYNS_PER_SEC {
            return false;
        }
        if !self.per_ip.contains_key(&ip) {
            // O(1) FIFO ring eviction (no O(8192) retain/min_by_key scans on spoofed SYN floods).
            while self.per_ip.len() >= MAX_SYN_RATE_ENTRIES {
                if let Some(oldest) = self.order.pop_front() {
                    self.per_ip.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(ip);
            self.per_ip.insert(ip, (now, 1));
        } else if let Some(entry) = self.per_ip.get_mut(&ip) {
            entry.1 += 1;
        }
        self.global_count += 1;
        true
    }
}

#[derive(Clone, Debug)]
struct UtpHeader {
    pkt_type: u8,
    conn_id: u16,
    ts_us: u32,
    ts_diff_us: u32,
    wnd_size: u32,
    seq_nr: u16,
    ack_nr: u16,
}

#[derive(Clone, Debug)]
struct UtpPacket {
    hdr: UtpHeader,
    sack: Vec<u8>,
    payload: Vec<u8>,
}

impl UtpPacket {
    fn encode(&self) -> Vec<u8> {
        let extra = if self.sack.is_empty() {
            0
        } else {
            2 + self.sack.len()
        };
        let mut out = Vec::with_capacity(HEADER_LEN + extra + self.payload.len());
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        let ext = if self.sack.is_empty() {
            EXT_NONE
        } else {
            EXT_SACK
        };
        let extra = if self.sack.is_empty() {
            0
        } else {
            2 + self.sack.len()
        };
        out.reserve(HEADER_LEN + extra + self.payload.len());
        out.push((self.hdr.pkt_type << 4) | UTP_VERSION);
        out.push(ext);
        out.extend_from_slice(&self.hdr.conn_id.to_be_bytes());
        out.extend_from_slice(&self.hdr.ts_us.to_be_bytes());
        out.extend_from_slice(&self.hdr.ts_diff_us.to_be_bytes());
        out.extend_from_slice(&self.hdr.wnd_size.to_be_bytes());
        out.extend_from_slice(&self.hdr.seq_nr.to_be_bytes());
        out.extend_from_slice(&self.hdr.ack_nr.to_be_bytes());
        if !self.sack.is_empty() {
            out.push(EXT_NONE);
            out.push(self.sack.len() as u8);
            out.extend_from_slice(&self.sack);
        }
        out.extend_from_slice(&self.payload);
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HEADER_LEN {
            return None;
        }
        let ver = raw[0] & 0x0f;
        let pkt_type = raw[0] >> 4;
        if ver != UTP_VERSION || pkt_type > ST_SYN {
            return None;
        }
        let mut ext = raw[1];
        let hdr = UtpHeader {
            pkt_type,
            conn_id: u16::from_be_bytes([raw[2], raw[3]]),
            ts_us: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ts_diff_us: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
            wnd_size: u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]),
            seq_nr: u16::from_be_bytes([raw[16], raw[17]]),
            ack_nr: u16::from_be_bytes([raw[18], raw[19]]),
        };
        let mut pos = HEADER_LEN;
        let mut sack = Vec::new();
        while ext != EXT_NONE {
            if pos + 2 > raw.len() {
                return None;
            }
            let next_ext = raw[pos];
            let ext_len = raw[pos + 1] as usize;
            pos += 2;
            if pos + ext_len > raw.len() {
                return None;
            }
            if ext == EXT_SACK {
                sack = raw[pos..pos + ext_len].to_vec();
            }
            pos += ext_len;
            ext = next_ext;
        }
        Some(Self {
            hdr,
            sack,
            payload: raw[pos..].to_vec(),
        })
    }
}

/// Async reliable uTP stream implementing `AsyncRead + AsyncWrite`.
///
/// The address of an inbound stream is only as trustworthy as the handshake: the remote echoed
/// our random 16-bit `init_seq` (see `expected_first_ack`). Acknowledging our data later proves
/// nothing more, because our first data packet is numbered `init_seq`, which a sender that
/// guessed the handshake already knows.
pub struct UtpStream {
    peer_addr: SocketAddr,
    inner: DuplexStream,
    /// Dropped alongside `UtpStream` to notify `run_connection` immediately even while
    /// `peer_wnd == 0` or `in_flight` is full (preventing zero-window inbound slot pinning).
    _local_drop_tx: oneshot::Sender<()>,
}

impl UtpStream {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

impl AsyncRead for UtpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for UtpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type ConnKey = (SocketAddr, u16);

struct HalfOpenSyn {
    send_id: u16,
    init_seq: u16,
    next_recv: u16,
    ts_diff: u32,
    created_at: Instant,
}

struct InFlight {
    packet: UtpPacket,
    sent_at: Instant,
    retries: u32,
    fast_resent_at: Option<Instant>,
    fast_resends: u8,
}

static NEXT_CONN_TOKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

type ConnTable = Arc<RwLock<HashMap<ConnKey, (u64, mpsc::Sender<UtpPacket>)>>>;

fn remove_conn_if_token(conns: &ConnTable, mux: &Arc<UdpMux>, key: ConnKey, token: u64) {
    let mut map = conns.write().unwrap_or_else(|e| e.into_inner());
    if map.get(&key).is_some_and(|(t, _)| *t == token) {
        map.remove(&key);
        mux.unregister_utp_conn(key);
    }
}

/// Ensures an outbound `connect` cleans up its registered connection slot and driver task if the
/// connect future is cancelled or times out before returning `Ok(UtpStream)`.
struct ConnectCleanupGuard {
    conns: ConnTable,
    mux: Arc<UdpMux>,
    key: ConnKey,
    token: u64,
    task: Option<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl ConnectCleanupGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for ConnectCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Some(h) = self.task.take() {
                h.abort();
            }
            remove_conn_if_token(&self.conns, &self.mux, self.key, self.token);
        }
    }
}

/// Multiplexed uTP listener and dialer running over a shared `UdpMux`.
pub struct UtpSocket {
    mux: Arc<UdpMux>,
    epoch: Instant,
    conns: ConnTable,
    accept_rx: Mutex<mpsc::Receiver<UtpStream>>,
    dispatch_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl UtpSocket {
    pub fn new(mux: Arc<UdpMux>, mut utp_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>) -> Arc<Self> {
        let epoch = Instant::now();
        let conns: ConnTable = Arc::new(RwLock::new(HashMap::new()));
        let (accept_tx, accept_rx) = mpsc::channel(128);

        let conns_clone = conns.clone();
        let mux_clone = mux.clone();
        let handle = tokio::spawn(async move {
            let mut syn_rates = SynRateLimiter::new();
            let mut promo_failures = PromotionFailureTracker::new();
            let init_seq_key = InitSeqKey::new();
            let mut half_open: HashMap<ConnKey, HalfOpenSyn> = HashMap::new();
            let mut half_open_order: VecDeque<ConnKey> = VecDeque::new();
            while let Some((from, raw)) = utp_rx.recv().await {
                let Some(pkt) = UtpPacket::decode(&raw) else {
                    continue;
                };
                if pkt.hdr.pkt_type == ST_SYN {
                    let now_inst = Instant::now();
                    // A source bucket that recently produced wrong handshake guesses gets only
                    // a trickle of new half-open entries (and SYN-ACK reflections) for a while.
                    if !promo_failures.admit_syn(from.ip(), now_inst) {
                        continue;
                    }
                    if !syn_rates.allow(from.ip()) {
                        continue;
                    }
                    if half_open.len() >= MAX_HALF_OPEN_SYNS / 2
                        || half_open_order.len() > MAX_HALF_OPEN_SYNS * 2
                    {
                        half_open
                            .retain(|_, h| now_inst.duration_since(h.created_at) < HALF_OPEN_TTL);
                        half_open_order.retain(|k| half_open.contains_key(k));
                    }
                    let recv_id = pkt.hdr.conn_id.wrapping_add(1);
                    let send_id = pkt.hdr.conn_id;
                    let key = (from, recv_id);

                    // Retransmitted ST_SYN for an existing half-open entry: re-reply ST_STATE with same init_seq.
                    if let Some(existing) = half_open.get(&key) {
                        if now_inst.duration_since(existing.created_at) < HALF_OPEN_TTL {
                            let syn_ack = UtpPacket {
                                hdr: UtpHeader {
                                    pkt_type: ST_STATE,
                                    conn_id: existing.send_id,
                                    ts_us: now_us(epoch),
                                    ts_diff_us: existing.ts_diff,
                                    wnd_size: RECV_WINDOW,
                                    seq_nr: existing.init_seq,
                                    ack_nr: pkt.hdr.seq_nr,
                                },
                                sack: Vec::new(),
                                payload: Vec::new(),
                            };
                            let _ = mux_clone.try_send_to(&syn_ack.encode(), from);
                            continue;
                        }
                        half_open.remove(&key);
                    }

                    let from_bucket = crate::webseed::normalize_rate_limit_ip(from.ip());
                    let same_ip_half_open = if from.ip().is_loopback() {
                        0
                    } else {
                        half_open
                            .keys()
                            .filter(|(a, _)| {
                                crate::webseed::normalize_rate_limit_ip(a.ip()) == from_bucket
                            })
                            .count()
                    };
                    if same_ip_half_open >= MAX_HALF_OPEN_PER_IP {
                        continue;
                    }
                    // O(1) FIFO ring eviction when `half_open` is full so spoofed SYNs never
                    // black out legitimate inbound uTP handshakes.
                    while half_open.len() >= MAX_HALF_OPEN_SYNS {
                        if let Some(oldest_key) = half_open_order.pop_front() {
                            half_open.remove(&oldest_key);
                        } else {
                            break;
                        }
                    }
                    {
                        let map = conns_clone.read().unwrap_or_else(|e| e.into_inner());
                        let same_ip_conns = if from.ip().is_loopback() {
                            0
                        } else {
                            map.keys()
                                .filter(|(a, _)| {
                                    crate::webseed::normalize_rate_limit_ip(a.ip()) == from_bucket
                                })
                                .count()
                        };
                        if map.contains_key(&key)
                            || map.len() >= MAX_INBOUND_CONNS
                            || same_ip_conns >= MAX_CONNS_PER_IP
                        {
                            continue;
                        }
                    }

                    // Keep unconfirmed inbound ST_SYN in a tiny half-open table (no 2 MiB duplex,
                    // no spawned task, no accept_tx/SwarmNode permit consumed) until the peer proves
                    // IP ownership by echoing our secret-keyed init_seq in a post-SYN packet.
                    let init_seq = init_seq_key.init_seq(
                        from,
                        pkt.hdr.conn_id,
                        pkt.hdr.seq_nr,
                        now_inst.saturating_duration_since(epoch),
                    );
                    let next_recv = pkt.hdr.seq_nr.wrapping_add(1);
                    let ts_diff = now_us(epoch).wrapping_sub(pkt.hdr.ts_us);
                    half_open_order.push_back(key);
                    half_open.insert(
                        key,
                        HalfOpenSyn {
                            send_id,
                            init_seq,
                            next_recv,
                            ts_diff,
                            created_at: now_inst,
                        },
                    );
                    let syn_ack = UtpPacket {
                        hdr: UtpHeader {
                            pkt_type: ST_STATE,
                            conn_id: send_id,
                            ts_us: now_us(epoch),
                            ts_diff_us: ts_diff,
                            wnd_size: RECV_WINDOW,
                            seq_nr: init_seq,
                            ack_nr: pkt.hdr.seq_nr,
                        },
                        sack: Vec::new(),
                        payload: Vec::new(),
                    };
                    let _ = mux_clone.try_send_to(&syn_ack.encode(), from);
                    continue;
                }

                // Route non-SYN packet to existing connection by (from, conn_id)
                let key = (from, pkt.hdr.conn_id);
                let tx_opt = {
                    let map = conns_clone.read().unwrap_or_else(|e| e.into_inner());
                    map.get(&key).map(|(_, tx)| tx.clone())
                };
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send(pkt);
                    continue;
                }

                // Promote half-open inbound SYN only once peer proves reachability with a valid
                // post-SYN ST_DATA or ST_STATE acknowledging our random ST_STATE seq_nr.
                // SECURITY: Always remove the half-open entry on the first non-matching guess so
                // an off-path attacker cannot sweep all 65,536 16-bit `init_seq` values, accept
                // exactly ONE `ack_nr` (see `expected_first_ack`), and charge every wrong guess
                // to the claimed source bucket so retries cannot continue indefinitely.
                if let Some(pending) = half_open.remove(&key) {
                    if pending.created_at.elapsed() >= HALF_OPEN_TTL {
                        continue;
                    }
                    if pkt.hdr.ack_nr != expected_first_ack(pending.init_seq) {
                        promo_failures.record_failure(from.ip(), Instant::now());
                        continue;
                    }
                    if pkt.hdr.pkt_type != ST_DATA && pkt.hdr.pkt_type != ST_STATE {
                        continue;
                    }
                    let Ok(accept_permit) = accept_tx.try_reserve() else {
                        continue;
                    };
                    let (pkt_tx, pkt_rx) = mpsc::channel(UTP_PKT_CHANNEL_CAP);
                    let conn_token = NEXT_CONN_TOKEN.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut map = conns_clone.write().unwrap_or_else(|e| e.into_inner());
                        let from_bucket = crate::webseed::normalize_rate_limit_ip(from.ip());
                        let same_ip_conns = if from.ip().is_loopback() {
                            0
                        } else {
                            map.keys()
                                .filter(|(a, _)| {
                                    crate::webseed::normalize_rate_limit_ip(a.ip()) == from_bucket
                                })
                                .count()
                        };
                        if map.contains_key(&key)
                            || map.len() >= MAX_INBOUND_CONNS
                            || same_ip_conns >= MAX_CONNS_PER_IP
                        {
                            continue;
                        }
                        let _ = pkt_tx.try_send(pkt);
                        map.insert(key, (conn_token, pkt_tx));
                        mux_clone.register_utp_conn(key);
                    }

                    let (app_stream, driver_stream) = tokio::io::duplex(UTP_DUPLEX_BUF_BYTES);
                    let (local_drop_tx, local_drop_rx) = oneshot::channel();
                    let c_map = conns_clone.clone();
                    let c_mux = mux_clone.clone();
                    tokio::spawn(async move {
                        run_connection(
                            c_mux,
                            epoch,
                            from,
                            key,
                            conn_token,
                            pending.send_id,
                            pending.init_seq,
                            pending.next_recv,
                            pending.ts_diff,
                            pkt_rx,
                            driver_stream,
                            local_drop_rx,
                            None,
                            c_map,
                        )
                        .await;
                    });
                    accept_permit.send(UtpStream {
                        peer_addr: from,
                        inner: app_stream,
                        _local_drop_tx: local_drop_tx,
                    });
                }
            }
        });

        Arc::new(Self {
            mux,
            epoch,
            conns,
            accept_rx: Mutex::new(accept_rx),
            dispatch_task: Mutex::new(Some(handle)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.mux.local_addr()
    }

    /// Accept the next inbound uTP peer connection.
    pub async fn accept(&self) -> Option<UtpStream> {
        self.accept_rx.lock().await.recv().await
    }

    /// Dial a remote peer over BEP-29 uTP with timeout.
    pub async fn connect(&self, peer: SocketAddr, timeout: Duration) -> Result<UtpStream> {
        let peer = crate::udp_mux::canonicalize_udp_addr(peer);
        let (pkt_tx, pkt_rx) = mpsc::channel(UTP_PKT_CHANNEL_CAP);
        let conn_token = NEXT_CONN_TOKEN.fetch_add(1, Ordering::Relaxed);
        let (recv_id, send_id, key) = {
            let mut map = self.conns.write().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_ACTIVE_CONNS {
                return Err(BtError::Protocol("uTP connection limit reached".into()));
            }
            let mut chosen = None;
            for _ in 0..16 {
                let rid: u16 = rand::random();
                let k = (peer, rid);
                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(k) {
                    e.insert((conn_token, pkt_tx));
                    self.mux.register_utp_conn(k);
                    chosen = Some((rid, rid.wrapping_add(1), k));
                    break;
                }
            }
            chosen.ok_or_else(|| BtError::Protocol("uTP conn_id collision".into()))?
        };
        let mut guard = ConnectCleanupGuard {
            conns: self.conns.clone(),
            mux: self.mux.clone(),
            key,
            token: conn_token,
            task: None,
            armed: true,
        };

        let (app_stream, driver_stream) = tokio::io::duplex(UTP_DUPLEX_BUF_BYTES);
        let (local_drop_tx, local_drop_rx) = oneshot::channel();
        let (connected_tx, connected_rx) = oneshot::channel();
        // Randomize initial outbound SYN sequence number (RFC 6528 / anti-off-path reset).
        let syn_seq: u16 = rand::random();
        let syn_pkt = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_SYN,
                conn_id: recv_id,
                ts_us: now_us(self.epoch),
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr: syn_seq,
                ack_nr: 0,
            },
            sack: Vec::new(),
            payload: Vec::new(),
        };

        let mux = self.mux.clone();
        let conns = self.conns.clone();
        let epoch = self.epoch;
        let driver = tokio::spawn(async move {
            run_connection(
                mux,
                epoch,
                peer,
                key,
                conn_token,
                send_id,
                syn_seq.wrapping_add(1),
                0,
                0,
                pkt_rx,
                driver_stream,
                local_drop_rx,
                Some((syn_pkt, connected_tx)),
                conns,
            )
            .await;
        });
        guard.task = Some(driver);

        match tokio::time::timeout(timeout, connected_rx).await {
            Ok(Ok(Ok(()))) => {
                guard.disarm();
                Ok(UtpStream {
                    peer_addr: peer,
                    inner: app_stream,
                    _local_drop_tx: local_drop_tx,
                })
            }
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(BtError::Protocol("uTP connection aborted".into())),
            Err(_) => Err(BtError::Protocol(format!(
                "uTP connect to {peer} timed out"
            ))),
        }
    }

    pub async fn shutdown(&self) {
        if let Some(h) = self.dispatch_task.lock().await.take() {
            h.abort();
        }
        // Dropping senders closes `pkt_rx` on all active `run_connection` tasks immediately, and
        // unregistering every connection key prevents stale entries from leaking inside `UdpMux`.
        let keys: Vec<ConnKey> = self
            .conns
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(k, _)| k)
            .collect();
        for key in keys {
            self.mux.unregister_utp_conn(key);
        }
    }
    pub fn shutdown_sync(&self) {
        if let Ok(mut guard) = self.dispatch_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        // Dropping senders closes `pkt_rx` on all active `run_connection` tasks immediately, and
        // unregistering every connection key prevents stale entries from leaking inside `UdpMux`.
        let keys: Vec<ConnKey> = self
            .conns
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(k, _)| k)
            .collect();
        for key in keys {
            self.mux.unregister_utp_conn(key);
        }
    }
}

impl Drop for UtpSocket {
    fn drop(&mut self) {
        self.shutdown_sync();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_connection(
    mux: Arc<UdpMux>,
    epoch: Instant,
    peer: SocketAddr,
    key: ConnKey,
    conn_token: u64,
    send_id: u16,
    mut next_send_seq: u16,
    mut expected_recv_seq: u16,
    mut last_ts_diff: u32,
    mut pkt_rx: mpsc::Receiver<UtpPacket>,
    app: DuplexStream,
    mut local_drop_rx: oneshot::Receiver<()>,
    mut pending_syn: Option<(UtpPacket, oneshot::Sender<Result<()>>)>,
    conns: ConnTable,
) {
    let (mut app_read, mut app_write) = tokio::io::split(app);
    let mut connected = pending_syn.is_none();
    // Inbound connections (`pending_syn.is_none()`) are ONLY promoted from `half_open` after the
    // peer proves reachability with a valid post-SYN packet acknowledging our random `init_seq`.
    // Outbound connections start unconfirmed until the peer replies with our exact `syn_seq`.
    let mut peer_confirmed = pending_syn.is_none();
    let mut last_activity = Instant::now();
    if let Some((ref mut syn_pkt, _)) = pending_syn {
        syn_pkt.hdr.ts_us = now_us(epoch);
        let _ = mux.send_to(&syn_pkt.encode(), peer).await;
    }
    let mut syn_sent_at = Instant::now();
    let mut syn_retries = 0u32;
    let mut syn_rto = Duration::from_millis(200);

    let mut in_flight: BTreeMap<u16, InFlight> = BTreeMap::new();
    let mut in_flight_bytes: u32 = 0;
    let mut recv_buf: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    let mut recv_buf_charge = OutOfOrderCharge::new(
        &OUT_OF_ORDER_BYTES,
        MAX_GLOBAL_OUT_OF_ORDER_BYTES,
        OUT_OF_ORDER_FLOOR_BYTES,
    );
    let mut deliver_buf: VecDeque<u8> = VecDeque::new();
    let mut app_write_closed = false;
    let mut app_write_shutdown = false;
    let mut peer_wnd: u32 = RECV_WINDOW;
    let mut last_advertised_wnd: u32 = RECV_WINDOW;
    let mut zero_wnd_probe_at: Option<Instant> = None;
    let mut zero_wnd_probe_interval = Duration::from_millis(250);
    let mut cwnd: u32 = INITIAL_CWND;
    let mut base_delay_us: Option<(u32, Instant)> = None;
    let mut srtt_ms: Option<f64> = None;
    let mut rttvar_ms: f64 = 0.0;
    let mut rto = Duration::from_millis(200);
    let mut loss_recover_seq: Option<u16> = None;
    let mut last_loss_backoff_at: Option<Instant> = None;
    let mut last_ack_nr: Option<u16> = None;
    let mut dup_ack_count: u32 = 0;

    let mut local_eof = false;
    let mut local_eof_at: Option<Instant> = None;
    let mut local_dropped = false;
    let mut local_dropped_at: Option<Instant> = None;
    let mut remote_eof = false;
    let mut remote_fin_seq: Option<u16> = None;
    let mut read_scratch = vec![0u8; SEND_BURST_PACKETS * MAX_PAYLOAD];
    let mut tx_scratch = Vec::with_capacity(HEADER_LEN + MAX_PAYLOAD);
    let mut tx_batch_buf = Vec::with_capacity(SEND_BURST_PACKETS * (HEADER_LEN + MAX_PAYLOAD));
    let mut tx_batch_ranges: Vec<(usize, usize)> = Vec::with_capacity(SEND_BURST_PACKETS);
    let mut unacked_in_order: u8 = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(20));

    let cur_wnd = |deliver_len: usize, recv_bytes: usize| -> u32 {
        RECV_WINDOW.saturating_sub(deliver_len.saturating_add(recv_bytes) as u32)
    };

    loop {
        if remote_eof
            && (deliver_buf.is_empty() || app_write_closed)
            && local_eof
            && in_flight.is_empty()
        {
            break;
        }
        let eff_wnd = if peer_wnd == 0 {
            0
        } else {
            cwnd.min(peer_wnd).max(MAX_PAYLOAD as u32)
        };
        let can_send = connected
            && !local_eof
            && peer_wnd > 0
            && in_flight_bytes < eff_wnd
            && in_flight.len() < MAX_IN_FLIGHT_PACKETS;
        let read_limit = if can_send {
            let byte_room = (eff_wnd - in_flight_bytes) as usize;
            let pkt_room = (MAX_IN_FLIGHT_PACKETS - in_flight.len()) * MAX_PAYLOAD;
            byte_room
                .min(pkt_room)
                .min(read_scratch.len())
                .max(MAX_PAYLOAD)
        } else {
            MAX_PAYLOAD
        };
        let can_deliver = !deliver_buf.is_empty() && !app_write_closed;

        tokio::select! {
            _ = &mut local_drop_rx, if !local_dropped => {
                local_dropped = true;
                local_dropped_at = Some(Instant::now());
                app_write_closed = true;
                deliver_buf.clear();
                remote_eof = true;
                // Tear down immediately when the remote cannot accept our FIN/data (`peer_wnd == 0`)
                // or has not yet confirmed its source address (prevents zero-window inbound eclipse
                // bypassing `SwarmNode` handshake eviction). When `peer_wnd > 0`, keep running briefly
                // so any buffered writes in `app_read` can finish draining into `ST_DATA` + `ST_FIN`.
                if !peer_confirmed || peer_wnd == 0 {
                    if peer_confirmed {
                        let rst = UtpPacket {
                            hdr: UtpHeader {
                                pkt_type: ST_RESET,
                                conn_id: send_id,
                                ts_us: now_us(epoch),
                                ts_diff_us: last_ts_diff,
                                wnd_size: 0,
                                seq_nr: next_send_seq,
                                ack_nr: expected_recv_seq.wrapping_sub(1),
                            },
                            sack: Vec::new(),
                            payload: Vec::new(),
                        };
                        rst.encode_into(&mut tx_scratch);
                        let _ = mux.send_to(&tx_scratch, peer).await;
                    }
                    break;
                }
            }

            maybe_pkt = pkt_rx.recv() => {
                let Some(first_pkt) = maybe_pkt else { break };
                // Drain up to 64 immediately queued UDP packets in one turn so bursty gigabit
                // streams process multiple DATA/ACK frames per select! and emit ONE cumulative ACK
                // at the end of the burst.
                let mut burst = Vec::with_capacity(64);
                burst.push(first_pkt);
                while burst.len() < 64 {
                    match pkt_rx.try_recv() {
                        Ok(p) => burst.push(p),
                        Err(_) => break,
                    }
                }
                let mut need_ack = false;
                let mut abort_conn = false;
                let mut highest_sacked: Option<u16> = None;
                let mut trigger_dup_fast_resend: Option<u16> = None;
                let now = now_us(epoch);
                for pkt in burst {
                    if pkt.hdr.pkt_type == ST_RESET {
                        if !is_valid_utp_reset(
                            connected,
                            &pkt,
                            next_send_seq,
                            expected_recv_seq,
                            &in_flight,
                        ) {
                            continue;
                        }
                        if let Some((_, tx)) = pending_syn.take() {
                            let _ = tx.send(Err(BtError::Protocol("uTP peer sent ST_RESET".into())));
                        }
                        abort_conn = true;
                        break;
                    }
                    // Complete outbound SYN handshake ONLY on ST_STATE acknowledging our exact
                    // randomized `syn_seq`. Ignoring reordered ST_DATA packets arriving before
                    // SYN-ACK prevents latching `expected_recv_seq` onto a later packet.
                    if let Some((ref syn_pkt, _)) = pending_syn {
                        if pkt.hdr.ack_nr != syn_pkt.hdr.seq_nr || pkt.hdr.pkt_type != ST_STATE {
                            continue;
                        }
                        if let Some((_, tx)) = pending_syn.take() {
                            connected = true;
                            expected_recv_seq = pkt.hdr.seq_nr;
                            need_ack = true;
                            if syn_retries == 0 {
                                update_rtt(&mut srtt_ms, &mut rttvar_ms, &mut rto, syn_sent_at.elapsed());
                            }
                            let _ = tx.send(Ok(()));
                        }
                    }

                    peer_confirmed = true;
                    last_ts_diff = now.wrapping_sub(pkt.hdr.ts_us);
                    peer_wnd = pkt.hdr.wnd_size;
                    if peer_wnd == 0 && local_dropped {
                        let rst = UtpPacket {
                            hdr: UtpHeader {
                                pkt_type: ST_RESET,
                                conn_id: send_id,
                                ts_us: now_us(epoch),
                                ts_diff_us: last_ts_diff,
                                wnd_size: 0,
                                seq_nr: next_send_seq,
                                ack_nr: expected_recv_seq.wrapping_sub(1),
                            },
                            sack: Vec::new(),
                            payload: Vec::new(),
                        };
                        rst.encode_into(&mut tx_scratch);
                        let _ = mux.send_to(&tx_scratch, peer).await;
                        abort_conn = true;
                        break;
                    }
                    if peer_wnd > 0 {
                        zero_wnd_probe_at = None;
                        zero_wnd_probe_interval = Duration::from_millis(250);
                    }

                    // Process cumulative ACK and SACK bitmask bounded strictly to sent packets
                    let ack_now = Instant::now();
                    let (acked_bytes, rtt_sample, pkt_max_sacked) = process_acks_with_rtt(
                        &mut in_flight,
                        &mut in_flight_bytes,
                        pkt.hdr.ack_nr,
                        next_send_seq,
                        &pkt.sack,
                        ack_now,
                    );
                    if let Some(sacked) = pkt_max_sacked {
                        highest_sacked = Some(match highest_sacked {
                            Some(prev) if (sacked.wrapping_sub(prev) as i16) > 0 => sacked,
                            Some(prev) => prev,
                            None => sacked,
                        });
                    }
                    if acked_bytes > 0 {
                        last_ack_nr = Some(pkt.hdr.ack_nr);
                        dup_ack_count = 0;
                    } else if pkt.hdr.pkt_type == ST_STATE && !in_flight.is_empty() {
                        if last_ack_nr == Some(pkt.hdr.ack_nr) {
                            dup_ack_count = dup_ack_count.saturating_add(1);
                            if dup_ack_count >= 3 {
                                trigger_dup_fast_resend = Some(pkt.hdr.ack_nr.wrapping_add(1));
                                dup_ack_count = 0;
                            }
                        } else {
                            last_ack_nr = Some(pkt.hdr.ack_nr);
                            dup_ack_count = 1;
                        }
                    }
                    let mut made_progress = acked_bytes > 0;
                    if acked_bytes > 0
                        && (in_flight.is_empty()
                            || loss_recover_seq
                                .is_some_and(|rec| (pkt.hdr.ack_nr.wrapping_sub(rec) as i16) >= 0))
                    {
                        loss_recover_seq = None;
                    }
                    if let Some(sample) = rtt_sample {
                        update_rtt(&mut srtt_ms, &mut rttvar_ms, &mut rto, sample);
                    }
                    if acked_bytes > 0 && pkt.hdr.ts_diff_us != 0 {
                        update_ledbat(&mut cwnd, &mut base_delay_us, pkt.hdr.ts_diff_us, acked_bytes);
                    }

                    match pkt.hdr.pkt_type {
                        ST_DATA => {
                            let seq = pkt.hdr.seq_nr;
                            let after_fin = remote_eof
                                || remote_fin_seq
                                    .is_some_and(|fin| (seq.wrapping_sub(fin) as i16) >= 0);
                            let diff = seq.wrapping_sub(expected_recv_seq) as i16;
                            let is_in_order = diff == 0;
                            // Reserve the +64 KiB headroom exclusively for in-order gap-filling
                            // packets so out-of-order arrivals can never exhaust the byte budget
                            // and deadlock retransmission of `expected_recv_seq`.
                            let buf_limit = if is_in_order {
                                (RECV_WINDOW as usize).saturating_add(64 * 1024)
                            } else {
                                RECV_WINDOW as usize
                            };
                            if !after_fin
                                && diff >= 0
                                && (diff as usize) < MAX_RECV_BUF_PACKETS
                                && (recv_buf.contains_key(&seq)
                                    || (recv_buf.len() < MAX_RECV_BUF_PACKETS
                                        && deliver_buf
                                            .len()
                                            .saturating_add(recv_buf_charge.bytes)
                                            .saturating_add(pkt.payload.len())
                                            <= buf_limit))
                            {
                                if let std::collections::btree_map::Entry::Vacant(e) =
                                    recv_buf.entry(seq)
                                {
                                    if recv_buf_charge.try_add(pkt.payload.len(), is_in_order) {
                                        if !pkt.payload.is_empty() && !app_write_closed {
                                            made_progress = true;
                                        }
                                        e.insert(pkt.payload);
                                    }
                                }
                                while let Some(chunk) = recv_buf.remove(&expected_recv_seq) {
                                    recv_buf_charge.release(chunk.len());
                                    expected_recv_seq = expected_recv_seq.wrapping_add(1);
                                    if !chunk.is_empty() && !app_write_closed {
                                        deliver_buf.extend(chunk);
                                    }
                                }
                                if remote_fin_seq == Some(expected_recv_seq) {
                                    expected_recv_seq = expected_recv_seq.wrapping_add(1);
                                    remote_eof = true;
                                    for (_, leftover) in std::mem::take(&mut recv_buf) {
                                        recv_buf_charge.release(leftover.len());
                                    }
                                    if deliver_buf.is_empty() && !app_write_shutdown {
                                        app_write_shutdown = true;
                                        let _ = app_write.shutdown().await;
                                    }
                                }
                            }
                            // Standard BEP-29/RFC 5681 delayed ACK: ACK every 2nd consecutive in-order
                            // data packet (coalesced once per received burst), or immediately on
                            // out-of-order/SACK/FIN.
                            unacked_in_order = unacked_in_order.saturating_add(1);
                            if !is_in_order
                                || !recv_buf.is_empty()
                                || remote_eof
                                || unacked_in_order >= 2
                            {
                                need_ack = true;
                            }
                        }
                        ST_FIN => {
                            if !remote_eof {
                                let seq = pkt.hdr.seq_nr;
                                let diff = seq.wrapping_sub(expected_recv_seq) as i16;
                                if diff >= 0 && (diff as usize) <= MAX_RECV_BUF_PACKETS {
                                    let accept_fin = match remote_fin_seq {
                                        None => true,
                                        Some(prev) => (seq.wrapping_sub(prev) as i16) < 0,
                                    };
                                    if accept_fin {
                                        remote_fin_seq = Some(seq);
                                        let to_prune: Vec<u16> = recv_buf
                                            .keys()
                                            .copied()
                                            .filter(|&s| (s.wrapping_sub(seq) as i16) >= 0)
                                            .collect();
                                        for k in to_prune {
                                            if let Some(chunk) = recv_buf.remove(&k) {
                                                recv_buf_charge.release(chunk.len());
                                            }
                                        }
                                    }
                                }
                                if remote_fin_seq == Some(expected_recv_seq) {
                                    expected_recv_seq = expected_recv_seq.wrapping_add(1);
                                    remote_eof = true;
                                    for (_, leftover) in std::mem::take(&mut recv_buf) {
                                        recv_buf_charge.release(leftover.len());
                                    }
                                    if deliver_buf.is_empty() && !app_write_shutdown {
                                        app_write_shutdown = true;
                                        let _ = app_write.shutdown().await;
                                    }
                                }
                            }
                            need_ack = true;
                        }
                        ST_STATE => {}
                        _ => {}
                    }
                    // SECURITY: Refresh `last_activity` only on actual forward progress (acked
                    // outbound bytes or newly accepted non-empty in-window data before local close)
                    // so duplicate/empty ST_DATA or ST_STATE floods can never pin `conns` slots.
                    if made_progress {
                        last_activity = Instant::now();
                    }
                }
                if abort_conn {
                    break;
                }
                // BEP-29 / RFC 6675 SACK + 3-dup-ACK fast resend: recover dropped packets in
                // ~1 RTT instead of stalling for a full RTO timer, while capping resends per
                // burst and applying at most one `cwnd` halving per recovery window.
                if peer_confirmed
                    && peer_wnd > 0
                    && !in_flight.is_empty()
                    && (highest_sacked.is_some() || trigger_dup_fast_resend.is_some())
                {
                    let fr_now = Instant::now();
                    let fr_cooldown = Duration::from_secs_f64(
                        (srtt_ms.unwrap_or(20.0) / 1000.0).clamp(0.005, 0.25),
                    );
                    let mut fast_resent = 0usize;
                    tx_batch_buf.clear();
                    tx_batch_ranges.clear();
                    'fr_scan: for span in send_order_spans(next_send_seq) {
                        for (&seq, entry) in in_flight.range_mut(span) {
                            let sacked_past = highest_sacked
                                .is_some_and(|hs| (hs.wrapping_sub(seq) as i16) >= 3);
                            let dup_target = trigger_dup_fast_resend == Some(seq);
                            if !sacked_past && !dup_target {
                                continue;
                            }
                            if entry.fast_resends >= MAX_FAST_RESENDS_PER_PACKET
                                || entry
                                    .fast_resent_at
                                    .is_some_and(|t| fr_now.saturating_duration_since(t) < fr_cooldown)
                            {
                                continue;
                            }
                            let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                            entry.packet.hdr.ts_us = now_us(epoch);
                            entry.packet.hdr.ts_diff_us = last_ts_diff;
                            entry.packet.hdr.wnd_size = wnd_now;
                            entry.packet.hdr.ack_nr = expected_recv_seq.wrapping_sub(1);
                            last_advertised_wnd = wnd_now;
                            entry.packet.encode_into(&mut tx_scratch);
                            let start = tx_batch_buf.len();
                            tx_batch_buf.extend_from_slice(&tx_scratch);
                            tx_batch_ranges.push((start, tx_batch_buf.len()));
                            // Do NOT reset `entry.sent_at` on fast resend so RTO and `MAX_RETRIES`
                            // continue to bound permanently lost or spoofed packets.
                            entry.fast_resent_at = Some(fr_now);
                            entry.fast_resends = entry.fast_resends.saturating_add(1);
                            fast_resent += 1;
                            if fast_resent >= MAX_FAST_RESENDS_PER_BURST {
                                break 'fr_scan;
                            }
                        }
                    }
                    if !tx_batch_ranges.is_empty() {
                        let slices: Vec<&[u8]> = tx_batch_ranges
                            .iter()
                            .map(|&(s, e)| &tx_batch_buf[s..e])
                            .collect();
                        let _ = mux.send_batch_to(&slices, peer).await;
                    }
                    if fast_resent > 0
                        && (loss_recover_seq.is_none()
                            || last_loss_backoff_at
                                .is_none_or(|t| fr_now.saturating_duration_since(t) >= rto))
                    {
                        cwnd = (cwnd / 2).max(MIN_CWND);
                        loss_recover_seq = Some(next_send_seq.wrapping_sub(1));
                        last_loss_backoff_at = Some(fr_now);
                    }
                }
                if need_ack {
                    unacked_in_order = 0;
                    let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                    last_advertised_wnd = wnd_now;
                    send_ack(
                        &mux,
                        peer,
                        send_id,
                        epoch,
                        last_ts_diff,
                        next_send_seq,
                        expected_recv_seq,
                        &recv_buf,
                        wnd_now,
                    )
                    .await;
                }
            }

            // Flush in-order received bytes to `app_write` in its own select! branch so
            // backpressure on the local reader can NEVER block incoming ACKs, outbound writes,
            // RTO retransmits, or idle timeout enforcement (eliminates bidirectional deadlock).
            write_res = async {
                let slice = deliver_buf.as_slices().0;
                app_write.write(slice).await
            }, if can_deliver => {
                match write_res {
                    Ok(0) | Err(_) => {
                        app_write_closed = true;
                        deliver_buf.clear();
                        remote_eof = true;
                    }
                    Ok(n) => {
                        deliver_buf.drain(..n);
                        if deliver_buf.is_empty() && deliver_buf.capacity() > 256 * 1024 {
                            deliver_buf.shrink_to(64 * 1024);
                        }
                        let new_wnd = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                        if last_advertised_wnd < MAX_PAYLOAD as u32
                            && new_wnd >= RECV_WINDOW / 4
                            && peer_confirmed
                        {
                            unacked_in_order = 0;
                            last_advertised_wnd = new_wnd;
                            send_ack(
                                &mux,
                                peer,
                                send_id,
                                epoch,
                                last_ts_diff,
                                next_send_seq,
                                expected_recv_seq,
                                &recv_buf,
                                new_wnd,
                            )
                            .await;
                        }
                        if deliver_buf.is_empty() && remote_eof && !app_write_shutdown {
                            app_write_shutdown = true;
                            let _ = app_write.shutdown().await;
                        }
                    }
                }
            }

            read_res = app_read.read(&mut read_scratch[..read_limit]), if can_send => {
                match read_res {
                    Ok(0) => {
                        if !peer_confirmed {
                            // Never emit or retransmit ST_FIN to an unconfirmed inbound ST_SYN peer
                            // (eliminates 10x UDP reflection amplification on spoofed ST_SYN floods).
                            break;
                        }
                        last_activity = Instant::now();
                        local_eof = true;
                        local_eof_at = Some(Instant::now());
                        let seq = next_send_seq;
                        next_send_seq = next_send_seq.wrapping_add(1);
                        let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                        last_advertised_wnd = wnd_now;
                        let fin = UtpPacket {
                            hdr: UtpHeader {
                                pkt_type: ST_FIN,
                                conn_id: send_id,
                                ts_us: now_us(epoch),
                                ts_diff_us: last_ts_diff,
                                wnd_size: wnd_now,
                                seq_nr: seq,
                                ack_nr: expected_recv_seq.wrapping_sub(1),
                            },
                            sack: Vec::new(),
                            payload: Vec::new(),
                        };
                        fin.encode_into(&mut tx_scratch);
                        let _ = mux.send_to(&tx_scratch, peer).await;
                        unacked_in_order = 0;
                        in_flight.insert(
                            seq,
                            InFlight {
                                packet: fin,
                                sent_at: Instant::now(),
                                retries: 0,
                                fast_resent_at: None,
                                fast_resends: 0,
                            },
                        );
                    }
                    Ok(n) => {
                        last_activity = Instant::now();
                        let send_now = Instant::now();
                        let ts_now = now_us(epoch);
                        let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                        last_advertised_wnd = wnd_now;
                        let ack_now = expected_recv_seq.wrapping_sub(1);
                        tx_batch_buf.clear();
                        tx_batch_ranges.clear();
                        for chunk in read_scratch[..n].chunks(MAX_PAYLOAD) {
                            let seq = next_send_seq;
                            next_send_seq = next_send_seq.wrapping_add(1);
                            let data_pkt = UtpPacket {
                                hdr: UtpHeader {
                                    pkt_type: ST_DATA,
                                    conn_id: send_id,
                                    ts_us: ts_now,
                                    ts_diff_us: last_ts_diff,
                                    wnd_size: wnd_now,
                                    seq_nr: seq,
                                    ack_nr: ack_now,
                                },
                                sack: Vec::new(),
                                payload: chunk.to_vec(),
                            };
                            data_pkt.encode_into(&mut tx_scratch);
                            let start = tx_batch_buf.len();
                            tx_batch_buf.extend_from_slice(&tx_scratch);
                            tx_batch_ranges.push((start, tx_batch_buf.len()));
                            unacked_in_order = 0;
                            in_flight_bytes = in_flight_bytes.saturating_add(chunk.len() as u32);
                            in_flight.insert(
                                seq,
                                InFlight {
                                    packet: data_pkt,
                                    sent_at: send_now,
                                    retries: 0,
                                    fast_resent_at: None,
                                    fast_resends: 0,
                                },
                            );
                        }
                        if !tx_batch_ranges.is_empty() {
                            let slices: Vec<&[u8]> = tx_batch_ranges
                                .iter()
                                .map(|&(s, e)| &tx_batch_buf[s..e])
                                .collect();
                            let _ = mux.send_batch_to(&slices, peer).await;
                        }
                    }
                    Err(_) => {
                        break;
                    }
                }
            }

            _ = tick.tick() => {
                // Retransmit SYN if still handshaking (with exponential backoff)
                if let Some((syn_pkt, _)) = pending_syn.as_mut() {
                    if syn_sent_at.elapsed() >= syn_rto {
                        syn_retries += 1;
                        if syn_retries > MAX_RETRIES {
                            if let Some((_, tx)) = pending_syn.take() {
                                let _ = tx.send(Err(BtError::Protocol("uTP SYN timed out".into())));
                            }
                            break;
                        }
                        syn_pkt.hdr.ts_us = now_us(epoch);
                        syn_pkt.encode_into(&mut tx_scratch);
                        let _ = mux.send_to(&tx_scratch, peer).await;
                        syn_sent_at = Instant::now();
                        syn_rto = (syn_rto * 2).min(Duration::from_secs(2));
                    }
                    continue;
                }

                // Flush any delayed in-order ACK on the 20ms tick
                if unacked_in_order > 0 {
                    unacked_in_order = 0;
                    let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                    last_advertised_wnd = wnd_now;
                    send_ack(
                        &mux,
                        peer,
                        send_id,
                        epoch,
                        last_ts_diff,
                        next_send_seq,
                        expected_recv_seq,
                        &recv_buf,
                        wnd_now,
                    )
                    .await;
                }

                // Zero-window backpressure: do not let RTO retries abort a healthy paused receiver.
                // Instead emit a bounded `ST_DATA` persist probe (retransmitting the oldest
                // in-flight packet without incrementing `retries`, or an empty already-sent seq
                // `ST_DATA` probe when `in_flight` is empty) because BEP-29 receivers ACK `ST_DATA`
                // with `ST_STATE` carrying their current `wnd_size` (whereas `ST_STATE` is ignored).
                let now_inst = Instant::now();
                if peer_wnd == 0 && connected && !local_eof {
                    for entry in in_flight.values_mut() {
                        entry.sent_at = now_inst;
                    }
                    let should_probe = zero_wnd_probe_at
                        .is_none_or(|t| now_inst.duration_since(t) >= zero_wnd_probe_interval);
                    if should_probe {
                        zero_wnd_probe_at = Some(now_inst);
                        zero_wnd_probe_interval =
                            (zero_wnd_probe_interval * 2).min(Duration::from_secs(2));
                        let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                        last_advertised_wnd = wnd_now;
                        let oldest_key = send_order_spans(next_send_seq)
                            .into_iter()
                            .find_map(|span| in_flight.range(span).next().map(|(&seq, _)| seq));
                        if let Some(entry) = oldest_key.and_then(|seq| in_flight.get_mut(&seq)) {
                            entry.packet.hdr.ts_us = now_us(epoch);
                            entry.packet.hdr.ts_diff_us = last_ts_diff;
                            entry.packet.hdr.wnd_size = wnd_now;
                            entry.packet.hdr.ack_nr = expected_recv_seq.wrapping_sub(1);
                            entry.packet.encode_into(&mut tx_scratch);
                        } else {
                            let probe = UtpPacket {
                                hdr: UtpHeader {
                                    pkt_type: ST_DATA,
                                    conn_id: send_id,
                                    ts_us: now_us(epoch),
                                    ts_diff_us: last_ts_diff,
                                    wnd_size: wnd_now,
                                    seq_nr: next_send_seq.wrapping_sub(1),
                                    ack_nr: expected_recv_seq.wrapping_sub(1),
                                },
                                sack: Vec::new(),
                                payload: Vec::new(),
                            };
                            probe.encode_into(&mut tx_scratch);
                        }
                        let _ = mux.send_to(&tx_scratch, peer).await;
                    }
                } else {
                    // Retransmit at most `MAX_RTO_RETRANSMITS_PER_TICK` oldest timed-out packets
                    // per RTO tick (prevents full-window UDP reflection amplification bursts).
                    let mut fatal = false;
                    let mut had_timeout = false;
                    let mut retransmitted = 0usize;
                    'scan: for span in send_order_spans(next_send_seq) {
                      for entry in in_flight.range_mut(span).map(|(_, e)| e) {
                        if now_inst.duration_since(entry.sent_at) >= rto {
                            entry.retries += 1;
                            if entry.retries > MAX_RETRIES {
                                fatal = true;
                                break 'scan;
                            }
                            let wnd_now = cur_wnd(deliver_buf.len(), recv_buf_charge.bytes);
                            entry.packet.hdr.ts_us = now_us(epoch);
                            entry.packet.hdr.ts_diff_us = last_ts_diff;
                            entry.packet.hdr.wnd_size = wnd_now;
                            entry.packet.hdr.ack_nr = expected_recv_seq.wrapping_sub(1);
                            last_advertised_wnd = wnd_now;
                            entry.packet.encode_into(&mut tx_scratch);
                            let _ = mux.send_to(&tx_scratch, peer).await;
                            entry.sent_at = now_inst;
                            had_timeout = true;
                            retransmitted += 1;
                            if retransmitted >= MAX_RTO_RETRANSMITS_PER_TICK {
                                break 'scan;
                            }
                        }
                      }
                    }
                    // Back off `cwnd` and `rto` at most once per congestion-window loss episode
                    // (rather than collapsing exponentially across consecutive 2-packet ticks of
                    // the same burst drop).
                    if had_timeout
                        && (loss_recover_seq.is_none()
                            || last_loss_backoff_at
                                .is_none_or(|t| now_inst.duration_since(t) >= rto))
                    {
                        cwnd = (cwnd / 2).max(MIN_CWND);
                        rto = (rto * 3 / 2).min(Duration::from_secs(2));
                        loss_recover_seq = Some(next_send_seq.wrapping_sub(1));
                        last_loss_backoff_at = Some(now_inst);
                    }
                    if fatal {
                        break;
                    }
                }
                // Tear down post-close connections after `UTP_FIN_WAIT_TIMEOUT`, while allowing
                // active half-closed reads (`!app_write_closed && !remote_eof`) to complete as
                // long as the peer keeps delivering in-order payload bytes.
                if let Some(eof_at) = local_eof_at {
                    let eof_elapsed = eof_at.elapsed();
                    if app_write_closed || remote_eof {
                        if (in_flight.is_empty()
                            && deliver_buf.is_empty()
                            && eof_elapsed >= UTP_FIN_WAIT_TIMEOUT)
                            || eof_elapsed >= UTP_FIN_WAIT_TIMEOUT * 2
                        {
                            break;
                        }
                    } else if in_flight.is_empty()
                        && deliver_buf.is_empty()
                        && last_activity.elapsed() >= UTP_FIN_WAIT_TIMEOUT
                    {
                        break;
                    }
                }
                if local_dropped
                    && local_dropped_at.is_some_and(|t| t.elapsed() >= UTP_FIN_WAIT_TIMEOUT * 2)
                {
                    break;
                }
                if last_activity.elapsed() >= UTP_IDLE_TIMEOUT {
                    break;
                }
            }
        }
    }

    remove_conn_if_token(&conns, &mux, key, conn_token);
}

fn is_valid_utp_reset(
    connected: bool,
    pkt: &UtpPacket,
    next_send_seq: u16,
    expected_recv_seq: u16,
    in_flight: &BTreeMap<u16, InFlight>,
) -> bool {
    if !connected {
        // Before SYN-ACK, peer either echoes our random `syn_seq` or sends 0 (libutp convention).
        let syn_seq = next_send_seq.wrapping_sub(1);
        return pkt.hdr.ack_nr == syn_seq || pkt.hdr.ack_nr == 0;
    }
    // On established sessions, require ST_RESET to carry an in-window `ack_nr` or plausible
    // `seq_nr` so an off-path attacker sweeping 16-bit `conn_id`s cannot blindly abort transfers.
    let ack_lag = next_send_seq.wrapping_sub(1).wrapping_sub(pkt.hdr.ack_nr);
    let max_ack_lag = (in_flight.len().min(MAX_IN_FLIGHT_PACKETS) as u16).saturating_add(16);
    let ack_ok = ack_lag <= max_ack_lag || in_flight.contains_key(&pkt.hdr.ack_nr);
    let seq_diff = pkt.hdr.seq_nr.wrapping_sub(expected_recv_seq) as i16;
    let seq_ok = (-16..=16).contains(&seq_diff);
    ack_ok || seq_ok
}

/// The key ranges of the in-flight map in send order, oldest first. Every in-flight sequence
/// number was sent before `next_send_seq`, so once `seq_nr` has wrapped the oldest packets are
/// the ones keyed at or above it. Walking the map in plain key order would then reach the
/// newest packets first, and with a few retransmits per tick a lost packet just before the wrap
/// would never be resent before the newer ones ran out of retries.
fn send_order_spans(next_send_seq: u16) -> [(Bound<u16>, Bound<u16>); 2] {
    [
        (Bound::Included(next_send_seq), Bound::Unbounded),
        (Bound::Unbounded, Bound::Excluded(next_send_seq)),
    ]
}

fn update_rtt(
    srtt_ms: &mut Option<f64>,
    rttvar_ms: &mut f64,
    rto: &mut Duration,
    sample: Duration,
) {
    let r = sample.as_secs_f64() * 1000.0;
    if !r.is_finite() || r < 0.0 {
        return;
    }
    match *srtt_ms {
        None => {
            *srtt_ms = Some(r);
            *rttvar_ms = r / 2.0;
        }
        Some(prev_srtt) => {
            *rttvar_ms = 0.75 * *rttvar_ms + 0.25 * (prev_srtt - r).abs();
            *srtt_ms = Some(0.875 * prev_srtt + 0.125 * r);
        }
    }
    let s = srtt_ms.unwrap_or(r);
    let next_ms = (s + (4.0 * *rttvar_ms).max(20.0)).clamp(100.0, 2000.0);
    *rto = Duration::from_millis(next_ms.round() as u64);
}

#[cfg(test)]
fn process_acks(
    in_flight: &mut BTreeMap<u16, InFlight>,
    in_flight_bytes: &mut u32,
    ack_nr: u16,
    next_send_seq: u16,
    sack: &[u8],
) -> u32 {
    process_acks_with_rtt(
        in_flight,
        in_flight_bytes,
        ack_nr,
        next_send_seq,
        sack,
        Instant::now(),
    )
    .0
}

fn process_acks_with_rtt(
    in_flight: &mut BTreeMap<u16, InFlight>,
    in_flight_bytes: &mut u32,
    ack_nr: u16,
    next_send_seq: u16,
    sack: &[u8],
    now: Instant,
) -> (u32, Option<Duration>, Option<u16>) {
    if in_flight.is_empty() {
        return (0, None, None);
    }
    // SECURITY (anti-optimistic-ACK / anti-reflection): Reject any `ack_nr` that claims to
    // acknowledge a sequence number we have NOT yet transmitted (`ack_nr > next_send_seq - 1`),
    // preventing blind 3-packet half-space ACK cycling from pumping `cwnd` to 4 MiB.
    let last_sent = next_send_seq.wrapping_sub(1);
    if (ack_nr.wrapping_sub(last_sent) as i16) > 0 {
        return (0, None, None);
    }
    let mut acked = 0u32;
    let mut rtt_sample: Option<Duration> = None;
    let mut max_sacked: Option<u16> = None;
    // Cumulative ACK: remove packets oldest first and stop at the first one not covered. Packets
    // in flight lie within `MAX_IN_FLIGHT_PACKETS` below `next_send_seq`, and `ack_nr` within
    // half the sequence space below it (checked above), so `ack_nr - seq` falls as `seq` gets
    // newer and never wraps: everything past the first uncovered packet is uncovered too. This
    // costs O(log n) per packet acknowledged, not a walk of the whole window per ACK received.
    loop {
        let [older, newer] = send_order_spans(next_send_seq);
        let oldest = in_flight
            .range(older)
            .next()
            .or_else(|| in_flight.range(newer).next())
            .map(|(&seq, _)| seq);
        let Some(seq) = oldest else {
            break;
        };
        if (ack_nr.wrapping_sub(seq) as i16) < 0 {
            break;
        }
        if let Some(removed) = in_flight.remove(&seq) {
            // Karn's algorithm: only measure RTT from packets never retransmitted.
            if removed.retries == 0 && removed.fast_resent_at.is_none() {
                rtt_sample = Some(now.saturating_duration_since(removed.sent_at));
            }
            let len = removed.packet.payload.len() as u32;
            *in_flight_bytes = in_flight_bytes.saturating_sub(len);
            acked = acked.saturating_add(len);
        }
    }
    // Selective ACK bitmask: bit 0 corresponds to ack_nr + 2 (must also be <= last_sent)
    for (byte_idx, &mask) in sack.iter().enumerate() {
        if mask == 0 {
            continue;
        }
        for bit in 0..8u16 {
            if (mask & (1 << bit)) != 0 {
                let seq = ack_nr.wrapping_add(2 + (byte_idx as u16) * 8 + bit);
                if (seq.wrapping_sub(last_sent) as i16) > 0 {
                    continue;
                }
                if let Some(removed) = in_flight.remove(&seq) {
                    max_sacked = Some(match max_sacked {
                        Some(prev) if (seq.wrapping_sub(prev) as i16) > 0 => seq,
                        Some(prev) => prev,
                        None => seq,
                    });
                    if removed.retries == 0
                        && removed.fast_resent_at.is_none()
                        && rtt_sample.is_none()
                    {
                        rtt_sample = Some(now.saturating_duration_since(removed.sent_at));
                    }
                    let len = removed.packet.payload.len() as u32;
                    *in_flight_bytes = in_flight_bytes.saturating_sub(len);
                    acked = acked.saturating_add(len);
                }
            }
        }
    }
    (acked, rtt_sample, max_sacked)
}

fn update_ledbat(
    cwnd: &mut u32,
    base_delay_us: &mut Option<(u32, Instant)>,
    ts_diff_us: u32,
    acked: u32,
) {
    let now = Instant::now();
    let base = match *base_delay_us {
        Some((b, updated_at)) => {
            if now.duration_since(updated_at) >= LEDBAT_BASE_DELAY_WINDOW
                || (ts_diff_us.wrapping_sub(b) as i32) < 0
            {
                *base_delay_us = Some((ts_diff_us, now));
                ts_diff_us
            } else {
                b
            }
        }
        None => {
            *base_delay_us = Some((ts_diff_us, now));
            ts_diff_us
        }
    };
    let our_delay = ts_diff_us.wrapping_sub(base) as i64;
    if our_delay < 10_000 && *cwnd < MAX_CWND / 2 {
        // Low-delay slow-start ramp so uncongested high-BDP links reach line rate in a few RTTs
        // while immediately reverting to LEDBAT delay-based congestion control as queuing builds.
        *cwnd = cwnd
            .saturating_add(acked.min(32 * 1024))
            .clamp(MIN_CWND, MAX_CWND);
        return;
    }
    let off_target = (TARGET_DELAY_US - our_delay) as f64 / TARGET_DELAY_US as f64;
    let scaled_gain = 3000.0 * off_target * (acked as f64 / (*cwnd).max(MIN_CWND) as f64);
    let next = (*cwnd as f64 + scaled_gain).clamp(MIN_CWND as f64, MAX_CWND as f64);
    *cwnd = next as u32;
}

#[allow(clippy::too_many_arguments)]
async fn send_ack(
    mux: &UdpMux,
    peer: SocketAddr,
    send_id: u16,
    epoch: Instant,
    ts_diff: u32,
    next_send_seq: u16,
    expected_recv_seq: u16,
    recv_buf: &BTreeMap<u16, Vec<u8>>,
    wnd_size: u32,
) {
    let ack_nr = expected_recv_seq.wrapping_sub(1);
    let mut mask = [0u8; 8];
    let mut has_sack = false;
    if !recv_buf.is_empty() {
        for bit in 0..64u16 {
            let seq = ack_nr.wrapping_add(2 + bit);
            if recv_buf.contains_key(&seq) {
                mask[(bit / 8) as usize] |= 1 << (bit % 8);
                has_sack = true;
            }
        }
    }
    let mut raw = [0u8; HEADER_LEN + 10];
    raw[0] = (ST_STATE << 4) | UTP_VERSION;
    raw[1] = if has_sack { EXT_SACK } else { EXT_NONE };
    raw[2..4].copy_from_slice(&send_id.to_be_bytes());
    raw[4..8].copy_from_slice(&now_us(epoch).to_be_bytes());
    raw[8..12].copy_from_slice(&ts_diff.to_be_bytes());
    raw[12..16].copy_from_slice(&wnd_size.to_be_bytes());
    raw[16..18].copy_from_slice(&next_send_seq.to_be_bytes());
    raw[18..20].copy_from_slice(&ack_nr.to_be_bytes());
    let len = if has_sack {
        raw[20] = EXT_NONE;
        raw[21] = 8;
        raw[22..30].copy_from_slice(&mask);
        HEADER_LEN + 10
    } else {
        HEADER_LEN
    };
    let _ = mux.send_to(&raw[..len], peer).await;
}

fn now_us(epoch: Instant) -> u32 {
    epoch.elapsed().as_micros() as u32
}

/// Raw uTP packet helpers for tests in other modules that need to play a hand-driven peer.
#[cfg(test)]
pub(crate) mod test_wire {
    use super::*;

    pub(crate) const DATA: u8 = ST_DATA;
    pub(crate) const STATE: u8 = ST_STATE;
    pub(crate) const SYN: u8 = ST_SYN;

    pub(crate) struct RawPacket {
        pub(crate) pkt_type: u8,
        pub(crate) seq_nr: u16,
        pub(crate) payload: Vec<u8>,
    }

    pub(crate) fn encode(
        pkt_type: u8,
        conn_id: u16,
        seq_nr: u16,
        ack_nr: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        UtpPacket {
            hdr: UtpHeader {
                pkt_type,
                conn_id,
                ts_us: 1000,
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr,
                ack_nr,
            },
            sack: Vec::new(),
            payload: payload.to_vec(),
        }
        .encode()
    }

    pub(crate) fn decode(raw: &[u8]) -> Option<RawPacket> {
        let pkt = UtpPacket::decode(raw)?;
        Some(RawPacket {
            pkt_type: pkt.hdr.pkt_type,
            seq_nr: pkt.hdr.seq_nr,
            payload: pkt.payload,
        })
    }
}

/// Fuzzing-only access to the private uTP packet codec (`fuzz/fuzz_targets/utp_packet.rs`).
/// Not a stable API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use super::*;

    /// Every field `UtpPacket::decode` extracts from a datagram.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Packet {
        pub pkt_type: u8,
        pub conn_id: u16,
        pub ts_us: u32,
        pub ts_diff_us: u32,
        pub wnd_size: u32,
        pub seq_nr: u16,
        pub ack_nr: u16,
        pub sack: Vec<u8>,
        pub payload: Vec<u8>,
    }

    pub fn decode(raw: &[u8]) -> Option<Packet> {
        let p = UtpPacket::decode(raw)?;
        Some(Packet {
            pkt_type: p.hdr.pkt_type,
            conn_id: p.hdr.conn_id,
            ts_us: p.hdr.ts_us,
            ts_diff_us: p.hdr.ts_diff_us,
            wnd_size: p.hdr.wnd_size,
            seq_nr: p.hdr.seq_nr,
            ack_nr: p.hdr.ack_nr,
            sack: p.sack,
            payload: p.payload,
        })
    }

    pub fn encode(p: &Packet) -> Vec<u8> {
        UtpPacket {
            hdr: UtpHeader {
                pkt_type: p.pkt_type,
                conn_id: p.conn_id,
                ts_us: p.ts_us,
                ts_diff_us: p.ts_diff_us,
                wnd_size: p.wnd_size,
                seq_nr: p.seq_nr,
                ack_nr: p.ack_nr,
            },
            sack: p.sack.clone(),
            payload: p.payload.clone(),
        }
        .encode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_bytes_are_capped_across_connections_and_released_on_drop() {
        static TOTAL: AtomicUsize = AtomicUsize::new(0);
        let mut a = OutOfOrderCharge::new(&TOTAL, 3_000, 0);
        let mut b = OutOfOrderCharge::new(&TOTAL, 3_000, 0);
        assert!(a.try_add(1_400, false));
        assert!(b.try_add(1_400, false));
        assert!(!b.try_add(1_400, false), "past the shared cap");
        assert!(b.try_add(1_400, true), "in-order data is always taken");
        b.release(1_400);
        assert_eq!(TOTAL.load(Ordering::Relaxed), 2_800);
        a.release(1_400);
        assert!(b.try_add(100, false));
        drop(b);
        assert_eq!(TOTAL.load(Ordering::Relaxed), 0);
        drop(a);
        assert_eq!(TOTAL.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn every_connection_keeps_its_out_of_order_floor_when_the_shared_budget_is_spent() {
        static TOTAL: AtomicUsize = AtomicUsize::new(0);
        let mut hog = OutOfOrderCharge::new(&TOTAL, 3_000, 1_000);
        let mut honest = OutOfOrderCharge::new(&TOTAL, 3_000, 1_000);
        assert!(hog.try_add(1_000, false), "within its floor");
        assert_eq!(TOTAL.load(Ordering::Relaxed), 0);
        assert!(hog.try_add(3_000, false), "the whole shared budget");
        assert!(!hog.try_add(1, false));
        assert_eq!(TOTAL.load(Ordering::Relaxed), 3_000);
        assert!(honest.try_add(600, false), "its own floor is untouched");
        assert!(honest.try_add(400, false));
        assert!(
            !honest.try_add(1, false),
            "past its floor it shares the spent budget"
        );
        // Releases give back shared bytes first, then the floor.
        hog.release(3_500);
        assert_eq!(TOTAL.load(Ordering::Relaxed), 0);
        assert!(honest.try_add(1, false));
        assert_eq!(TOTAL.load(Ordering::Relaxed), 1);
        drop(hog);
        drop(honest);
        assert_eq!(TOTAL.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn cumulative_acks_remove_exactly_the_covered_packets_across_the_wrap() {
        let window = |first: u16, n: u16| {
            let mut map = BTreeMap::new();
            for i in 0..n {
                let seq = first.wrapping_add(i);
                map.insert(
                    seq,
                    InFlight {
                        packet: UtpPacket {
                            hdr: UtpHeader {
                                pkt_type: ST_DATA,
                                conn_id: 1,
                                ts_us: 0,
                                ts_diff_us: 0,
                                wnd_size: 0,
                                seq_nr: seq,
                                ack_nr: 0,
                            },
                            sack: Vec::new(),
                            payload: vec![0; 10],
                        },
                        sent_at: Instant::now(),
                        retries: 0,
                        fast_resent_at: None,
                        fast_resends: 0,
                    },
                );
            }
            map
        };
        // Every window position (including across the wrap) and every ACK in reach: the
        // packets left are exactly those the old full scan would have left.
        for first in [0u16, 100, 65_000, 65_530, 65_535] {
            let n = 40u16;
            let next = first.wrapping_add(n);
            for back in [0u16, 1, 5, 20, 39, 40, 41, 300, 32_767] {
                let ack_nr = next.wrapping_sub(1).wrapping_sub(back);
                let mut in_flight = window(first, n);
                let mut bytes = u32::from(n) * 10;
                let acked = process_acks(&mut in_flight, &mut bytes, ack_nr, next, &[]);
                let expected: Vec<u16> = window(first, n)
                    .into_keys()
                    .filter(|&seq| (ack_nr.wrapping_sub(seq) as i16) < 0)
                    .collect();
                assert_eq!(
                    in_flight.keys().copied().collect::<Vec<_>>(),
                    expected,
                    "first={first} ack_nr={ack_nr}"
                );
                assert_eq!(acked, u32::from(n - expected.len() as u16) * 10);
                assert_eq!(bytes, expected.len() as u32 * 10);
            }
        }
    }

    #[test]
    fn retransmits_walk_in_flight_packets_oldest_first_across_the_wrap() {
        let order = |keys: &[u16], next_send_seq: u16| {
            let map: BTreeMap<u16, ()> = keys.iter().map(|&k| (k, ())).collect();
            send_order_spans(next_send_seq)
                .into_iter()
                .flat_map(|span| map.range(span).map(|(k, _)| *k).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        // No wrap: plain key order.
        assert_eq!(order(&[10, 11, 12], 13), vec![10, 11, 12]);
        // Wrapped: the packets sent before the wrap come first.
        assert_eq!(
            order(&[65534, 65535, 0, 1, 2], 3),
            vec![65534, 65535, 0, 1, 2]
        );
        // About to wrap, and wrapping exactly at zero.
        assert_eq!(order(&[65533, 65534], 65535), vec![65533, 65534]);
        assert_eq!(order(&[65534, 65535], 0), vec![65534, 65535]);
    }

    #[tokio::test]
    async fn utp_bidirectional_stream_transfers_payload_cleanly() {
        let ch_a = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let ch_b = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr_a = ch_a.mux.local_addr();

        let utp_a = UtpSocket::new(ch_a.mux.clone(), ch_a.utp_rx);
        let utp_b = UtpSocket::new(ch_b.mux.clone(), ch_b.utp_rx);

        let payload: Vec<u8> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let utp_a_srv = utp_a.clone();
        let server = tokio::spawn(async move {
            let mut stream = utp_a_srv.accept().await.unwrap();
            let mut received = vec![0u8; expected.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            stream.write_all(b"ACK-OK").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut client = utp_b.connect(addr_a, Duration::from_secs(3)).await.unwrap();
        client.write_all(&payload).await.unwrap();
        let mut reply = [0u8; 6];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ACK-OK");
        client.shutdown().await.unwrap();

        server.await.unwrap();
        utp_a.shutdown().await;
        utp_b.shutdown().await;
        ch_a.mux.shutdown().await;
        ch_b.mux.shutdown().await;
    }

    #[tokio::test]
    async fn utp_unconfirmed_syn_drop_emits_zero_fin_reflection_and_rate_limits_syn_floods() {
        let ch_srv = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let srv_addr = ch_srv.mux.local_addr();
        let utp_srv = UtpSocket::new(ch_srv.mux.clone(), ch_srv.utp_rx);

        // Raw UDP peer simulating a spoofed victim IP receiving replies to a single forged ST_SYN
        let victim = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syn = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_SYN,
                conn_id: 4242,
                ts_us: 1000,
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr: 1,
                ack_nr: 0,
            },
            sack: Vec::new(),
            payload: Vec::new(),
        };
        victim.send_to(&syn.encode(), srv_addr).await.unwrap();

        // Unconfirmed ST_SYN MUST NOT be promoted to accept() (zero duplex / inbound_sem eclipse)
        assert!(
            tokio::time::timeout(Duration::from_millis(120), utp_srv.accept())
                .await
                .is_err(),
            "unconfirmed ST_SYN must remain in half-open table and never consume accept()"
        );

        // Victim should receive ONLY the single 20-byte ST_STATE and ZERO ST_FIN retransmissions
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), victim.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let first = UtpPacket::decode(&buf[..n]).unwrap();
        assert_eq!(first.hdr.pkt_type, ST_STATE);

        let extra =
            tokio::time::timeout(Duration::from_millis(350), victim.recv_from(&mut buf)).await;
        assert!(
            extra.is_err(),
            "unconfirmed inbound ST_SYN must not emit ST_FIN reflection packets"
        );

        // Forged post-SYN packet with wrong ack_nr must NOT promote the half-open entry
        let bogus_data = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_DATA,
                conn_id: 4243,
                ts_us: 2000,
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr: 2,
                ack_nr: first.hdr.seq_nr.wrapping_add(1234),
            },
            sack: Vec::new(),
            payload: b"spoofed".to_vec(),
        };
        victim
            .send_to(&bogus_data.encode(), srv_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), utp_srv.accept())
                .await
                .is_err(),
            "post-SYN packet with wrong ack_nr must not promote connection"
        );

        // The invalid ack_nr must ALSO immediately evict the half-open entry so an off-path
        // attacker cannot brute-force the 16-bit init_seq across 65,536 guesses on one SYN.
        let late_valid = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_DATA,
                conn_id: 4243,
                ts_us: 3000,
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr: 2,
                ack_nr: first.hdr.seq_nr.wrapping_sub(1),
            },
            sack: Vec::new(),
            payload: b"late!".to_vec(),
        };
        victim
            .send_to(&late_valid.encode(), srv_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), utp_srv.accept())
                .await
                .is_err(),
            "half-open entry must be evicted immediately after a wrong ack_nr guess"
        );

        // A fresh ST_SYN whose peer immediately echoes our ST_STATE seq_nr promotes cleanly
        let syn2 = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_SYN,
                conn_id: 4244,
                ts_us: 4000,
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr: 1,
                ack_nr: 0,
            },
            sack: Vec::new(),
            payload: Vec::new(),
        };
        victim.send_to(&syn2.encode(), srv_addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(1), victim.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let second = UtpPacket::decode(&buf[..n2]).unwrap();
        assert_eq!(second.hdr.pkt_type, ST_STATE);
        let valid_data = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_DATA,
                conn_id: 4245,
                ts_us: 5000,
                ts_diff_us: 0,
                wnd_size: RECV_WINDOW,
                seq_nr: 2,
                ack_nr: second.hdr.seq_nr.wrapping_sub(1),
            },
            sack: Vec::new(),
            payload: b"hello".to_vec(),
        };
        victim
            .send_to(&valid_data.encode(), srv_addr)
            .await
            .unwrap();
        let mut accepted = tokio::time::timeout(Duration::from_secs(1), utp_srv.accept())
            .await
            .unwrap()
            .unwrap();
        let mut got = [0u8; 5];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");

        // Verify per-IP ST_SYN rate limiter blocks non-loopback floods
        let mut rates = SynRateLimiter::new();
        let attacker: IpAddr = "198.51.100.77".parse().unwrap();
        for _ in 0..MAX_SYN_PER_IP_PER_SEC {
            assert!(rates.allow(attacker));
        }
        assert!(
            !rates.allow(attacker),
            "ST_SYN flood beyond per-IP budget must be dropped"
        );

        // Multiple addresses inside the same IPv6 /64 share the per-IP ST_SYN budget
        let mut v6_allowed = 0u32;
        for host in 1u16..=32 {
            let v6: IpAddr = format!("2001:db8:cafe:42::{host:x}").parse().unwrap();
            if rates.allow(v6) {
                v6_allowed += 1;
            }
        }
        assert_eq!(v6_allowed, MAX_SYN_PER_IP_PER_SEC);

        utp_srv.shutdown().await;
        ch_srv.mux.shutdown().await;
    }

    #[test]
    fn adversarial_utp_packet_decoder_fuzz_corpus_never_panics() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x as usize) % 256;
            let mut pkt = vec![0u8; len];
            for b in &mut pkt {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x & 0xff) as u8;
            }
            let _ = UtpPacket::decode(&pkt);
        }
    }

    #[test]
    fn utp_reset_rejects_off_path_blind_reset_and_accepts_in_window_reset() {
        let mk_rst = |seq_nr: u16, ack_nr: u16| UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_RESET,
                conn_id: 1234,
                ts_us: 1000,
                ts_diff_us: 0,
                wnd_size: 0,
                seq_nr,
                ack_nr,
            },
            sack: Vec::new(),
            payload: Vec::new(),
        };
        let in_flight = BTreeMap::new();
        // Established session with next_send_seq = 500, expected_recv_seq = 9000
        assert!(
            !is_valid_utp_reset(true, &mk_rst(0, 0), 500, 9000, &in_flight),
            "blind off-path ST_RESET with bogus seq/ack must be ignored"
        );
        assert!(
            !is_valid_utp_reset(true, &mk_rst(4000, 2000), 500, 9000, &in_flight),
            "out-of-window ST_RESET must be ignored"
        );
        assert!(
            is_valid_utp_reset(true, &mk_rst(0, 499), 500, 9000, &in_flight),
            "in-window ack_nr ST_RESET from peer must be accepted"
        );
        assert!(
            is_valid_utp_reset(true, &mk_rst(9000, 0), 500, 9000, &in_flight),
            "in-window seq_nr ST_RESET from peer must be accepted"
        );
        // Pre-handshake (pending SYN with syn_seq = 499): accepts echo or 0, rejects random ack
        assert!(is_valid_utp_reset(
            false,
            &mk_rst(0, 499),
            500,
            0,
            &in_flight
        ));
        assert!(is_valid_utp_reset(false, &mk_rst(0, 0), 500, 0, &in_flight));
        assert!(!is_valid_utp_reset(
            false,
            &mk_rst(0, 12345),
            500,
            0,
            &in_flight
        ));
    }

    #[tokio::test]
    async fn utp_connect_rejects_wrong_ack_nr_and_ignores_optimistic_acks() {
        let ch_cli = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let utp_cli = UtpSocket::new(ch_cli.mux.clone(), ch_cli.utp_rx);
        let fake_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fake_addr = fake_srv.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = fake_srv.recv_from(&mut buf).await.unwrap();
            let syn = UtpPacket::decode(&buf[..n]).unwrap();
            assert_eq!(syn.hdr.pkt_type, ST_SYN);
            // First reply with WRONG ack_nr (off-path spoofed ST_STATE) -> client MUST ignore
            let bad_ack = UtpPacket {
                hdr: UtpHeader {
                    pkt_type: ST_STATE,
                    conn_id: syn.hdr.conn_id,
                    ts_us: 100,
                    ts_diff_us: 0,
                    wnd_size: RECV_WINDOW,
                    seq_nr: 500,
                    ack_nr: syn.hdr.seq_nr.wrapping_add(99),
                },
                sack: Vec::new(),
                payload: Vec::new(),
            };
            fake_srv.send_to(&bad_ack.encode(), peer).await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            // Now send matching ack_nr == syn.hdr.seq_nr
            let good_ack = UtpPacket {
                hdr: UtpHeader {
                    pkt_type: ST_STATE,
                    conn_id: syn.hdr.conn_id,
                    ts_us: 200,
                    ts_diff_us: 0,
                    wnd_size: RECV_WINDOW,
                    seq_nr: 500,
                    ack_nr: syn.hdr.seq_nr,
                },
                sack: Vec::new(),
                payload: Vec::new(),
            };
            fake_srv.send_to(&good_ack.encode(), peer).await.unwrap();
            // Receive first DATA packet (skipping 3-way handshake ST_STATE ACK), then reply with
            // an OPTIMISTIC ACK 500 packets in the future!
            let data_pkt = loop {
                let (n2, _) =
                    tokio::time::timeout(Duration::from_secs(2), fake_srv.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let p = UtpPacket::decode(&buf[..n2]).unwrap();
                if p.hdr.pkt_type == ST_DATA {
                    break p;
                }
            };
            let opt_ack = UtpPacket {
                hdr: UtpHeader {
                    pkt_type: ST_STATE,
                    conn_id: syn.hdr.conn_id,
                    ts_us: 300,
                    ts_diff_us: 0,
                    wnd_size: RECV_WINDOW,
                    seq_nr: 501,
                    ack_nr: data_pkt.hdr.seq_nr.wrapping_add(500),
                },
                sack: Vec::new(),
                payload: Vec::new(),
            };
            fake_srv.send_to(&opt_ack.encode(), peer).await.unwrap();
            // Client must retransmit the un-ACKed DATA packet because the optimistic ACK was ignored!
            let retx = loop {
                let (n3, _) =
                    tokio::time::timeout(Duration::from_secs(2), fake_srv.recv_from(&mut buf))
                        .await
                        .expect("un-ACKed data must be retransmitted after ignoring optimistic ACK")
                        .unwrap();
                let p = UtpPacket::decode(&buf[..n3]).unwrap();
                if p.hdr.pkt_type == ST_DATA {
                    break p;
                }
            };
            assert_eq!(retx.hdr.seq_nr, data_pkt.hdr.seq_nr);
            // Send exact valid ACK so client cleanly drains
            let real_ack = UtpPacket {
                hdr: UtpHeader {
                    pkt_type: ST_STATE,
                    conn_id: syn.hdr.conn_id,
                    ts_us: 400,
                    ts_diff_us: 0,
                    wnd_size: RECV_WINDOW,
                    seq_nr: 501,
                    ack_nr: data_pkt.hdr.seq_nr,
                },
                sack: Vec::new(),
                payload: Vec::new(),
            };
            fake_srv.send_to(&real_ack.encode(), peer).await.unwrap();
        });

        let mut stream = utp_cli
            .connect(fake_addr, Duration::from_secs(3))
            .await
            .unwrap();
        stream.write_all(b"utp-test-payload").await.unwrap();
        srv_task.await.unwrap();
        utp_cli.shutdown().await;
        ch_cli.mux.shutdown().await;
    }

    fn raw_pkt(pkt_type: u8, conn_id: u16, seq_nr: u16, ack_nr: u16, payload: &[u8]) -> Vec<u8> {
        test_wire::encode(pkt_type, conn_id, seq_nr, ack_nr, payload)
    }

    async fn recv_pkt(sock: &tokio::net::UdpSocket) -> UtpPacket {
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("expected a uTP packet")
            .unwrap();
        UtpPacket::decode(&buf[..n]).unwrap()
    }

    #[tokio::test]
    async fn utp_inbound_handshake_accepts_exactly_one_ack_nr_and_stable_init_seq() {
        assert_eq!(expected_first_ack(100), 99);
        assert_eq!(expected_first_ack(0), u16::MAX);

        let ch_srv = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let srv_addr = ch_srv.mux.local_addr();
        let utp_srv = UtpSocket::new(ch_srv.mux.clone(), ch_srv.utp_rx);
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. `ack_nr == init_seq` (the second value that used to be accepted) no longer
        //    promotes, and burns the half-open entry like any other wrong guess.
        peer.send_to(&raw_pkt(ST_SYN, 700, 1, 0, b""), srv_addr)
            .await
            .unwrap();
        let syn_ack = recv_pkt(&peer).await;
        assert_eq!(syn_ack.hdr.pkt_type, ST_STATE);
        let init_seq = syn_ack.hdr.seq_nr;
        peer.send_to(&raw_pkt(ST_DATA, 701, 2, init_seq, b"guess"), srv_addr)
            .await
            .unwrap();
        peer.send_to(
            &raw_pkt(ST_DATA, 701, 2, expected_first_ack(init_seq), b"late"),
            srv_addr,
        )
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), utp_srv.accept())
                .await
                .is_err(),
            "only ack_nr == init_seq - 1 may complete an inbound handshake"
        );

        // 2. A retransmission of that SYN re-creates the half-open entry with the SAME
        //    `init_seq` (keyed on the SYN, not drawn afresh), so an initiator whose entry was
        //    evicted under a SYN flood still completes with the SYN-ACK it already has instead
        //    of being charged a wrong guess. A different connection id gets a different value.
        peer.send_to(&raw_pkt(ST_SYN, 700, 1, 0, b""), srv_addr)
            .await
            .unwrap();
        assert_eq!(recv_pkt(&peer).await.hdr.seq_nr, init_seq);
        let key = InitSeqKey::new();
        let from: SocketAddr = "198.51.100.7:6881".parse().unwrap();
        let t = Duration::from_secs(5);
        assert_eq!(
            key.init_seq(from, 700, 1, t),
            key.init_seq(from, 700, 1, t + Duration::from_secs(50))
        );
        assert!(
            (0..16u16).any(|c| key.init_seq(from, 800 + c, 1, t) != key.init_seq(from, 700, 1, t))
        );
        assert!((0..16u64).any(|e| {
            key.init_seq(from, 700, 1, t + INIT_SEQ_EPOCH * (e as u32 + 1))
                != key.init_seq(from, 700, 1, t)
        }));
        peer.send_to(
            &raw_pkt(ST_DATA, 701, 2, expected_first_ack(init_seq), b"hello"),
            srv_addr,
        )
        .await
        .unwrap();
        let mut accepted = tokio::time::timeout(Duration::from_secs(1), utp_srv.accept())
            .await
            .unwrap()
            .unwrap();
        let mut got = [0u8; 5];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");

        // 3. Our first ST_DATA is numbered `init_seq` (the SYN-ACK consumed none), a number a
        //    sender that guessed the handshake already knows. An ACK of our data therefore
        //    proves nothing beyond the 16-bit guess, which is why inbound sessions are not
        //    gated on one.
        accepted.write_all(b"world").await.unwrap();
        let data = loop {
            let p = recv_pkt(&peer).await;
            if p.hdr.pkt_type == ST_DATA {
                break p;
            }
        };
        assert_eq!(data.hdr.seq_nr, init_seq);
        assert_eq!(data.payload, b"world");

        // 4. Our own dialler completes the handshake against the single accepted value.
        let ch_cli = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let utp_cli = UtpSocket::new(ch_cli.mux.clone(), ch_cli.utp_rx);
        let mut dialled = utp_cli
            .connect(srv_addr, Duration::from_secs(3))
            .await
            .unwrap();
        dialled.write_all(b"ping").await.unwrap();
        let mut inbound = tokio::time::timeout(Duration::from_secs(2), utp_srv.accept())
            .await
            .unwrap()
            .unwrap();
        let mut got = [0u8; 4];
        inbound.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        inbound.write_all(b"pong").await.unwrap();
        dialled.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");

        utp_cli.shutdown().await;
        utp_srv.shutdown().await;
        ch_cli.mux.shutdown().await;
        ch_srv.mux.shutdown().await;
    }

    #[test]
    fn failed_promotions_slow_down_source_bucket_and_table_stays_bounded() {
        let mut t = PromotionFailureTracker::new();
        let t0 = Instant::now();
        let victim: IpAddr = "198.51.100.7".parse().unwrap();
        let other: IpAddr = "198.51.100.8".parse().unwrap();

        // Fewer than MAX_FAILED_PROMOTIONS wrong guesses: no effect.
        for _ in 0..MAX_FAILED_PROMOTIONS - 1 {
            t.record_failure(victim, t0);
            assert!(!t.is_penalized(victim, t0));
            assert!(t.admit_syn(victim, t0));
        }
        // The next one slows the bucket down, and only that bucket.
        let at = t0 + Duration::from_secs(10);
        t.record_failure(victim, at);
        assert!(t.is_penalized(victim, at));
        assert!(!t.is_penalized(other, at));
        // One handshake per interval still gets through - to whichever SYN claiming the bucket
        // arrives first. The tracker cannot tell the real owner from a spoofer: whoever sends
        // first (here a spoofer at `at`) takes the slot and the real owner's SYN 1 ms later is
        // dropped. A spoofer that keeps sending wins nearly every slot (see
        // FAILED_PROMOTION_SYN_INTERVAL); what is bounded is the guessing rate.
        assert!(t.admit_syn(victim, at));
        assert!(!t.admit_syn(victim, at + Duration::from_millis(1)));
        assert!(!t.admit_syn(victim, at + Duration::from_millis(500)));
        assert!(!t.admit_syn(
            victim,
            at + FAILED_PROMOTION_SYN_INTERVAL - Duration::from_millis(1)
        ));
        assert!(t.admit_syn(victim, at + FAILED_PROMOTION_SYN_INTERVAL));
        for _ in 0..50 {
            assert!(t.admit_syn(other, at));
        }
        // It lapses on its own...
        assert!(t.is_penalized(victim, at + FAILED_PROMOTION_BLOCK - Duration::from_secs(1)));
        assert!(!t.is_penalized(victim, at + FAILED_PROMOTION_BLOCK));
        // ...unless the guessing continues, which keeps it in place.
        let mid = at + FAILED_PROMOTION_BLOCK - Duration::from_secs(5);
        t.record_failure(victim, mid);
        assert!(t.is_penalized(victim, at + FAILED_PROMOTION_BLOCK));
        assert!(!t.is_penalized(victim, mid + FAILED_PROMOTION_BLOCK));
        // Afterwards the bucket starts over with a full (not a partial) budget.
        let later = mid + FAILED_PROMOTION_BLOCK + Duration::from_secs(1);
        t.record_failure(victim, later);
        assert!(!t.is_penalized(victim, later));
        for _ in 0..10 {
            assert!(t.admit_syn(victim, later));
        }

        // Failures spread over more than the window never add up.
        let mut slow = PromotionFailureTracker::new();
        for i in 0..10u32 {
            let at = t0 + FAILED_PROMOTION_WINDOW * i + Duration::from_secs(u64::from(i));
            slow.record_failure(victim, at);
            assert!(!slow.is_penalized(victim, at));
        }

        // One IPv6 /48 is one bucket; loopback is exempt (local tests).
        let mut v6 = PromotionFailureTracker::new();
        for host in 1..=MAX_FAILED_PROMOTIONS {
            v6.record_failure(format!("2001:db8:77:{host}::1").parse().unwrap(), t0);
        }
        assert!(v6.is_penalized("2001:db8:77:ffff::9".parse().unwrap(), t0));
        assert!(!v6.is_penalized("2001:db8:78::1".parse().unwrap(), t0));
        for _ in 0..10 {
            v6.record_failure("127.0.0.1".parse().unwrap(), t0);
        }
        assert!(!v6.is_penalized("127.0.0.1".parse().unwrap(), t0));

        // Bounded table: a sweep over many spoofed sources evicts unpenalized records only and
        // never lifts the victim's slow-down.
        let mut big = PromotionFailureTracker::new();
        for _ in 0..MAX_FAILED_PROMOTIONS {
            big.record_failure(victim, t0);
        }
        for i in 0..(MAX_FAILED_PROMOTION_ENTRIES as u32 * 2) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0B00_0000u32 + i));
            big.record_failure(ip, t0);
            assert!(big.entries.len() <= MAX_FAILED_PROMOTION_ENTRIES);
            assert!(big.order.len() <= MAX_FAILED_PROMOTION_ENTRIES);
        }
        assert!(big.is_penalized(victim, t0));

        // Table full of penalized buckets: unseen sources are not tracked, and share one bounded
        // lane while the sweep lasts; there is no node-wide refusal.
        let mut full = PromotionFailureTracker::new();
        for i in 0..MAX_FAILED_PROMOTION_ENTRIES as u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0B00_0000u32 + i));
            for _ in 0..MAX_FAILED_PROMOTIONS {
                full.record_failure(ip, t0);
            }
        }
        let fresh: IpAddr = "203.0.113.200".parse().unwrap();
        for _ in 0..MAX_FAILED_PROMOTIONS + 2 {
            full.record_failure(fresh, t0);
        }
        assert_eq!(full.entries.len(), MAX_FAILED_PROMOTION_ENTRIES);
        for i in 0..MAX_UNTRACKED_SYNS_PER_SEC {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0xCB00_7100u32 + i));
            assert!(full.admit_syn(ip, t0));
        }
        assert!(!full.admit_syn(fresh, t0 + Duration::from_millis(10)));
        assert!(!full.admit_syn("203.0.113.201".parse().unwrap(), t0));
        assert!(full.admit_syn(
            "203.0.113.201".parse().unwrap(),
            t0 + Duration::from_secs(1)
        ));
        // Loopback keeps the ordinary rate.
        assert!(full.admit_syn("127.0.0.1".parse().unwrap(), t0));
        assert!(full.admit_syn("127.0.0.1".parse().unwrap(), t0));
        // Once the penalties lapse, records are reclaimed and tracking resumes normally.
        let after = t0 + FAILED_PROMOTION_BLOCK + Duration::from_secs(1);
        assert!(full.admit_syn(fresh, after));
        assert!(full.admit_syn(fresh, after));
        full.record_failure(fresh, after);
        assert!(full.entries.len() < MAX_FAILED_PROMOTION_ENTRIES);
        assert!(!full.is_penalized(fresh, after));
    }

    #[tokio::test]
    async fn utp_sack_fast_resend_recovers_dropped_packet_before_rto() {
        // Build a raw UDP mock peer that completes a uTP handshake, intentionally drops packet #2
        // of a 6-packet write, sends a SACK acknowledging packets #3..=#6, and verifies that the
        // sender fast-resends packet #2 well before the 100ms minimum RTO timer fires.
        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let utp = UtpSocket::new(ch.mux, ch.utp_rx);
        let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let connect_fut = utp.connect(peer_addr, Duration::from_secs(3));
        let server_fut = async {
            let mut buf = [0u8; 2048];
            let (n, from) = peer_sock.recv_from(&mut buf).await.unwrap();
            let syn = UtpPacket::decode(&buf[..n]).unwrap();
            assert_eq!(syn.hdr.pkt_type, ST_SYN);
            let syn_ack = UtpPacket {
                hdr: UtpHeader {
                    pkt_type: ST_STATE,
                    conn_id: syn.hdr.conn_id,
                    ts_us: 1000,
                    ts_diff_us: 100,
                    wnd_size: RECV_WINDOW,
                    seq_nr: 500,
                    ack_nr: syn.hdr.seq_nr,
                },
                sack: Vec::new(),
                payload: Vec::new(),
            };
            peer_sock.send_to(&syn_ack.encode(), from).await.unwrap();
            (from, syn.hdr.conn_id, syn.hdr.seq_nr)
        };
        let (stream_res, (from, peer_recv_id, syn_seq)) = tokio::join!(connect_fut, server_fut);
        let mut stream = stream_res.unwrap();

        // Write 6 full uTP packets (~8.2 KiB) so sequences syn_seq+1 ..= syn_seq+6 are sent.
        let payload = vec![0xABu8; MAX_PAYLOAD * 6];
        stream.write_all(&payload).await.unwrap();

        let mut received = BTreeMap::new();
        let mut buf = [0u8; 2048];
        while received.len() < 6 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let pkt = UtpPacket::decode(&buf[..n]).unwrap();
            if pkt.hdr.pkt_type == ST_DATA {
                received.insert(pkt.hdr.seq_nr, pkt.payload);
            }
        }
        let first_seq = syn_seq.wrapping_add(1);
        let dropped_seq = syn_seq.wrapping_add(2);
        assert!(received.contains_key(&first_seq));
        assert!(received.contains_key(&dropped_seq));

        // Pretend `dropped_seq` was lost: cumulatively ACK `first_seq` and SACK `first_seq + 2..=+5`
        // (bits 0..=3 => 4 SACKed packets beyond `dropped_seq`, triggering BEP-29 fast resend).
        let sack_ack = UtpPacket {
            hdr: UtpHeader {
                pkt_type: ST_STATE,
                conn_id: peer_recv_id,
                ts_us: 2000,
                ts_diff_us: 100,
                wnd_size: RECV_WINDOW,
                seq_nr: 500,
                ack_nr: first_seq,
            },
            sack: vec![0b0000_1111, 0, 0, 0],
            payload: Vec::new(),
        };
        let t0 = Instant::now();
        peer_sock.send_to(&sack_ack.encode(), from).await.unwrap();

        let resend = tokio::time::timeout(Duration::from_millis(80), async {
            loop {
                let (n, _) = peer_sock.recv_from(&mut buf).await.unwrap();
                let pkt = UtpPacket::decode(&buf[..n]).unwrap();
                if pkt.hdr.pkt_type == ST_DATA && pkt.hdr.seq_nr == dropped_seq {
                    return pkt;
                }
            }
        })
        .await
        .expect("dropped packet must be fast-resent via SACK well before 100ms min RTO");
        assert_eq!(resend.hdr.seq_nr, dropped_seq);
        assert!(
            t0.elapsed() < Duration::from_millis(80),
            "fast resend took {:?}, expected < 80ms",
            t0.elapsed()
        );
        utp.shutdown().await;
    }
}
