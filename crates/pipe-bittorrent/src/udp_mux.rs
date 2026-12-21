//! Single-socket UDP demultiplexer sharing one port (`6881/udp` default) across:
//! - KRPC DHT (BEP-5 + BEP-44): bencoded dicts beginning with `b'd'`
//! - uTP v1 (BEP-29): 20+ byte packets with `(b[0] & 0x0f) == 1 && (b[0] >> 4) <= 4`
//! - BEP-15 UDP tracker responses: routed by pending 32-bit `transaction_id`
//!
//! Sharing a single UDP socket preserves one NAT mapping across DHT and uTP peers.

use crate::error::{BtError, Result};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex};

/// Drop unsolicited UDP datagrams above this size before parsing (anti-amplification / DoS guard).
pub const MAX_UDP_DATAGRAM: usize = 2048;
const MAX_PENDING_TRACKERS: usize = 1024;
const MAX_PENDING_STUN: usize = 64;
const MAX_UNMATCHED_UDP_IPS: usize = 4096;
const MAX_UNMATCHED_UDP_PER_IP_PER_SEC: u32 = 256;
const MAX_GLOBAL_UNMATCHED_UDP_PER_SEC: u32 = 4096;
const MAX_DHT_REPLIES_PER_PENDING_RPC: u32 = 4;
/// Longest KRPC transaction id a pending RPC is registered under (ours are 4 bytes).
const MAX_DHT_TID_LEN: usize = 16;

/// Outbound DHT RPCs in flight, by `(target, transaction id)`, with the replies each may still
/// pass through the reserved lane.
type PendingDhtRpcs = HashMap<(SocketAddr, Vec<u8>), u32>;

/// O(1) fixed-window per-IP + global rate limiter for unmatched UDP datagrams.
/// Never scans `entries` per packet and fails closed (denies new unseen IPs) once
/// `MAX_UNMATCHED_UDP_IPS` is saturated in the current 1-second window so spoofed-source
/// UDP floods cannot exhaust CPU or evict active attacker rate-limit buckets.
struct UnmatchedUdpRateLimiter {
    window: Duration,
    window_start: Instant,
    global_count: u32,
    entries: HashMap<IpAddr, u32>,
}

impl UnmatchedUdpRateLimiter {
    fn new() -> Self {
        Self {
            window: Duration::from_secs(1),
            window_start: Instant::now(),
            global_count: 0,
            entries: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        let now = Instant::now();
        if now.duration_since(self.window_start) >= self.window {
            self.window_start = now;
            self.global_count = 0;
            self.entries.clear();
        }
        if self.global_count >= MAX_GLOBAL_UNMATCHED_UDP_PER_SEC {
            return false;
        }
        let bucket = crate::webseed::normalize_rate_limit_ip(ip);
        if let Some(count) = self.entries.get_mut(&bucket) {
            if *count >= MAX_UNMATCHED_UDP_PER_IP_PER_SEC {
                return false;
            }
            *count += 1;
            self.global_count += 1;
            return true;
        }
        if self.entries.len() >= MAX_UNMATCHED_UDP_IPS {
            return false;
        }
        self.entries.insert(bucket, 1);
        self.global_count += 1;
        true
    }
}

type PendingTrackerMap = HashMap<(SocketAddr, u32), oneshot::Sender<Vec<u8>>>;
type PendingStunMap = HashMap<(SocketAddr, [u8; 12]), oneshot::Sender<Vec<u8>>>;

struct PendingTrackerGuard {
    map: Arc<std::sync::Mutex<PendingTrackerMap>>,
    count: Arc<AtomicUsize>,
    key: (SocketAddr, u32),
}

impl Drop for PendingTrackerGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.key);
        self.count.store(map.len(), Ordering::Release);
    }
}

struct PendingStunGuard {
    map: Arc<std::sync::Mutex<PendingStunMap>>,
    count: Arc<AtomicUsize>,
    key: (SocketAddr, [u8; 12]),
}

impl Drop for PendingStunGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.key);
        self.count.store(map.len(), Ordering::Release);
    }
}

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) produced by dual-stack `[::]`
/// sockets back into plain `SocketAddr::V4` so DHT, uTP, BEP-15 tracker RPCs, and per-IP rate
/// limiters share one canonical address representation.
pub fn canonicalize_udp_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(_) => addr,
    }
}

pub struct UdpMux {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    dual_stack_v6: bool,
    pending_trackers: Arc<std::sync::Mutex<PendingTrackerMap>>,
    pending_tracker_count: Arc<AtomicUsize>,
    pending_stun: Arc<std::sync::Mutex<PendingStunMap>>,
    pending_stun_count: Arc<AtomicUsize>,
    /// Outbound DHT RPCs in flight. A reply passes the reserved lane only if it carries the
    /// transaction id of one of them: the source address alone is forgeable, and a spoofed
    /// flood of reply-shaped junk "from" a queried node would otherwise spend the budget before
    /// the real reply arrived and blind our lookups, bootstrap and eviction pings.
    active_dht_peers: Arc<std::sync::Mutex<PendingDhtRpcs>>,
    active_dht_count: Arc<AtomicUsize>,
    active_utp_conns: Arc<std::sync::Mutex<HashSet<(SocketAddr, u16)>>>,
    active_utp_count: Arc<AtomicUsize>,
    reader_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

pub struct UdpMuxChannels {
    pub mux: Arc<UdpMux>,
    pub dht_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    pub utp_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
}

const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

impl UdpMux {
    /// Bind a single UDP socket on `bind_addr` (with enlarged 4 MiB OS send/recv buffers for
    /// line-rate uTP throughput) and spawn the packet demultiplexer loop.
    pub async fn bind(bind_addr: SocketAddr) -> Result<UdpMuxChannels> {
        let domain = if bind_addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let raw = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        for &sz in &[
            UDP_SOCKET_BUF_BYTES,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ] {
            if raw.set_recv_buffer_size(sz).is_ok() {
                break;
            }
        }
        for &sz in &[
            UDP_SOCKET_BUF_BYTES,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ] {
            if raw.set_send_buffer_size(sz).is_ok() {
                break;
            }
        }
        let dual_stack_v6 = if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
            raw.set_only_v6(false).is_ok()
        } else {
            false
        };
        raw.set_nonblocking(true)?;
        raw.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = raw.into();
        let socket = Arc::new(UdpSocket::from_std(std_sock)?);
        let local_addr = socket.local_addr()?;
        let pending_trackers: Arc<std::sync::Mutex<PendingTrackerMap>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let pending_tracker_count = Arc::new(AtomicUsize::new(0));
        let pending_stun: Arc<std::sync::Mutex<PendingStunMap>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let pending_stun_count = Arc::new(AtomicUsize::new(0));
        let active_dht_peers: Arc<std::sync::Mutex<PendingDhtRpcs>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let active_dht_count = Arc::new(AtomicUsize::new(0));
        let active_utp_conns: Arc<std::sync::Mutex<HashSet<(SocketAddr, u16)>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));
        let active_utp_count = Arc::new(AtomicUsize::new(0));

        let (dht_tx, dht_rx) = mpsc::channel(1280);
        let (utp_tx, utp_rx) = mpsc::channel(8192);

        let sock_clone = socket.clone();
        let pending_clone = pending_trackers.clone();
        let pending_count_clone = pending_tracker_count.clone();
        let pending_stun_clone = pending_stun.clone();
        let pending_stun_count_clone = pending_stun_count.clone();
        let dht_peers_clone = active_dht_peers.clone();
        let dht_count_clone = active_dht_count.clone();
        let utp_conns_clone = active_utp_conns.clone();
        let utp_count_clone = active_utp_count.clone();
        let handle = tokio::spawn(async move {
            // Independent admission budgets per protocol lane: a flood of junk shaped like one
            // protocol (bencoded `d…` datagrams, or uTP-looking headers) must not be able to
            // exhaust the other lane's global per-second budget and silence it.
            let mut dht_unmatched_rl = UnmatchedUdpRateLimiter::new();
            let mut utp_unmatched_rl = UnmatchedUdpRateLimiter::new();
            let mut stun_unmatched_rl = UnmatchedUdpRateLimiter::new();
            let mut demux_one = |pkt: &[u8], raw_from: SocketAddr| {
                let n = pkt.len();
                if n == 0 || n > MAX_UDP_DATAGRAM {
                    return;
                }
                let from = canonicalize_udp_addr(raw_from);

                // 1. KRPC DHT (BEP-5 / BEP-44): always a bencoded dictionary starting with 'd'.
                //    Reserve the top 256 channel slots strictly for replies from peers with an
                //    in-flight outbound DHT RPC, dropping unsolicited `y:r`/`y:e` floods BEFORE
                //    bencode decoding and rate-limiting unmatched inbound queries per IP.
                if pkt[0] == b'd' {
                    let Some((msg_type, tid_opt)) = inspect_krpc_top_level(pkt) else {
                        return;
                    };
                    if matches!(msg_type, Some(b"r" | b"e")) {
                        let expected = dht_count_clone.load(Ordering::Acquire) > 0
                            && tid_opt.is_some_and(|tid| {
                                if tid.is_empty() || tid.len() > MAX_DHT_TID_LEN {
                                    return false;
                                }
                                let mut map =
                                    dht_peers_clone.lock().unwrap_or_else(|e| e.into_inner());
                                match map.get_mut(&(from, tid.to_vec())) {
                                    Some(budget) if *budget > 0 => {
                                        *budget -= 1;
                                        true
                                    }
                                    _ => false,
                                }
                            });
                        if expected {
                            let _ = dht_tx.try_send((from, pkt.to_vec()));
                        }
                    } else if dht_tx.capacity() > 256 && dht_unmatched_rl.allow(from.ip()) {
                        let _ = dht_tx.try_send((from, pkt.to_vec()));
                    }
                    return;
                }

                // 2. BEP-15 UDP tracker response: skip mutex lock completely on the 99.999% hot
                // uTP path when no tracker RPC is currently in flight.
                if n >= 8 && pending_count_clone.load(Ordering::Acquire) > 0 {
                    let tx_id = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                    let maybe_sender = {
                        let mut map = pending_clone.lock().unwrap_or_else(|e| e.into_inner());
                        let found = map.remove(&(from, tx_id));
                        if found.is_some() {
                            pending_count_clone.store(map.len(), Ordering::Release);
                        }
                        found
                    };
                    if let Some(tx) = maybe_sender {
                        let _ = tx.send(pkt.to_vec());
                        return;
                    }
                }

                // 2.4. Outbound RFC 5389 STUN Binding Success response routed to matching
                //      `discover_stun_reflexive` caller (zero mutex overhead when idle).
                if n >= 20
                    && pending_stun_count_clone.load(Ordering::Acquire) > 0
                    && pkt[0] == 0x01
                    && pkt[1] == 0x01
                    && pkt[4..8] == crate::stun::STUN_MAGIC_COOKIE
                {
                    let mut tx_id = [0u8; 12];
                    tx_id.copy_from_slice(&pkt[8..20]);
                    let maybe_sender = {
                        let mut map = pending_stun_clone.lock().unwrap_or_else(|e| e.into_inner());
                        let found = map.remove(&(from, tx_id));
                        if found.is_some() {
                            pending_stun_count_clone.store(map.len(), Ordering::Release);
                        }
                        found
                    };
                    if let Some(tx) = maybe_sender {
                        let _ = tx.send(pkt.to_vec());
                        return;
                    }
                }

                // 2.5. Embedded RFC 5389 STUN Binding responder (zero amplification, per-IP rate limited)
                //      so public-IP Pipe nodes serve as a decentralized STUN mesh on the existing UDP port.
                if crate::stun::is_stun_binding_request(pkt) {
                    if stun_unmatched_rl.allow(from.ip()) {
                        if let Some((resp, len)) = crate::stun::build_binding_response(pkt, from) {
                            let _ = sock_clone.try_send_to(&resp[..len], raw_from);
                        }
                    }
                    return;
                }

                // 3. uTP v1 (BEP-29): header is >= 20 bytes, version == 1, type in 0..=4.
                //    Reserve the top 1,024 slots strictly for packets matching an established
                //    `(from, conn_id)` uTP session so spoofed SYN OR bogus non-SYN floods cannot
                //    drop active uTP DATA/ACK/FIN traffic.
                if n >= 20 && (pkt[0] & 0x0f) == 1 && (pkt[0] >> 4) <= 4 {
                    let is_syn = (pkt[0] >> 4) == 4;
                    let conn_id = u16::from_be_bytes([pkt[2], pkt[3]]);
                    let is_active = !is_syn
                        && utp_count_clone.load(Ordering::Acquire) > 0
                        && utp_conns_clone
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains(&(from, conn_id));
                    if is_active || (utp_tx.capacity() > 1024 && utp_unmatched_rl.allow(from.ip()))
                    {
                        let _ = utp_tx.try_send((from, pkt.to_vec()));
                    }
                }
            };

            #[cfg(target_os = "linux")]
            {
                let mut batch = LinuxRecvBatch::new();
                loop {
                    if sock_clone.readable().await.is_err() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    match sock_clone.try_io(tokio::io::Interest::READABLE, || {
                        batch.recv_from(&sock_clone)
                    }) {
                        Ok(count) => {
                            for i in 0..count {
                                if let Some((pkt, from)) = batch.get(i) {
                                    demux_one(pkt, from);
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(e) => {
                            let transient = matches!(
                                e.kind(),
                                std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::ConnectionReset
                            );
                            if !transient {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }

            #[cfg(not(target_os = "linux"))]
            {
                let mut buf = vec![0u8; MAX_UDP_DATAGRAM + 64];
                loop {
                    let (n, raw_from) = match sock_clone.recv_from(&mut buf).await {
                        Ok(pair) => pair,
                        Err(e) => {
                            // SECURITY/RESILIENCE: Transient per-packet UDP recv errors (e.g., Windows
                            // WSAECONNRESET 10054 on ICMP Port Unreachable or WSAEMSGSIZE 10040 on
                            // oversized datagrams) must NEVER terminate or sleep-starve the demux loop.
                            let transient_pkt_err =
                                matches!(
                                    e.kind(),
                                    std::io::ErrorKind::Interrupted
                                        | std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::ConnectionReset
                                ) || matches!(e.raw_os_error(), Some(10040 | 10054));
                            if !transient_pkt_err {
                                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            }
                            continue;
                        }
                    };
                    demux_one(&buf[..n], raw_from);
                    // Drain up to 31 immediately buffered datagrams per wakeup (matching Linux
                    // `recvmmsg` batching) to cut async wakeup overhead on gigabit uTP transfers.
                    for _ in 0..31 {
                        match sock_clone.try_recv_from(&mut buf) {
                            Ok((bn, bfrom)) => demux_one(&buf[..bn], bfrom),
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        let mux = Arc::new(Self {
            socket,
            local_addr,
            dual_stack_v6,
            pending_trackers,
            pending_tracker_count,
            pending_stun,
            pending_stun_count,
            active_dht_peers,
            active_dht_count,
            active_utp_conns,
            active_utp_count,
            reader_task: Mutex::new(Some(handle)),
        });
        Ok(UdpMuxChannels {
            mux,
            dht_rx,
            utp_rx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_dual_stack(&self) -> bool {
        self.dual_stack_v6
    }

    fn socket_target(&self, target: SocketAddr) -> SocketAddr {
        let canonical = canonicalize_udp_addr(target);
        if self.dual_stack_v6 {
            if let SocketAddr::V4(v4) = canonical {
                return SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port());
            }
        }
        canonical
    }

    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> Result<usize> {
        let wire_target = self.socket_target(target);
        Ok(self.socket.send_to(data, wire_target).await?)
    }

    /// Non-blocking UDP send for hot dispatch loops (e.g. inbound uTP SYN-ACK replies) where
    /// awaiting socket writability would head-of-line block active connections.
    pub fn try_send_to(&self, data: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        let wire_target = self.socket_target(target);
        self.socket.try_send_to(data, wire_target)
    }

    /// Send a batch of UDP datagrams to the same `target`. Uses Linux `sendmmsg(2)` (up to 32
    /// datagrams per syscall) to cut uTP kernel transition overhead on Linux servers, falling back
    /// cleanly to sequential `send_to` on other platforms.
    pub async fn send_batch_to(&self, packets: &[&[u8]], target: SocketAddr) -> Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        if packets.len() == 1 {
            return self.send_to(packets[0], target).await;
        }
        let wire_target = self.socket_target(target);
        #[cfg(target_os = "linux")]
        {
            let mut total_bytes = 0usize;
            for chunk in packets.chunks(LINUX_UDP_BATCH_SIZE) {
                let mut offset = 0usize;
                while offset < chunk.len() {
                    self.socket.writable().await?;
                    match self.socket.try_io(tokio::io::Interest::WRITABLE, || {
                        linux_sendmmsg_batch(&self.socket, &chunk[offset..], wire_target)
                    }) {
                        Ok(sent_count) => {
                            if sent_count == 0 {
                                break;
                            }
                            for pkt in &chunk[offset..offset + sent_count] {
                                total_bytes += pkt.len();
                            }
                            offset += sent_count;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            Ok(total_bytes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut total_bytes = 0usize;
            for pkt in packets {
                for attempt in 0..4 {
                    match self.socket.try_send_to(pkt, wire_target) {
                        Ok(n) => {
                            total_bytes += n;
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            total_bytes += self.socket.send_to(pkt, wire_target).await?;
                            break;
                        }
                        // macOS/BSD ENOBUFS (55) or Linux ENOBUFS (105): yield briefly and retry.
                        Err(e)
                            if matches!(e.raw_os_error(), Some(55) | Some(105)) && attempt < 3 =>
                        {
                            tokio::task::yield_now().await;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            Ok(total_bytes)
        }
    }

    /// Track an in-flight outbound DHT RPC (`target`, transaction id `tid`) with a small reply
    /// budget, so only its replies can use the reserved DHT reply slots and a single queried
    /// attacker cannot flood/starve all 256 of them. The caller bounds how many are pending.
    pub(crate) fn register_dht_pending(&self, target: SocketAddr, tid: &[u8]) {
        if tid.is_empty() || tid.len() > MAX_DHT_TID_LEN {
            return;
        }
        let target = canonicalize_udp_addr(target);
        let mut map = self
            .active_dht_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert((target, tid.to_vec()), MAX_DHT_REPLIES_PER_PENDING_RPC);
        self.active_dht_count.store(map.len(), Ordering::Release);
    }

    pub(crate) fn unregister_dht_pending(&self, target: SocketAddr, tid: &[u8]) {
        let target = canonicalize_udp_addr(target);
        let mut map = self
            .active_dht_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&(target, tid.to_vec()));
        self.active_dht_count.store(map.len(), Ordering::Release);
    }

    /// Track an active uTP `(peer, recv_id)` connection so established uTP DATA/ACK/FIN frames
    /// receive dedicated `utp_tx` headroom protected against spoofed non-SYN floods.
    pub(crate) fn register_utp_conn(&self, key: (SocketAddr, u16)) {
        let key = (canonicalize_udp_addr(key.0), key.1);
        let mut set = self
            .active_utp_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.insert(key);
        self.active_utp_count.store(set.len(), Ordering::Release);
    }

    pub(crate) fn unregister_utp_conn(&self, key: (SocketAddr, u16)) {
        let key = (canonicalize_udp_addr(key.0), key.1);
        let mut set = self
            .active_utp_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.remove(&key);
        self.active_utp_count.store(set.len(), Ordering::Release);
    }

    /// Send a BEP-15 UDP tracker request and wait for the matching `transaction_id` response.
    /// Uses an RAII drop guard so cancelled futures never leak `pending_trackers` entries.
    pub async fn tracker_rpc(
        &self,
        target: SocketAddr,
        tx_id: u32,
        payload: &[u8],
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>> {
        let canonical = canonicalize_udp_addr(target);
        let wire_target = self.socket_target(canonical);
        let (tx, rx) = oneshot::channel();
        let key = (canonical, tx_id);
        {
            let mut map = self
                .pending_trackers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_PENDING_TRACKERS {
                map.retain(|_, sender| !sender.is_closed());
                if map.len() >= MAX_PENDING_TRACKERS {
                    return Err(BtError::Tracker("too many pending UDP tracker RPCs".into()));
                }
            }
            map.insert(key, tx);
            self.pending_tracker_count
                .store(map.len(), Ordering::Release);
        }
        let _guard = PendingTrackerGuard {
            map: self.pending_trackers.clone(),
            count: self.pending_tracker_count.clone(),
            key,
        };
        if let Err(err) = self.socket.send_to(payload, wire_target).await {
            return Err(BtError::Io(err));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(BtError::Tracker("tracker channel closed".into())),
            Err(_) => Err(BtError::Tracker(format!(
                "UDP tracker {canonical} timed out"
            ))),
        }
    }

    /// Discover this `UdpMux` socket's external NAT-mapped `SocketAddr` by sending an RFC 5389
    /// STUN Binding Request directly from the shared uTP/DHT UDP port. Enables simultaneous
    /// NAT-to-NAT uTP hole-punching using the exact port mapping owned by `UtpSocket`.
    pub async fn discover_stun_reflexive(
        &self,
        server: SocketAddr,
        timeout: std::time::Duration,
    ) -> Option<SocketAddr> {
        let canonical = canonicalize_udp_addr(server);
        let wire_target = self.socket_target(canonical);
        let mut tx_id = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut tx_id);
        let (tx, rx) = oneshot::channel();
        let key = (canonical, tx_id);
        {
            let mut map = self.pending_stun.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_PENDING_STUN {
                map.retain(|_, sender| !sender.is_closed());
                if map.len() >= MAX_PENDING_STUN {
                    return None;
                }
            }
            map.insert(key, tx);
            self.pending_stun_count.store(map.len(), Ordering::Release);
        }
        let _guard = PendingStunGuard {
            map: self.pending_stun.clone(),
            count: self.pending_stun_count.clone(),
            key,
        };
        let req = crate::stun::build_binding_request(tx_id);
        if self.socket.send_to(&req, wire_target).await.is_err() {
            return None;
        }
        let reply = tokio::time::timeout(timeout, rx).await.ok()?.ok()?;
        crate::stun::parse_binding_response(&reply, &tx_id)
    }

    pub async fn shutdown(&self) {
        if let Some(h) = self.reader_task.lock().await.take() {
            h.abort();
        }
    }
    pub fn shutdown_sync(&self) {
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
    }
}

impl Drop for UdpMux {
    fn drop(&mut self) {
        self.shutdown_sync();
    }
}

type KrpcTopLevel<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// Structural single-pass top-level KRPC dictionary walker: validates bencode framing to the
/// closing `e` (no trailing bytes, canonical non-negative digit lengths, no duplicate top-level
/// keys) and returns `(top_level_y, top_level_t)` without heap allocation.
fn inspect_krpc_top_level(pkt: &[u8]) -> Option<KrpcTopLevel<'_>> {
    fn bytes_at(pkt: &[u8], pos: usize) -> Option<(&[u8], usize)> {
        let colon_rel = pkt.get(pos..)?.iter().take(8).position(|&b| b == b':')?;
        let len_slice = pkt.get(pos..pos + colon_rel)?;
        if len_slice.is_empty()
            || (len_slice.len() > 1 && len_slice[0] == b'0')
            || !len_slice.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let len: usize = std::str::from_utf8(len_slice).ok()?.parse().ok()?;
        let start = pos + colon_rel + 1;
        let end = start.checked_add(len)?;
        Some((pkt.get(start..end)?, end))
    }
    // Position just past the value starting at `pos`.
    fn skip(pkt: &[u8], pos: usize, depth: u32) -> Option<usize> {
        if depth > 32 {
            return None;
        }
        match *pkt.get(pos)? {
            b'i' => {
                let end_rel = pkt.get(pos + 1..)?.iter().position(|&b| b == b'e')?;
                if end_rel == 0 {
                    return None;
                }
                Some(pos + 1 + end_rel + 1)
            }
            b'l' => {
                let mut p = pos + 1;
                while *pkt.get(p)? != b'e' {
                    p = skip(pkt, p, depth + 1)?;
                }
                Some(p + 1)
            }
            b'd' => {
                let mut p = pos + 1;
                while *pkt.get(p)? != b'e' {
                    let (_, after_key) = bytes_at(pkt, p)?;
                    p = skip(pkt, after_key, depth + 1)?;
                }
                Some(p + 1)
            }
            b'0'..=b'9' => bytes_at(pkt, pos).map(|(_, end)| end),
            _ => None,
        }
    }
    if pkt.first() != Some(&b'd') {
        return None;
    }
    let mut pos = 1;
    let mut msg_type: Option<&[u8]> = None;
    let mut tid: Option<&[u8]> = None;
    let mut seen_keys: Vec<&[u8]> = Vec::with_capacity(8);
    while *pkt.get(pos)? != b'e' {
        let (key, after_key) = bytes_at(pkt, pos)?;
        if seen_keys.contains(&key) {
            return None;
        }
        if seen_keys.len() >= 64 {
            return None;
        }
        seen_keys.push(key);
        if key == b"y" {
            let (val, end) = bytes_at(pkt, after_key)?;
            msg_type = Some(val);
            pos = end;
        } else if key == b"t" {
            let (val, end) = bytes_at(pkt, after_key)?;
            tid = Some(val);
            pos = end;
        } else {
            pos = skip(pkt, after_key, 1)?;
        }
    }
    if pos + 1 != pkt.len() {
        return None;
    }
    Some((msg_type, tid))
}

#[cfg(test)]
fn krpc_transaction_id(pkt: &[u8]) -> Option<&[u8]> {
    inspect_krpc_top_level(pkt).and_then(|(_, tid)| tid)
}

#[cfg(test)]
fn is_dht_reply_packet(pkt: &[u8]) -> bool {
    inspect_krpc_top_level(pkt).is_some_and(|(y, _)| matches!(y, Some(b"r" | b"e")))
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;

    #[test]
    fn krpc_transaction_ids_are_read_from_the_top_level_only() {
        assert_eq!(
            krpc_transaction_id(b"d1:rd2:id20:01234567890123456789e1:t4:abcd1:y1:re"),
            Some(b"abcd".as_slice())
        );
        // A `t` inside another value is not the transaction id.
        assert_eq!(
            krpc_transaction_id(b"d1:rd1:t4:fake1:xli1ei2ee5:nodes0:e1:t2:ok1:y1:re"),
            Some(b"ok".as_slice())
        );
        for junk in [
            b"d1:y1:re".as_slice(),
            b"d1:t".as_slice(),
            b"d1:t20:ab1:y1:re".as_slice(),
            b"d1:rd1:ai1e1:t2:aa".as_slice(),
            b"l1:t2:aae".as_slice(),
            b"d99999999999:te".as_slice(),
        ] {
            assert_eq!(krpc_transaction_id(junk), None, "{junk:?}");
        }
        let deep = [b"d1:r".as_slice(), &[b'l'; 64], &[b'e'; 64], b"1:t2:aae"].concat();
        assert_eq!(krpc_transaction_id(&deep), None);
    }

    #[tokio::test]
    async fn spoofed_replies_cannot_use_up_the_budget_of_a_pending_dht_rpc() {
        let mut ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = ch.mux.local_addr();
        let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node_addr = node.local_addr().unwrap();
        ch.mux.register_dht_pending(node_addr, b"real");
        // Reply-shaped junk "from" the queried node, as an off-path flood would forge it.
        for _ in 0..64 {
            node.send_to(b"d1:y1:re", addr).await.unwrap();
            node.send_to(b"d1:t4:nope1:y1:re", addr).await.unwrap();
        }
        let reply = b"d1:rd2:id20:01234567890123456789e1:t4:real1:y1:re";
        node.send_to(reply, addr).await.unwrap();
        let (from, pkt) = tokio::time::timeout(Duration::from_secs(2), ch.dht_rx.recv())
            .await
            .expect("the real reply gets through")
            .unwrap();
        assert_eq!(from, node_addr);
        assert_eq!(pkt, reply);
        assert!(ch.dht_rx.try_recv().is_err(), "no junk forwarded");
        ch.mux.unregister_dht_pending(node_addr, b"real");
        assert_eq!(ch.mux.active_dht_count.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn demuxes_dht_utp_and_tracker_packets() {
        let mut ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = ch.mux.local_addr();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // DHT packet
        sender.send_to(b"d1:t2:aa1:y1:qe", addr).await.unwrap();
        let (_, dht_pkt) = ch.dht_rx.recv().await.unwrap();
        assert_eq!(dht_pkt, b"d1:t2:aa1:y1:qe");

        // uTP ST_SYN packet (type=4, ver=1 => 0x41, 20 bytes)
        let mut utp_pkt = vec![0u8; 20];
        utp_pkt[0] = 0x41;
        sender.send_to(&utp_pkt, addr).await.unwrap();
        let (_, got_utp) = ch.utp_rx.recv().await.unwrap();
        assert_eq!(got_utp[0], 0x41);

        // Adversarial KRPC query embedding `1:y1:r` inside a value MUST NOT match reply fast-path
        assert!(!is_dht_reply_packet(
            b"d1:ad2:id20:012345678901234567891:v6:1:y1:re1:q4:ping1:t2:aa1:y1:qe"
        ));
        assert!(is_dht_reply_packet(
            b"d1:rd2:id20:01234567890123456789e1:t2:aa1:y1:re"
        ));

        ch.mux.shutdown().await;
    }

    #[tokio::test]
    async fn dual_stack_wildcard_canonicalizes_ipv4_mapped_addrs_for_dht_and_tracker() {
        let Ok(mut ch) = UdpMux::bind("[::]:0".parse().unwrap()).await else {
            return;
        };
        if !ch.mux.is_dual_stack() {
            ch.mux.shutdown().await;
            return;
        }
        let port = ch.mux.local_addr().port();
        let v4_dest: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_v4_addr = peer.local_addr().unwrap();

        // Register outbound DHT RPC with plain IPv4 address, send DHT reply from IPv4 peer:
        // UdpMux must unwrap `::ffff:127.0.0.1` back to plain `SocketAddr::V4` so reply matches!
        ch.mux.register_dht_pending(peer_v4_addr, b"aa");
        peer.send_to(b"d1:rd2:id20:01234567890123456789e1:t2:aa1:y1:re", v4_dest)
            .await
            .unwrap();
        let (from, pkt) = tokio::time::timeout(Duration::from_secs(2), ch.dht_rx.recv())
            .await
            .expect("DHT reply on dual-stack [::] must arrive")
            .unwrap();
        assert_eq!(from, peer_v4_addr, "source must be canonical IPv4");
        assert!(from.is_ipv4());
        assert_eq!(pkt, b"d1:rd2:id20:01234567890123456789e1:t2:aa1:y1:re");
        ch.mux.unregister_dht_pending(peer_v4_addr, b"aa");

        // Outbound send_to plain IPv4 from dual-stack [::] must reach IPv4 peer cleanly
        ch.mux.send_to(b"hello-v4", peer_v4_addr).await.unwrap();
        let mut rbuf = [0u8; 32];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut rbuf))
            .await
            .expect("dual-stack send_to IPv4 must succeed")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"hello-v4");

        // BEP-15 tracker_rpc to plain IPv4 over dual-stack [::] must match IPv4 reply
        let mux_clone = ch.mux.clone();
        let rpc_fut = tokio::spawn(async move {
            mux_clone
                .tracker_rpc(
                    peer_v4_addr,
                    0x11223344,
                    b"connect-req",
                    Duration::from_secs(2),
                )
                .await
        });
        let (qn, qfrom) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..qn], b"connect-req");
        let mut reply = [0u8; 16];
        reply[4..8].copy_from_slice(&0x11223344u32.to_be_bytes());
        peer.send_to(&reply, qfrom).await.unwrap();
        let got = rpc_fut.await.unwrap().unwrap();
        assert_eq!(got, reply);

        ch.mux.shutdown().await;
    }

    #[tokio::test]
    async fn send_batch_to_delivers_all_datagrams_in_order() {
        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let payloads: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i; 64 + i as usize]).collect();
        let slices: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let expected_bytes: usize = slices.iter().map(|s| s.len()).sum();

        let sent = ch.mux.send_batch_to(&slices, peer_addr).await.unwrap();
        assert_eq!(sent, expected_bytes);

        let mut buf = [0u8; 256];
        for expected in &payloads {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], expected.as_slice());
        }
        ch.mux.shutdown().await;
    }
}

#[cfg(target_os = "linux")]
const LINUX_UDP_BATCH_SIZE: usize = 32;

#[cfg(target_os = "linux")]
fn linux_sendmmsg_batch(
    sock: &UdpSocket,
    packets: &[&[u8]],
    target: SocketAddr,
) -> std::io::Result<usize> {
    use std::os::unix::io::AsRawFd;
    let count = packets.len().min(LINUX_UDP_BATCH_SIZE);
    let sock_addr = socket2::SockAddr::from(target);
    let mut iovecs: [libc::iovec; LINUX_UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; LINUX_UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let iovecs_ptr = iovecs.as_mut_ptr();
    let msgs_ptr = msgs.as_mut_ptr();
    for (i, pkt) in packets.iter().take(count).enumerate() {
        // SAFETY: `i < count <= LINUX_UDP_BATCH_SIZE`; writing via base raw pointers avoids
        // creating overlapping `&mut` borrows of `iovecs` that would invalidate prior `msg_iov` pointers.
        unsafe {
            iovecs_ptr.add(i).write(libc::iovec {
                iov_base: pkt.as_ptr() as *mut libc::c_void,
                iov_len: pkt.len(),
            });
            let hdr = &mut (*msgs_ptr.add(i)).msg_hdr;
            hdr.msg_name = sock_addr.as_ptr() as *mut libc::c_void;
            hdr.msg_namelen = sock_addr.len() as _;
            hdr.msg_iov = iovecs_ptr.add(i);
            hdr.msg_iovlen = 1 as _;
        }
    }
    // SAFETY: `sock.as_raw_fd()` is a live non-blocking UDP FD, and all pointers in `msgs`
    // (`iovecs`, `packets`, `sock_addr`) remain valid for the duration of the syscall.
    let rc = unsafe {
        libc::sendmmsg(
            sock.as_raw_fd(),
            msgs_ptr,
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

#[cfg(target_os = "linux")]
struct LinuxRecvBatch {
    bufs: Vec<Vec<u8>>,
    addrs: Vec<libc::sockaddr_storage>,
    lens: [usize; LINUX_UDP_BATCH_SIZE],
    addr_lens: [libc::socklen_t; LINUX_UDP_BATCH_SIZE],
}

#[cfg(target_os = "linux")]
impl LinuxRecvBatch {
    fn new() -> Self {
        Self {
            bufs: (0..LINUX_UDP_BATCH_SIZE)
                .map(|_| vec![0u8; MAX_UDP_DATAGRAM + 64])
                .collect(),
            addrs: vec![unsafe { std::mem::zeroed() }; LINUX_UDP_BATCH_SIZE],
            lens: [0; LINUX_UDP_BATCH_SIZE],
            addr_lens: [0; LINUX_UDP_BATCH_SIZE],
        }
    }

    fn recv_from(&mut self, sock: &UdpSocket) -> std::io::Result<usize> {
        use std::os::unix::io::AsRawFd;
        let mut iovecs: [libc::iovec; LINUX_UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; LINUX_UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let iovecs_ptr = iovecs.as_mut_ptr();
        let addrs_ptr = self.addrs.as_mut_ptr();
        let msgs_ptr = msgs.as_mut_ptr();
        for (i, buf) in self.bufs.iter_mut().enumerate().take(LINUX_UDP_BATCH_SIZE) {
            // SAFETY: `i < LINUX_UDP_BATCH_SIZE`; writing via base raw pointers avoids
            // invalidating previously stored `msg_name` / `msg_iov` pointers under Stacked Borrows.
            unsafe {
                iovecs_ptr.add(i).write(libc::iovec {
                    iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                    iov_len: buf.len(),
                });
                let hdr = &mut (*msgs_ptr.add(i)).msg_hdr;
                hdr.msg_name = addrs_ptr.add(i).cast();
                hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                hdr.msg_iov = iovecs_ptr.add(i);
                hdr.msg_iovlen = 1 as _;
            }
        }
        // SAFETY: `sock.as_raw_fd()` is live and all `bufs`/`addrs`/`iovecs` remain pinned and
        // valid throughout the `recvmmsg` call.
        let rc = unsafe {
            libc::recvmmsg(
                sock.as_raw_fd(),
                msgs_ptr,
                LINUX_UDP_BATCH_SIZE as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let count = (rc as usize).min(LINUX_UDP_BATCH_SIZE);
        for (i, msg) in msgs.iter().take(count).enumerate() {
            self.lens[i] = (msg.msg_len as usize).min(self.bufs[i].len());
            self.addr_lens[i] = msg.msg_hdr.msg_namelen;
        }
        Ok(count)
    }

    fn get(&self, idx: usize) -> Option<(&[u8], SocketAddr)> {
        let len = *self.lens.get(idx)?;
        let addr_len = *self.addr_lens.get(idx)?;
        let storage = self.addrs.get(idx)?;
        let sa = unsafe {
            socket2::SockAddr::try_init(|ptr, len_ptr| {
                std::ptr::copy_nonoverlapping(
                    (storage as *const libc::sockaddr_storage).cast::<u8>(),
                    ptr.cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_storage>(),
                );
                *len_ptr = addr_len;
                Ok(())
            })
            .ok()
            .map(|(_, addr)| addr)?
        };
        let std_addr = sa.as_socket()?;
        Some((&self.bufs[idx][..len], std_addr))
    }
}
