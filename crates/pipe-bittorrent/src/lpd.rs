//! BEP-14 Local Peer Discovery (LPD) over LAN multicast (`239.192.152.143:6771`) so machines
//! on the same office LAN, home network, or multi-node GPU cluster discover each other at LAN
//! line rate without external trackers, DHT, or WAN WebSeed egress.
//!
//! Security & BEP-27 invariants:
//! - Strictly LAN-scoped (`IP_MULTICAST_TTL = 1`): announcements never route past the local subnet.
//! - Rejects any source IP outside RFC-1918 / IPv6 ULA / link-local / loopback.
//! - Per-source rate limiting with a bounded table prevents multicast floods from causing dial storms.
//! - Random per-node `cookie` suppresses self-echoes while still allowing distinct local processes
//!   on the same host to discover each other.
//! - Callers MUST NOT register BEP-27 `private: 1` torrents with LPD.

use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

pub const LPD_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 192, 152, 143);
pub const LPD_PORT: u16 = 6771;
const MAX_LPD_PACKET_BYTES: usize = 1024;
const MAX_LPD_HEADER_LINES: usize = 16;
const MAX_LPD_TRACKED_HASHES: usize = 512;
const MAX_LPD_RATE_ENTRIES: usize = 256;
const MAX_LPD_MSGS_PER_IP_WINDOW: u32 = 20;
const LPD_RATE_WINDOW: Duration = Duration::from_secs(10);
const LPD_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpdAnnouncement {
    pub port: u16,
    pub infohash: [u8; 20],
    pub cookie: Option<String>,
}

/// Encode a BEP-14 `BT-SEARCH * HTTP/1.1` multicast announcement datagram.
pub fn encode_lpd_search(
    multicast_dest: SocketAddr,
    listen_port: u16,
    infohash: &[u8; 20],
    cookie: &str,
) -> Vec<u8> {
    let host = match multicast_dest {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    };
    let ih_hex = hex::encode_upper(infohash);
    format!(
        "BT-SEARCH * HTTP/1.1\r\nHost: {host}\r\nPort: {listen_port}\r\ncookie: {cookie}\r\nInfohash: {ih_hex}\r\n\r\n\r\n"
    )
    .into_bytes()
}

/// Parse a BEP-14 `BT-SEARCH * HTTP/1.1` packet, rejecting oversized, malformed, or port-0 packets.
pub fn parse_lpd_search(raw: &[u8]) -> Option<LpdAnnouncement> {
    if raw.is_empty() || raw.len() > MAX_LPD_PACKET_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    let first = lines.next()?.trim_end_matches('\r').trim();
    if first != "BT-SEARCH * HTTP/1.1" {
        return None;
    }
    let mut port: Option<u16> = None;
    let mut infohash: Option<[u8; 20]> = None;
    let mut cookie: Option<String> = None;
    for line in lines.take(MAX_LPD_HEADER_LINES) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Port") {
            let p: u16 = val.parse().ok()?;
            if p < 1024 {
                return None;
            }
            port = Some(p);
        } else if key.eq_ignore_ascii_case("Infohash") {
            if val.len() != 40 || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let bytes = hex::decode(val).ok()?;
            if bytes.len() != 20 {
                return None;
            }
            let mut arr = [0u8; 20];
            arr.copy_from_slice(&bytes);
            infohash = Some(arr);
        } else if key.eq_ignore_ascii_case("cookie")
            && !val.is_empty()
            && val.len() <= 64
            && val
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_control())
        {
            cookie = Some(val.to_owned());
        }
    }
    Some(LpdAnnouncement {
        port: port?,
        infohash: infohash?,
        cookie,
    })
}

/// Only allow private LAN (RFC-1918 / IPv6 ULA) source addresses for BEP-14 LPD, rejecting
/// public WAN, loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`),
/// and cloud metadata endpoints (`fd00:ec2::254`) so LAN multicast cannot force dials to host
/// loopback services or cloud metadata endpoints.
pub fn is_allowed_lpd_source(ip: IpAddr) -> bool {
    is_allowed_lpd_source_with_options(ip, false)
}

fn is_allowed_lpd_source_with_options(ip: IpAddr, allow_loopback: bool) -> bool {
    let is_allowed_v4 = |v4: Ipv4Addr| -> bool {
        if v4.is_loopback() {
            return allow_loopback;
        }
        v4.is_private()
    };
    match ip {
        IpAddr::V4(v4) => is_allowed_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_v4(mapped);
            }
            if v6.is_loopback() {
                return allow_loopback;
            }
            // Reject AWS EC2 IPv6 IMDS (`fd00:ec2::254`)
            if v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return false;
            }
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00
        }
    }
}

struct LpdRateLimiter {
    buckets: HashMap<IpAddr, (Instant, u32)>,
    order: VecDeque<IpAddr>,
}

impl LpdRateLimiter {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn allow(&mut self, raw_ip: IpAddr) -> bool {
        let ip = crate::webseed::normalize_rate_limit_ip(raw_ip);
        let now = Instant::now();
        if let Some((since, count)) = self.buckets.get_mut(&ip) {
            if now.saturating_duration_since(*since) >= LPD_RATE_WINDOW {
                *since = now;
                *count = 1;
                return true;
            }
            if *count >= MAX_LPD_MSGS_PER_IP_WINDOW {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.buckets.len() >= MAX_LPD_RATE_ENTRIES {
            self.buckets
                .retain(|_, (since, _)| now.saturating_duration_since(*since) < LPD_RATE_WINDOW);
            if self.buckets.len() >= MAX_LPD_RATE_ENTRIES {
                while let Some(oldest) = self.order.pop_front() {
                    if self.buckets.remove(&oldest).is_some() {
                        break;
                    }
                }
            }
        }
        self.buckets.insert(ip, (now, 1));
        self.order.push_back(ip);
        if self.order.len() > MAX_LPD_RATE_ENTRIES * 2 {
            self.order.retain(|k| self.buckets.contains_key(k));
        }
        true
    }
}

type LpdSubscribers = HashMap<[u8; 20], (u64, mpsc::Sender<SocketAddr>)>;

/// Active BEP-14 Local Peer Discovery service bound to LAN multicast (`239.192.152.143:6771`).
pub struct LpdService {
    socket: Arc<UdpSocket>,
    dest: SocketAddr,
    listen_port: u16,
    cookie: String,
    subscribers: Arc<StdMutex<LpdSubscribers>>,
    next_reg_id: std::sync::atomic::AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    tasks: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl LpdService {
    /// Start BEP-14 LAN multicast discovery for `listen_port` on standard `239.192.152.143:6771`.
    /// Returns `None` gracefully if the OS/container forbids multicast UDP sockets.
    pub fn start(listen_port: u16) -> Option<Arc<Self>> {
        if listen_port == 0 {
            return None;
        }
        let dest = SocketAddr::V4(SocketAddrV4::new(LPD_MULTICAST_V4, LPD_PORT));
        let sock = bind_lpd_multicast_socket(LPD_MULTICAST_V4, LPD_PORT).ok()?;
        Some(Self::from_socket(sock, dest, listen_port, false))
    }

    /// Start LPD over an arbitrary bound UDP socket and target address (used in deterministic
    /// loopback tests without relying on host multicast routing).
    #[cfg(test)]
    fn start_on_custom(sock: UdpSocket, dest: SocketAddr, listen_port: u16) -> Arc<Self> {
        Self::from_socket(sock, dest, listen_port, true)
    }

    fn from_socket(
        sock: UdpSocket,
        dest: SocketAddr,
        listen_port: u16,
        allow_loopback: bool,
    ) -> Arc<Self> {
        let socket = Arc::new(sock);
        let cookie = format!("{:016x}", rand::random::<u64>());
        let subscribers: Arc<StdMutex<LpdSubscribers>> = Arc::new(StdMutex::new(HashMap::new()));
        let (shutdown_tx, mut shutdown_rx_recv) = watch::channel(false);
        let mut shutdown_rx_ann = shutdown_tx.subscribe();

        let svc = Arc::new(Self {
            socket: socket.clone(),
            dest,
            listen_port,
            cookie: cookie.clone(),
            subscribers: subscribers.clone(),
            next_reg_id: std::sync::atomic::AtomicU64::new(1),
            shutdown_tx,
            tasks: StdMutex::new(Vec::new()),
        });

        // Inbound multicast listener task
        let recv_sock = socket.clone();
        let recv_subs = subscribers.clone();
        let recv_cookie = cookie.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; MAX_LPD_PACKET_BYTES + 16];
            let mut limiter = LpdRateLimiter::new();
            loop {
                let recv = tokio::select! {
                    biased;
                    _ = shutdown_rx_recv.changed() => {
                        if *shutdown_rx_recv.borrow() {
                            break;
                        }
                        continue;
                    }
                    r = recv_sock.recv_from(&mut buf) => r,
                };
                let Ok((n, src)) = recv else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if !is_allowed_lpd_source_with_options(src.ip(), allow_loopback) {
                    continue;
                }
                let Some(ann) = parse_lpd_search(&buf[..n]) else {
                    continue;
                };
                if ann.cookie.as_deref() == Some(recv_cookie.as_str()) {
                    continue;
                }
                if ann.port == listen_port && src.ip().is_loopback() {
                    continue;
                }
                let tx = {
                    let guard = recv_subs.lock().unwrap_or_else(|e| e.into_inner());
                    guard.get(&ann.infohash).map(|(_, tx)| tx.clone())
                };
                let Some(tx) = tx else {
                    continue;
                };
                if !limiter.allow(src.ip()) {
                    continue;
                }
                let peer = SocketAddr::new(src.ip(), ann.port);
                let _ = tx.try_send(peer);
            }
        });

        // Periodic LAN re-announcement task
        let ann_sock = socket;
        let ann_subs = subscribers;
        let ann_cookie = cookie;
        let ann_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(
                tokio::time::Instant::now() + LPD_ANNOUNCE_INTERVAL,
                LPD_ANNOUNCE_INTERVAL,
            );
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx_ann.changed() => {
                        if *shutdown_rx_ann.borrow() {
                            break;
                        }
                    }
                    _ = tick.tick() => {
                        let hashes: Vec<[u8; 20]> = {
                            let guard = ann_subs.lock().unwrap_or_else(|e| e.into_inner());
                            guard.keys().copied().collect()
                        };
                        for ih in hashes {
                            let pkt = encode_lpd_search(dest, listen_port, &ih, &ann_cookie);
                            let _ = ann_sock.send_to(&pkt, dest).await;
                        }
                    }
                }
            }
        });

        {
            let mut t = svc.tasks.lock().unwrap_or_else(|e| e.into_inner());
            t.push(recv_task);
            t.push(ann_task);
        }
        svc
    }

    /// Register a public swarm's wire infohash for LAN peer discovery and immediately send one
    /// BEP-14 multicast announcement. Returns `(registration_id, receiver)` so stale swarms
    /// cannot unregister a newer replacement swarm for the same infohash.
    pub async fn register_swarm(
        &self,
        infohash: [u8; 20],
    ) -> Option<(u64, mpsc::Receiver<SocketAddr>)> {
        let (tx, rx) = mpsc::channel(64);
        let reg_id = self
            .next_reg_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut guard = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.contains_key(&infohash) && guard.len() >= MAX_LPD_TRACKED_HASHES {
                return None;
            }
            guard.insert(infohash, (reg_id, tx));
        }
        self.announce_now(&infohash).await;
        Some((reg_id, rx))
    }

    /// Immediately transmit a BEP-14 `BT-SEARCH` announcement for `infohash`.
    pub async fn announce_now(&self, infohash: &[u8; 20]) {
        let pkt = encode_lpd_search(self.dest, self.listen_port, infohash, &self.cookie);
        let _ = self.socket.send_to(&pkt, self.dest).await;
    }

    pub fn unregister_swarm(&self, infohash: &[u8; 20], reg_id: u64) {
        let mut guard = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        if guard.get(infohash).is_some_and(|(id, _)| *id == reg_id) {
            guard.remove(infohash);
        }
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for handle in tasks.drain(..) {
            handle.abort();
        }
    }
}

impl Drop for LpdService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn bind_lpd_multicast_socket(group: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    {
        let _ = sock.set_reuse_port(true);
    }
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    sock.bind(&bind_addr.into())?;
    sock.set_multicast_ttl_v4(1)?;
    sock.set_multicast_loop_v4(true)?;
    sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bep14_lpd_codec_and_source_ip_firewall() {
        let dest = SocketAddr::V4(SocketAddrV4::new(LPD_MULTICAST_V4, LPD_PORT));
        let ih = [0xABu8; 20];
        let pkt = encode_lpd_search(dest, 6881, &ih, "deadbeef01020304");
        let parsed = parse_lpd_search(&pkt).unwrap();
        assert_eq!(parsed.port, 6881);
        assert_eq!(parsed.infohash, ih);
        assert_eq!(parsed.cookie.as_deref(), Some("deadbeef01020304"));

        // Reject malformed header, port 0 / privileged ports (< 1024), short infohash, oversized packet
        assert!(parse_lpd_search(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_lpd_search(
            b"BT-SEARCH * HTTP/1.1\r\nPort: 0\r\nInfohash: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n"
        )
        .is_none());
        assert!(parse_lpd_search(
            b"BT-SEARCH * HTTP/1.1\r\nPort: 80\r\nInfohash: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n"
        )
        .is_none());
        assert!(
            parse_lpd_search(b"BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 1234\r\n\r\n")
                .is_none()
        );
        assert!(parse_lpd_search(&vec![b'A'; MAX_LPD_PACKET_BYTES + 1]).is_none());

        // Source IP firewall: private LAN / IPv6 ULA allowed; loopback, link-local, metadata, public WAN blocked
        assert!(is_allowed_lpd_source("192.168.1.42".parse().unwrap()));
        assert!(is_allowed_lpd_source("10.0.0.8".parse().unwrap()));
        assert!(is_allowed_lpd_source("172.16.5.1".parse().unwrap()));
        assert!(is_allowed_lpd_source("fd12:3456::1".parse().unwrap()));
        assert!(!is_allowed_lpd_source("169.254.1.2".parse().unwrap()));
        assert!(!is_allowed_lpd_source("127.0.0.1".parse().unwrap()));
        assert!(!is_allowed_lpd_source("::1".parse().unwrap()));
        assert!(!is_allowed_lpd_source("fe80::1".parse().unwrap()));
        assert!(!is_allowed_lpd_source("8.8.8.8".parse().unwrap()));
        assert!(!is_allowed_lpd_source("203.0.113.10".parse().unwrap()));
        assert!(!is_allowed_lpd_source("2001:db8::1".parse().unwrap()));
        assert!(!is_allowed_lpd_source("169.254.169.254".parse().unwrap()));
        assert!(!is_allowed_lpd_source("169.254.170.2".parse().unwrap()));
        assert!(!is_allowed_lpd_source(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(!is_allowed_lpd_source("fd00:ec2::254".parse().unwrap()));
    }

    #[tokio::test]
    async fn lpd_service_discovers_peer_and_ignores_self_cookie() {
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let lpd_a = LpdService::start_on_custom(sock_a, addr_b, 16881);
        let lpd_b = LpdService::start_on_custom(sock_b, addr_a, 16882);

        let ih = [0x42u8; 20];
        let (reg_b, mut rx_b) = lpd_b.register_swarm(ih).await.unwrap();
        let (_reg_a, mut rx_a) = lpd_a.register_swarm(ih).await.unwrap();

        // `register_swarm` already sends an initial announcement; ensure both peers discovered each other.
        let found_by_b = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("B must discover A via LPD")
            .unwrap();
        assert_eq!(
            found_by_b,
            SocketAddr::new("127.0.0.1".parse().unwrap(), 16881)
        );

        // Now send B -> A explicitly (B registered before A did, so re-announce now that A is registered).
        lpd_b.announce_now(&ih).await;
        let found_by_a = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .expect("A must discover B via LPD")
            .unwrap();
        assert_eq!(
            found_by_a,
            SocketAddr::new("127.0.0.1".parse().unwrap(), 16882)
        );

        // Self-echo with B's own cookie must be suppressed cleanly.
        let self_pkt = encode_lpd_search(addr_b, 16889, &ih, &lpd_b.cookie);
        lpd_a.socket.send_to(&self_pkt, addr_b).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), rx_b.recv())
                .await
                .is_err(),
            "LPD must ignore announcements carrying its own cookie"
        );

        // Re-registering the same infohash produces a new reg_id; stale unregister must not remove it.
        let (reg_b2, _rx_b2) = lpd_b.register_swarm(ih).await.unwrap();
        assert_ne!(reg_b, reg_b2);
        lpd_b.unregister_swarm(&ih, reg_b);
        assert!(lpd_b.subscribers.lock().unwrap().contains_key(&ih));
        lpd_b.unregister_swarm(&ih, reg_b2);
        assert!(!lpd_b.subscribers.lock().unwrap().contains_key(&ih));

        lpd_a.shutdown();
        lpd_b.shutdown();
    }
}
