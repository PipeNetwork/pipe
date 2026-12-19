//! BitTorrent tracker client supporting BEP-15 UDP trackers (over `UdpMux`) and
//! compact HTTP/HTTPS trackers (BEP-3 / BEP-23).

use crate::bencode::{self, Value as BValue};
use crate::error::{BtError, Result};
use crate::udp_mux::UdpMux;
use reqwest::Client;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use url::Url;

const UDP_PROTOCOL_ID: u64 = 0x417_2710_1980;
const ACTION_CONNECT: u32 = 0;
const ACTION_ANNOUNCE: u32 = 1;
const MAX_TRACKER_HTTP_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackerEvent {
    None,
    Completed,
    Started,
    Stopped,
}

impl TrackerEvent {
    fn udp_code(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Completed => 1,
            Self::Started => 2,
            Self::Stopped => 3,
        }
    }

    fn http_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Completed => Some("completed"),
            Self::Started => Some("started"),
            Self::Stopped => Some("stopped"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AnnounceRequest {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: TrackerEvent,
}

#[derive(Clone, Debug, Default)]
pub struct AnnounceResponse {
    pub interval: u32,
    pub seeders: u32,
    pub leechers: u32,
    pub peers: Vec<SocketAddr>,
}

/// IP firewall policy applied to tracker hosts and tracker-returned peer referrals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackerIpPolicy {
    /// Strictly public routable IPs only (production default).
    PublicOnly,
    /// Public routable IPs plus explicit loopback (`127.0.0.0/8`, `::1`), still blocking
    /// RFC-1918 LAN, IPv6 ULA, link-local, CGNAT, and cloud metadata endpoints (`169.254.169.254`).
    LoopbackOrPublic,
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

fn ip_allowed_by_policy(ip: IpAddr, policy: TrackerIpPolicy) -> bool {
    let ip = canonical_ip(ip);
    match policy {
        TrackerIpPolicy::PublicOnly => !crate::webseed::is_non_public_ip(ip),
        TrackerIpPolicy::LoopbackOrPublic => {
            !crate::webseed::is_non_public_ip(ip) || ip.is_loopback()
        }
    }
}

/// Announce to either a `udp://` (BEP-15) or `http://`/`https://` tracker (blocks non-public
/// tracker IPs and non-public peer referrals by default against SSRF/LAN scanning).
pub async fn announce(
    tracker_url: &str,
    req: &AnnounceRequest,
    udp_mux: Option<&UdpMux>,
    http_client: &Client,
    timeout: Duration,
) -> Result<AnnounceResponse> {
    announce_with_policy(
        tracker_url,
        req,
        udp_mux,
        http_client,
        timeout,
        TrackerIpPolicy::PublicOnly,
    )
    .await
}

/// Announce to a tracker with explicit control over whether loopback tracker & peer IPs
/// are allowed (still blocks RFC-1918 LAN, link-local, and cloud metadata IPs).
pub async fn announce_with_options(
    tracker_url: &str,
    req: &AnnounceRequest,
    udp_mux: Option<&UdpMux>,
    http_client: &Client,
    timeout: Duration,
    allow_loopback: bool,
) -> Result<AnnounceResponse> {
    let policy = if allow_loopback {
        TrackerIpPolicy::LoopbackOrPublic
    } else {
        TrackerIpPolicy::PublicOnly
    };
    announce_with_policy(tracker_url, req, udp_mux, http_client, timeout, policy).await
}

/// Announce to a tracker enforcing an explicit [`TrackerIpPolicy`].
pub async fn announce_with_policy(
    tracker_url: &str,
    req: &AnnounceRequest,
    udp_mux: Option<&UdpMux>,
    _http_client: &Client,
    timeout: Duration,
    policy: TrackerIpPolicy,
) -> Result<AnnounceResponse> {
    let url = Url::parse(tracker_url)
        .map_err(|e| BtError::Tracker(format!("invalid tracker URL '{tracker_url}': {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BtError::Tracker(
            "tracker URL must not embed credentials".into(),
        ));
    }
    match url.scheme() {
        "udp" => {
            let mux = udp_mux
                .ok_or_else(|| BtError::Tracker("UDP tracker requires an active UdpMux".into()))?;
            announce_udp(&url, req, mux, timeout, policy).await
        }
        "http" | "https" => announce_http(&url, req, timeout, policy).await,
        other => Err(BtError::Tracker(format!(
            "unsupported tracker scheme '{other}'"
        ))),
    }
}

fn filter_tracker_peers(peers: Vec<SocketAddr>, policy: TrackerIpPolicy) -> Vec<SocketAddr> {
    peers
        .into_iter()
        .map(crate::udp_mux::canonicalize_udp_addr)
        .filter(|p| p.port() != 0 && ip_allowed_by_policy(p.ip(), policy))
        .take(128)
        .collect()
}

async fn announce_udp(
    url: &Url,
    req: &AnnounceRequest,
    mux: &UdpMux,
    timeout: Duration,
    policy: TrackerIpPolicy,
) -> Result<AnnounceResponse> {
    let host = url
        .host_str()
        .ok_or_else(|| BtError::Tracker("UDP tracker missing host".into()))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let port = url.port().unwrap_or(6969);
    let resolved: Vec<SocketAddr> = if let Ok(ip) = host_clean.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::time::timeout(timeout, tokio::net::lookup_host((host_clean, port)))
            .await
            .map_err(|_| BtError::Tracker(format!("UDP tracker DNS timeout for {host}:{port}")))??
            .collect()
    };
    if resolved.is_empty() {
        return Err(BtError::Tracker(format!(
            "could not resolve UDP tracker {host}:{port}"
        )));
    }
    if resolved
        .iter()
        .any(|a| !ip_allowed_by_policy(a.ip(), policy))
    {
        return Err(BtError::Tracker(format!(
            "refusing UDP tracker '{host}' resolving to disallowed IP"
        )));
    }
    let mut candidate_addrs: Vec<SocketAddr> = Vec::new();
    if mux.is_dual_stack() {
        if let Some(v6) = resolved.iter().copied().find(SocketAddr::is_ipv6) {
            candidate_addrs.push(crate::udp_mux::canonicalize_udp_addr(v6));
        }
        if let Some(v4) = resolved.iter().copied().find(SocketAddr::is_ipv4) {
            let c = crate::udp_mux::canonicalize_udp_addr(v4);
            if !candidate_addrs.contains(&c) {
                candidate_addrs.push(c);
            }
        }
    } else {
        let want_v4 = mux.local_addr().is_ipv4();
        if let Some(a) = resolved.iter().copied().find(|a| a.is_ipv4() == want_v4) {
            candidate_addrs.push(crate::udp_mux::canonicalize_udp_addr(a));
        }
    }
    if candidate_addrs.is_empty() {
        return Err(BtError::Tracker(format!(
            "UDP tracker '{host}' has no address matching local socket IP family"
        )));
    }

    // Step 1: BEP-15 Connect (with IPv6 -> IPv4 fallback on dual-stack `[::]` sockets)
    let per_addr_timeout = if candidate_addrs.len() > 1 {
        (timeout / 2).max(Duration::from_secs(2))
    } else {
        timeout
    };
    let mut connected: Option<(SocketAddr, u64)> = None;
    let mut last_connect_err: Option<BtError> = None;
    for addr in candidate_addrs {
        let tx_connect: u32 = rand::random();
        let mut connect_pkt = [0u8; 16];
        connect_pkt[0..8].copy_from_slice(&UDP_PROTOCOL_ID.to_be_bytes());
        connect_pkt[8..12].copy_from_slice(&ACTION_CONNECT.to_be_bytes());
        connect_pkt[12..16].copy_from_slice(&tx_connect.to_be_bytes());
        match mux
            .tracker_rpc(addr, tx_connect, &connect_pkt, per_addr_timeout)
            .await
        {
            Ok(reply) => {
                if reply.len() < 16 {
                    last_connect_err = Some(BtError::Tracker("short BEP-15 connect reply".into()));
                    continue;
                }
                let action = u32::from_be_bytes([reply[0], reply[1], reply[2], reply[3]]);
                if action != ACTION_CONNECT {
                    last_connect_err = Some(BtError::Tracker(format!(
                        "BEP-15 connect returned error action {action}"
                    )));
                    continue;
                }
                let conn_id = u64::from_be_bytes(reply[8..16].try_into().unwrap_or([0; 8]));
                connected = Some((addr, conn_id));
                break;
            }
            Err(e) => {
                last_connect_err = Some(e);
            }
        }
    }
    let (addr, conn_id) = connected.ok_or_else(|| {
        last_connect_err.unwrap_or_else(|| BtError::Tracker("BEP-15 connect failed".into()))
    })?;

    // Step 2: BEP-15 Announce (98 bytes)
    let tx_announce: u32 = rand::random();
    let key: u32 = rand::random();
    let mut pkt = [0u8; 98];
    pkt[0..8].copy_from_slice(&conn_id.to_be_bytes());
    pkt[8..12].copy_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
    pkt[12..16].copy_from_slice(&tx_announce.to_be_bytes());
    pkt[16..36].copy_from_slice(&req.info_hash);
    pkt[36..56].copy_from_slice(&req.peer_id);
    pkt[56..64].copy_from_slice(&req.downloaded.to_be_bytes());
    pkt[64..72].copy_from_slice(&req.left.to_be_bytes());
    pkt[72..80].copy_from_slice(&req.uploaded.to_be_bytes());
    pkt[80..84].copy_from_slice(&req.event.udp_code().to_be_bytes());
    pkt[84..88].copy_from_slice(&0u32.to_be_bytes()); // IP = 0 (default)
    pkt[88..92].copy_from_slice(&key.to_be_bytes());
    pkt[92..96].copy_from_slice(&(-1i32).to_be_bytes()); // num_want = -1
    pkt[96..98].copy_from_slice(&req.port.to_be_bytes());

    let ann_reply = mux.tracker_rpc(addr, tx_announce, &pkt, timeout).await?;
    if ann_reply.len() < 20 {
        return Err(BtError::Tracker("short BEP-15 announce reply".into()));
    }
    let ann_action = u32::from_be_bytes([ann_reply[0], ann_reply[1], ann_reply[2], ann_reply[3]]);
    if ann_action != ACTION_ANNOUNCE {
        let msg = String::from_utf8_lossy(&ann_reply[8..]);
        return Err(BtError::Tracker(format!("UDP tracker error: {msg}")));
    }
    let interval = u32::from_be_bytes([ann_reply[8], ann_reply[9], ann_reply[10], ann_reply[11]]);
    let leechers = u32::from_be_bytes([ann_reply[12], ann_reply[13], ann_reply[14], ann_reply[15]]);
    let seeders = u32::from_be_bytes([ann_reply[16], ann_reply[17], ann_reply[18], ann_reply[19]]);
    let raw_peers = if addr.is_ipv6() {
        parse_compact_peers_v6(&ann_reply[20..])
    } else {
        parse_compact_peers_v4(&ann_reply[20..])
    };
    let peer_policy = if canonical_ip(addr.ip()).is_loopback() {
        TrackerIpPolicy::LoopbackOrPublic
    } else {
        policy
    };
    let peers = filter_tracker_peers(raw_peers, peer_policy);

    Ok(AnnounceResponse {
        interval,
        seeders,
        leechers,
        peers,
    })
}

/// Shared public-IP-pinned HTTP tracker client so announces reuse OS CA root stores,
/// TLS sessions, and HTTP keep-alive pools instead of rebuilding a `reqwest::Client` per announce.
fn public_tracker_http_client() -> Result<&'static Client> {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c);
    }
    pipe_pq::tls::install_default();
    let built = Client::builder()
        .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(crate::webseed::PublicDnsResolver))
        .connect_timeout(Duration::from_secs(10))
        .build()?;
    let _ = CLIENT.set(built);
    Ok(CLIENT
        .get()
        .expect("public tracker HTTP client initialized"))
}

/// Shared loopback-or-public HTTP tracker client (no proxy, still blocking RFC-1918, ULA,
/// link-local, CGNAT, and cloud metadata IPs at DNS resolution time).
fn loopback_or_public_tracker_http_client() -> Result<&'static Client> {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c);
    }
    pipe_pq::tls::install_default();
    let built = Client::builder()
        .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(crate::webseed::LoopbackOrPublicDnsResolver))
        .connect_timeout(Duration::from_secs(10))
        .build()?;
    let _ = CLIENT.set(built);
    Ok(CLIENT
        .get()
        .expect("loopback-or-public tracker HTTP client initialized"))
}

async fn announce_http(
    url: &Url,
    req: &AnnounceRequest,
    timeout: Duration,
    policy: TrackerIpPolicy,
) -> Result<AnnounceResponse> {
    let host = url
        .host_str()
        .ok_or_else(|| BtError::Tracker("HTTP tracker missing host".into()))?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let host_lower = host_clean.trim_end_matches('.').to_ascii_lowercase();
    let is_localhost_name = host_lower == "localhost" || host_lower.ends_with(".localhost");
    if host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || (is_localhost_name && policy != TrackerIpPolicy::LoopbackOrPublic)
    {
        return Err(BtError::Tracker(format!(
            "refusing internal HTTP tracker host '{host}'"
        )));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if !ip_allowed_by_policy(ip, policy) {
            return Err(BtError::Tracker(format!(
                "refusing HTTP tracker '{host}' resolving to disallowed IP"
            )));
        }
    }
    let client = match policy {
        TrackerIpPolicy::PublicOnly => public_tracker_http_client()?,
        TrackerIpPolicy::LoopbackOrPublic => loopback_or_public_tracker_http_client()?,
    };
    let mut base_url = url.clone();
    base_url.set_fragment(None);
    let sep = if base_url.query().is_some() { '&' } else { '?' };
    let mut full = format!(
        "{base_url}{sep}info_hash={}&peer_id={}&port={}&uploaded={}&downloaded={}&left={}&compact=1",
        percent_encode_bytes(&req.info_hash),
        percent_encode_bytes(&req.peer_id),
        req.port,
        req.uploaded,
        req.downloaded,
        req.left
    );
    if let Some(ev) = req.event.http_str() {
        full.push_str("&event=");
        full.push_str(ev);
    }

    let mut resp = tokio::time::timeout(timeout, client.get(&full).timeout(timeout).send())
        .await
        .map_err(|_| BtError::Tracker(format!("HTTP tracker {url} timed out")))??;
    if !resp.status().is_success() {
        return Err(BtError::Tracker(format!(
            "HTTP tracker returned status {}",
            resp.status()
        )));
    }
    if let Some(cl) = resp.content_length() {
        if cl > MAX_TRACKER_HTTP_BODY_BYTES as u64 {
            return Err(BtError::Tracker(format!(
                "HTTP tracker response ({cl} bytes) exceeds 1 MiB limit"
            )));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = tokio::time::timeout(timeout, resp.chunk())
        .await
        .map_err(|_| BtError::Tracker("HTTP tracker body timed out".into()))??
    {
        if body.len().saturating_add(chunk.len()) > MAX_TRACKER_HTTP_BODY_BYTES {
            return Err(BtError::Tracker(
                "HTTP tracker response exceeded 1 MiB limit".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let val = bencode::decode_lenient(&body)?;
    if let Some(reason) = val.dict_get(b"failure reason").and_then(BValue::as_str) {
        return Err(BtError::Tracker(format!("tracker failure: {reason}")));
    }
    let interval = val
        .dict_get(b"interval")
        .and_then(BValue::as_int)
        .unwrap_or(1800)
        .clamp(30, u32::MAX as i64) as u32;
    let seeders = val
        .dict_get(b"complete")
        .and_then(BValue::as_int)
        .unwrap_or(0)
        .clamp(0, u32::MAX as i64) as u32;
    let leechers = val
        .dict_get(b"incomplete")
        .and_then(BValue::as_int)
        .unwrap_or(0)
        .clamp(0, u32::MAX as i64) as u32;

    let mut peers = Vec::new();
    if let Some(p) = val.dict_get(b"peers") {
        if let Some(raw) = p.as_bytes() {
            peers.extend(parse_compact_peers_v4(raw));
        } else if let Some(list) = p.as_list() {
            for item in list {
                if let (Some(ip_str), Some(port)) = (
                    item.dict_get(b"ip").and_then(BValue::as_str),
                    item.dict_get(b"port").and_then(BValue::as_int),
                ) {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        if (1..=65535).contains(&port) {
                            peers.push(SocketAddr::new(ip, port as u16));
                        }
                    }
                }
            }
        }
    }
    if let Some(raw6) = val.dict_get(b"peers6").and_then(BValue::as_bytes) {
        peers.extend(parse_compact_peers_v6(raw6));
    }
    let peers = filter_tracker_peers(peers, policy);

    Ok(AnnounceResponse {
        interval,
        seeders,
        leechers,
        peers,
    })
}

pub fn parse_compact_peers_v4(raw: &[u8]) -> Vec<SocketAddr> {
    raw.as_chunks::<6>()
        .0
        .iter()
        .filter_map(|c| {
            let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
            let port = u16::from_be_bytes([c[4], c[5]]);
            (port != 0).then(|| SocketAddr::new(IpAddr::V4(ip), port))
        })
        .collect()
}

pub fn parse_compact_peers_v6(raw: &[u8]) -> Vec<SocketAddr> {
    raw.as_chunks::<18>()
        .0
        .iter()
        .filter_map(|c| {
            let octets: [u8; 16] = c[..16].try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([c[16], c[17]]);
            (port != 0).then(|| SocketAddr::new(IpAddr::V6(ip), port))
        })
        .collect()
}

pub fn encode_compact_peers_v4(peers: &[SocketAddr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(peers.len() * 6);
    for p in peers {
        if let SocketAddr::V4(v4) = p {
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
    }
    out
}

fn percent_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::net::UdpSocket;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn http_tracker_parses_compact_peers() {
        let server = MockServer::start().await;
        let peer_addr: SocketAddr = "198.51.100.12:6881".parse().unwrap();
        let mut dict = BTreeMap::new();
        dict.insert(b"complete".to_vec(), BValue::Int(4));
        dict.insert(b"incomplete".to_vec(), BValue::Int(2));
        dict.insert(b"interval".to_vec(), BValue::Int(900));
        dict.insert(
            b"peers".to_vec(),
            BValue::Bytes(encode_compact_peers_v4(&[peer_addr])),
        );
        let body = bencode::encode(&BValue::Dict(dict));

        Mock::given(method("GET"))
            .and(path("/announce"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&server)
            .await;

        let client = Client::new();
        let req = AnnounceRequest {
            info_hash: [0x11; 20],
            peer_id: *b"-PB0300-123456789012",
            port: 6881,
            uploaded: 0,
            downloaded: 0,
            left: 1024,
            event: TrackerEvent::Started,
        };
        let res = announce_with_options(
            &format!("{}/announce", server.uri()),
            &req,
            None,
            &client,
            Duration::from_secs(3),
            true,
        )
        .await
        .unwrap();
        assert_eq!(res.seeders, 4);
        assert_eq!(res.leechers, 2);
        assert_eq!(res.peers, vec![peer_addr]);

        assert!(announce(
            &format!("{}/announce", server.uri()),
            &req,
            None,
            &client,
            Duration::from_secs(3),
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn udp_bep15_tracker_connect_and_announce() {
        let fake_tracker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tracker_addr = fake_tracker.local_addr().unwrap();
        let advertised: SocketAddr = "203.0.113.7:51413".parse().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            // Connect request
            let (n, src) = fake_tracker.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 16);
            let tx1 = &buf[12..16];
            let mut rep1 = [0u8; 16];
            rep1[0..4].copy_from_slice(&0u32.to_be_bytes());
            rep1[4..8].copy_from_slice(tx1);
            rep1[8..16].copy_from_slice(&0xdead_beef_cafe_babeu64.to_be_bytes());
            fake_tracker.send_to(&rep1, src).await.unwrap();

            // Announce request
            let (n2, src2) = fake_tracker.recv_from(&mut buf).await.unwrap();
            assert_eq!(n2, 98);
            let tx2 = &buf[12..16];
            let mut rep2 = Vec::new();
            rep2.extend_from_slice(&1u32.to_be_bytes());
            rep2.extend_from_slice(tx2);
            rep2.extend_from_slice(&600u32.to_be_bytes());
            rep2.extend_from_slice(&1u32.to_be_bytes());
            rep2.extend_from_slice(&3u32.to_be_bytes());
            rep2.extend_from_slice(&encode_compact_peers_v4(&[advertised]));
            fake_tracker.send_to(&rep2, src2).await.unwrap();
        });

        let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let req = AnnounceRequest {
            info_hash: [0x22; 20],
            peer_id: *b"-PB0300-000000000001",
            port: 6881,
            uploaded: 0,
            downloaded: 0,
            left: 100,
            event: TrackerEvent::Started,
        };
        let res = announce_with_options(
            &format!("udp://{tracker_addr}/announce"),
            &req,
            Some(&ch.mux),
            &Client::new(),
            Duration::from_secs(3),
            true,
        )
        .await
        .unwrap();
        assert_eq!(res.seeders, 3);
        assert_eq!(res.peers, vec![advertised]);

        assert!(announce(
            &format!("udp://{tracker_addr}/announce"),
            &req,
            Some(&ch.mux),
            &Client::new(),
            Duration::from_secs(3),
        )
        .await
        .is_err());
        ch.mux.shutdown().await;
    }
}
