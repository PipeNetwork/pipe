//! Pure-Rust WebRTC DataChannel seeder transport (`pipe-bt-v1`) using `str0m` (`aws-lc-rs`).
//!
//! Enables web browsers (including users behind NAT) to download verified model chunks directly
//! from `pipe bt seed` nodes (including residential NATed Pipe nodes) with zero model-byte egress
//! on `control-api`:
//! - Lattice API relays only tiny (~2 KB) SDP offers/answers + Pipe-native STUN server addresses.
//! - Each `pipe bt seed` node discovers its reflexive NAT mapping via Pipe's embedded STUN mesh
//!   (`crate::stun`), filters remote ICE candidates against SSRF, and serves verified pieces from
//!   `Swarm::read_file_chunk` paced by the node's global `--max-upload` `RateLimiter`.

use crate::error::{BtError, Result};
use crate::stun::{discover_reflexive_addr, is_stun_binding_request};
use crate::swarm::{Swarm, SwarmNode};
use crate::webseed::is_non_public_ip;
use ed25519_dalek::{Signer as _, SigningKey};
use pipe_pq::mldsa::{PqDetachedSignature, PIPE_NODE_MLDSA_DOMAIN};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Semaphore};

/// WebRTC DataChannel label spoken by both `pipe bt seed` and the WebUI browser downloader.
pub const WEBRTC_CHANNEL_LABEL: &str = "pipe-bt-v1";
/// Maximum payload bytes per single DataChannel chunk request (16 KiB matches RFC 8831
/// cross-browser SCTP interop limit and BEP-52 Merkle leaf block size).
pub const MAX_CHUNK_LEN: u32 = 16 * 1024;
/// Maximum concurrent browser WebRTC sessions per Pipe node.
pub const MAX_WEBRTC_SESSIONS: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTBOUND_QUEUE_FRAMES: usize = 64;
const MAX_INBOUND_LAN_PEERS: usize = 16;
const CLIENT_MAX_INFLIGHT_CHUNKS: usize = 16;
const CLIENT_OFFER_POLL_ATTEMPTS: usize = 3;
const CLIENT_CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
pub const NAT_POS_SIGNING_DOMAIN: &str = "pipe-bt-nat-pos-v1\n";

pub const MSG_CHUNK_REQ: u8 = 0x01;
pub const MSG_CHUNK_OK: u8 = 0x02;
pub const MSG_CHUNK_ERR: u8 = 0x03;

pub const ERR_INVALID_RANGE: u8 = 1;
pub const ERR_PIECE_UNAVAILABLE: u8 = 2;
pub const ERR_BUSY: u8 = 3;

/// Parsed browser chunk request (`[0x01][file_index: u32][offset: u64][length: u32]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkRequest {
    pub file_index: u32,
    pub offset: u64,
    pub length: u32,
}

pub fn encode_chunk_request(req: ChunkRequest) -> [u8; 17] {
    let mut out = [0u8; 17];
    out[0] = MSG_CHUNK_REQ;
    out[1..5].copy_from_slice(&req.file_index.to_be_bytes());
    out[5..13].copy_from_slice(&req.offset.to_be_bytes());
    out[13..17].copy_from_slice(&req.length.to_be_bytes());
    out
}

pub fn decode_chunk_request(buf: &[u8]) -> Option<ChunkRequest> {
    if buf.len() != 17 || buf[0] != MSG_CHUNK_REQ {
        return None;
    }
    let file_index = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let offset = u64::from_be_bytes([
        buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12],
    ]);
    let length = u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]);
    if length == 0 || length > MAX_CHUNK_LEN {
        return None;
    }
    Some(ChunkRequest {
        file_index,
        offset,
        length,
    })
}

pub fn encode_chunk_ok(file_index: u32, offset: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + payload.len());
    out.push(MSG_CHUNK_OK);
    out.extend_from_slice(&file_index.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn encode_chunk_err(file_index: u32, offset: u64, code: u8) -> [u8; 14] {
    let mut out = [0u8; 14];
    out[0] = MSG_CHUNK_ERR;
    out[1..5].copy_from_slice(&file_index.to_be_bytes());
    out[5..13].copy_from_slice(&offset.to_be_bytes());
    out[13] = code;
    out
}

/// Returns true strictly when BOTH addresses are RFC 1918 private IPv4 addresses on the same
/// `/24` LAN subnet (never `169.254.0.0/16` link-local/cloud metadata, loopback, CGNAT, or
/// multicast). Used only for inbound-initiated same-LAN browser replies and same-LAN pullers.
pub(crate) fn is_same_rfc1918_lan(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => {
            va.is_private()
                && vb.is_private()
                && !va.is_link_local()
                && !vb.is_link_local()
                && va.octets()[..3] == vb.octets()[..3]
        }
        _ => false,
    }
}

/// Filter remote ICE `a=candidate:` lines in an untrusted browser SDP offer so a malicious offer
/// cannot coax a Pipe node into sending STUN/DTLS packets to RFC1918, loopback, link-local, or
/// cloud-metadata IP addresses (SSRF protection).
pub fn filter_offer_sdp_candidates(sdp: &str, allow_loopback: bool) -> String {
    filter_sdp_candidates_inner(sdp, None, allow_loopback)
}

/// Filter remote ICE `a=candidate:` lines in a Pipe node's SDP answer received by a puller.
/// Allows public IPs, loopback when `allow_loopback`, and same-`/24` RFC 1918 LAN peers matching
/// `local_ip` while always stripping `169.254.0.0/16` metadata, CGNAT, and non-local private IPs.
pub fn filter_answer_sdp_candidates(sdp: &str, local_ip: IpAddr, allow_loopback: bool) -> String {
    filter_sdp_candidates_inner(sdp, Some(local_ip), allow_loopback)
}

fn filter_sdp_candidates_inner(
    sdp: &str,
    allow_same_lan_of: Option<IpAddr>,
    allow_loopback: bool,
) -> String {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("a=candidate:") {
            // RFC 5245 §15.1: foundation component transport priority connection-address port typ ...
            let mut parts = rest.split_whitespace();
            let _foundation = parts.next();
            let _component = parts.next();
            let _transport = parts.next();
            let _priority = parts.next();
            let conn_addr = parts.next();
            if let Some(addr_str) = conn_addr {
                if let Ok(ip) = addr_str.parse::<IpAddr>() {
                    let allowed = (allow_loopback && ip.is_loopback())
                        || !is_non_public_ip(ip)
                        || allow_same_lan_of.is_some_and(|local| is_same_rfc1918_lan(ip, local));
                    if !allowed {
                        continue;
                    }
                } else {
                    // Reject unparseable / mDNS / hostname candidates in remote offers
                    continue;
                }
            }
        }
        out.push_str(trimmed);
        out.push_str("\r\n");
    }
    out
}

/// Discover this host's primary outbound local IPv4 address (no packets actually leave the host
/// because UDP `connect` only selects the route table interface).
fn detect_local_udp_ip(allow_loopback: bool) -> IpAddr {
    if allow_loopback {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    }
    if let Ok(s) = StdUdpSocket::bind("0.0.0.0:0") {
        if s.connect("1.1.1.1:80").is_ok() {
            if let Ok(local) = s.local_addr() {
                if !local.ip().is_unspecified() {
                    return local.ip();
                }
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// Prepare a `str0m::Rtc` answerer session for an incoming browser SDP offer:
/// binds a dedicated UDP socket, optionally queries a Pipe STUN server for its server-reflexive
/// NAT candidate, accepts the filtered SDP offer, and returns `(answer_sdp, prepared_session)`.
pub struct PreparedWebRtcSession {
    rtc: Rtc,
    socket: UdpSocket,
    local_addr: SocketAddr,
    allow_loopback: bool,
}

pub async fn prepare_answer_session(
    offer_sdp: &str,
    stun_servers: &[SocketAddr],
    allow_loopback: bool,
) -> Result<(String, PreparedWebRtcSession)> {
    let local_ip = detect_local_udp_ip(allow_loopback);
    let socket = UdpSocket::bind(SocketAddr::new(local_ip, 0))
        .await
        .map_err(BtError::Io)?;
    let local_addr = socket.local_addr().map_err(BtError::Io)?;

    let mut rtc = Rtc::new(Instant::now());
    if let Ok(cand) = Candidate::host(local_addr, "udp") {
        rtc.add_local_candidate(cand);
    }
    // Discover server-reflexive NAT mapping from Pipe's embedded STUN mesh (up to 2 tries).
    for &stun_addr in stun_servers.iter().take(2) {
        if let Some(srflx) =
            discover_reflexive_addr(&socket, stun_addr, Duration::from_millis(700)).await
        {
            if srflx != local_addr {
                if let Ok(cand) = Candidate::server_reflexive(srflx, local_addr, "udp") {
                    rtc.add_local_candidate(cand);
                }
            }
            break;
        }
    }

    let filtered = filter_offer_sdp_candidates(offer_sdp, allow_loopback);
    let offer = SdpOffer::from_sdp_string(&filtered)
        .map_err(|e| BtError::Protocol(format!("invalid WebRTC SDP offer: {e}")))?;
    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| BtError::Protocol(format!("failed to accept WebRTC SDP offer: {e}")))?;
    let answer_sdp = answer.to_sdp_string();

    Ok((
        answer_sdp,
        PreparedWebRtcSession {
            rtc,
            socket,
            local_addr,
            allow_loopback,
        },
    ))
}

/// Drive a prepared WebRTC answerer session until the browser closes the DataChannel, times out,
/// or `shutdown` fires, serving verified chunks from `swarm` paced by `node.upload_limiter()`.
pub async fn run_webrtc_session(
    mut sess: PreparedWebRtcSession,
    node: Arc<SwarmNode>,
    swarm: Arc<Swarm>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut recv_buf = vec![0u8; 65_536];
    let started = Instant::now();
    let mut last_activity = started;
    let mut connected = false;
    let mut active_channel: Option<ChannelId> = None;
    let mut outbound_queue: VecDeque<(ChannelId, Vec<u8>)> = VecDeque::new();
    // Bounded set of same-LAN RFC 1918 peers that initiated ICE inbound to our ephemeral UDP
    // socket (never populated from untrusted SDP candidates, preserving strict SSRF defense).
    let mut inbound_lan_peers: HashSet<SocketAddr> = HashSet::new();

    loop {
        if *shutdown.borrow() || !sess.rtc.is_alive() {
            break;
        }
        let now = Instant::now();
        if !connected && now.duration_since(started) >= HANDSHAKE_TIMEOUT {
            break;
        }
        if connected && now.duration_since(last_activity) >= IDLE_TIMEOUT {
            break;
        }

        // Flush any queued outbound frames into SCTP while space is available.
        let mut flushed_any = false;
        while let Some((cid, frame)) = outbound_queue.front() {
            match sess.rtc.channel(*cid) {
                Some(mut ch) => match ch.write(true, frame) {
                    Ok(true) => {
                        outbound_queue.pop_front();
                        flushed_any = true;
                    }
                    Ok(false) => break, // SCTP send buffer full; flush Transmit packets first
                    Err(_) => {
                        outbound_queue.clear();
                        break;
                    }
                },
                None => {
                    outbound_queue.pop_front();
                }
            }
        }

        // Drain all pending str0m outputs until the next timeout deadline.
        let mut next_timeout = Instant::now() + Duration::from_millis(250);
        let mut pending_requests: Vec<(ChannelId, ChunkRequest)> = Vec::new();
        let mut should_exit = false;

        loop {
            match sess.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    next_timeout = t;
                    break;
                }
                Ok(Output::Transmit(tx)) => {
                    let dst_ok = (sess.allow_loopback && tx.destination.ip().is_loopback())
                        || !is_non_public_ip(tx.destination.ip())
                        || inbound_lan_peers.contains(&tx.destination);
                    if dst_ok {
                        let _ = sess.socket.send_to(&tx.contents, tx.destination).await;
                    }
                }
                Ok(Output::Event(ev)) => match ev {
                    Event::Connected => {
                        connected = true;
                        last_activity = Instant::now();
                    }
                    Event::ChannelOpen(cid, label) => {
                        if label == WEBRTC_CHANNEL_LABEL {
                            active_channel = Some(cid);
                            last_activity = Instant::now();
                        }
                    }
                    Event::ChannelData(data) => {
                        last_activity = Instant::now();
                        if active_channel == Some(data.id) && data.binary {
                            if let Some(req) = decode_chunk_request(&data.data) {
                                pending_requests.push((data.id, req));
                            }
                        }
                    }
                    Event::ChannelClose(cid) => {
                        if active_channel == Some(cid) {
                            should_exit = true;
                            break;
                        }
                    }
                    Event::IceConnectionStateChange(state) => {
                        if matches!(state, str0m::IceConnectionState::Disconnected) {
                            should_exit = true;
                            break;
                        }
                    }
                    _ => {}
                },
                Err(_) => {
                    should_exit = true;
                    break;
                }
            }
        }
        if should_exit {
            break;
        }

        // Fulfill chunk requests from verified local PieceStorage, obeying global upload limiter.
        if !pending_requests.is_empty() {
            for (cid, req) in pending_requests {
                if outbound_queue.len() >= MAX_OUTBOUND_QUEUE_FRAMES {
                    outbound_queue.push_back((
                        cid,
                        encode_chunk_err(req.file_index, req.offset, ERR_BUSY).to_vec(),
                    ));
                    continue;
                }
                match swarm
                    .read_file_chunk(req.file_index as usize, req.offset, req.length)
                    .await
                {
                    Ok(Some(bytes)) => {
                        node.upload_limiter().acquire(bytes.len()).await;
                        outbound_queue
                            .push_back((cid, encode_chunk_ok(req.file_index, req.offset, &bytes)));
                    }
                    Ok(None) => {
                        outbound_queue.push_back((
                            cid,
                            encode_chunk_err(req.file_index, req.offset, ERR_PIECE_UNAVAILABLE)
                                .to_vec(),
                        ));
                    }
                    Err(_) => {
                        outbound_queue.push_back((
                            cid,
                            encode_chunk_err(req.file_index, req.offset, ERR_INVALID_RANGE)
                                .to_vec(),
                        ));
                    }
                }
            }
            continue;
        }
        if flushed_any && !outbound_queue.is_empty() {
            continue;
        }

        let sleep_dur = next_timeout
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {
                if sess.rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                    break;
                }
            }
            res = sess.socket.recv_from(&mut recv_buf) => {
                if let Ok((n, source)) = res {
                    let src_ok = if (sess.allow_loopback && source.ip().is_loopback())
                        || !is_non_public_ip(source.ip())
                    {
                        true
                    } else if is_same_rfc1918_lan(source.ip(), sess.local_addr.ip()) {
                        if inbound_lan_peers.contains(&source) {
                            true
                        } else if inbound_lan_peers.len() < MAX_INBOUND_LAN_PEERS
                            && is_stun_binding_request(&recv_buf[..n])
                        {
                            inbound_lan_peers.insert(source);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if src_ok {
                        if let Ok(rx) = Receive::new(Protocol::Udp, source, sess.local_addr, &recv_buf[..n]) {
                            let _ = sess.rtc.handle_input(Input::Receive(Instant::now(), rx));
                        }
                    }
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

pub(crate) fn sign_node_origin_headers(
    signing_key: &SigningKey,
    route_id: &str,
    cache_key: &str,
) -> HeaderMap {
    let node_pk = hex::encode(signing_key.verifying_key().to_bytes());
    let ts_unix = chrono::Utc::now().timestamp();
    let msg = format!("pipe-edge-origin-v1\n{node_pk}\n{ts_unix}\n{route_id}\n{cache_key}");
    let sig_hex = hex::encode(signing_key.sign(msg.as_bytes()).to_bytes());
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-pipe-node-pubkey"),
        HeaderValue::from_str(&node_pk).unwrap(),
    );
    headers.insert(
        HeaderName::from_static("x-pipe-node-ts"),
        HeaderValue::from_str(&ts_unix.to_string()).unwrap(),
    );
    headers.insert(
        HeaderName::from_static("x-pipe-node-sig"),
        HeaderValue::from_str(&sig_hex).unwrap(),
    );
    if let Ok(pq) = PqDetachedSignature::sign_mldsa65_from_root(
        PIPE_NODE_MLDSA_DOMAIN,
        &signing_key.to_bytes(),
        msg.as_bytes(),
    ) {
        if let (Ok(pk_val), Ok(sig_val)) = (
            HeaderValue::from_str(&pq.pubkey_hex),
            HeaderValue::from_str(&pq.signature_hex),
        ) {
            headers.insert(HeaderName::from_static("x-pipe-node-pq-pubkey"), pk_val);
            headers.insert(HeaderName::from_static("x-pipe-node-pq-sig"), sig_val);
        }
    }
    headers
}

#[derive(Deserialize)]
struct IceResponse {
    #[serde(default)]
    ice_servers: Vec<IceServerEntry>,
}

#[derive(Deserialize)]
struct IceServerEntry {
    #[serde(default)]
    urls: Vec<String>,
}

#[derive(Serialize)]
struct PollBody {
    infohashes: Vec<String>,
    wait_ms: u64,
}

#[derive(Deserialize)]
struct PollResponse {
    offer: Option<ClaimedOfferDto>,
}

#[derive(Deserialize)]
struct ClaimedOfferDto {
    offer_id: String,
    infohash_v2: String,
    offer_sdp: String,
}

async fn resolve_stun_urls(
    urls: impl IntoIterator<Item = String>,
    allow_loopback: bool,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for url in urls {
        let Some(rest) = url.trim().strip_prefix("stun:") else {
            continue;
        };
        if let Ok(addr) = rest.parse::<SocketAddr>() {
            let ok = if allow_loopback && addr.ip().is_loopback() {
                true
            } else {
                !is_non_public_ip(addr.ip())
            };
            if ok && seen.insert(addr) {
                out.push(addr);
            }
            continue;
        }
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(rest)).await
        {
            for addr in addrs {
                let ok = if allow_loopback && addr.ip().is_loopback() {
                    true
                } else {
                    !is_non_public_ip(addr.ip())
                };
                if ok && seen.insert(addr) {
                    out.push(addr);
                    break;
                }
            }
        }
    }
    out
}

/// Long-running background task attached to `pipe bt seed` (unless `--standalone` or `--no-webrtc`):
/// polls `lattice-api` for browser WebRTC offers matching locally seeded public models, answers
/// them via `str0m` + Pipe STUN, and serves verified pieces up to `MAX_WEBRTC_SESSIONS` concurrently.
pub async fn run_webrtc_signaling_worker(
    api_url: String,
    node: Arc<SwarmNode>,
    node_key: Arc<SigningKey>,
    allow_loopback: bool,
    mut shutdown: watch::Receiver<bool>,
) {
    let base = api_url.trim_end_matches('/').to_owned();
    let http = match Client::builder()
        .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let session_slots = Arc::new(Semaphore::new(MAX_WEBRTC_SESSIONS));
    let mut cached_stuns: Vec<SocketAddr> = Vec::new();
    let mut last_stun_refresh = Instant::now() - Duration::from_secs(300);

    loop {
        if *shutdown.borrow() {
            break;
        }
        let infohashes = node.active_public_infohash_v2_hexes().await;
        if infohashes.is_empty() {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = shutdown.changed() => break,
            }
        }

        // Wait until a WebRTC session slot is available before claiming an offer from Lattice.
        let permit = tokio::select! {
            p = session_slots.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = shutdown.changed() => break,
        };

        if last_stun_refresh.elapsed() >= Duration::from_secs(60) {
            if let Ok(resp) = http
                .get(format!("{base}/v1/models/swarm/webrtc/ice"))
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(parsed) = resp.json::<IceResponse>().await {
                        cached_stuns = resolve_stun_urls(
                            parsed.ice_servers.into_iter().flat_map(|e| e.urls),
                            allow_loopback,
                        )
                        .await;
                        last_stun_refresh = Instant::now();
                    }
                }
            }
        }

        let headers = sign_node_origin_headers(&node_key, "swarm-webrtc-poll", "poll");
        let poll_url = format!("{base}/v1/models/swarm/webrtc/poll");
        let poll_res = tokio::select! {
            r = http.post(&poll_url).headers(headers).json(&PollBody { infohashes, wait_ms: 15_000 }).send() => r,
            _ = shutdown.changed() => break,
        };

        let Ok(resp) = poll_res else {
            drop(permit);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(3)) => continue,
                _ = shutdown.changed() => break,
            }
        };
        if !resp.status().is_success() {
            drop(permit);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = shutdown.changed() => break,
            }
        }
        let Ok(body) = resp.json::<PollResponse>().await else {
            drop(permit);
            continue;
        };
        let Some(offer) = body.offer else {
            drop(permit);
            continue;
        };

        let Ok(ih2_vec) = hex::decode(&offer.infohash_v2) else {
            drop(permit);
            continue;
        };
        let Ok(ih2) = <[u8; 32]>::try_from(ih2_vec.as_slice()) else {
            drop(permit);
            continue;
        };
        let Some(swarm) = node.public_swarm_by_infohash_v2(&ih2).await else {
            drop(permit);
            continue;
        };

        let Ok((answer_sdp, prepared)) =
            prepare_answer_session(&offer.offer_sdp, &cached_stuns, allow_loopback).await
        else {
            drop(permit);
            continue;
        };

        let ans_hdrs = sign_node_origin_headers(&node_key, "swarm-webrtc-answer", &offer.offer_id);
        let ans_url = format!("{base}/v1/models/swarm/webrtc/answers/{}", offer.offer_id);
        let ans_ok = http
            .post(&ans_url)
            .headers(ans_hdrs)
            .json(&serde_json::json!({ "sdp": answer_sdp }))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if !ans_ok {
            drop(permit);
            continue;
        }

        let node_c = node.clone();
        let shut_c = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            run_webrtc_session(prepared, node_c, swarm, shut_c).await;
        });
    }
}

#[derive(Deserialize)]
struct CreateOffersResponse {
    #[serde(default)]
    offer_ids: Vec<String>,
    #[serde(default)]
    ice_servers: Vec<IceServerEntry>,
}

#[derive(Deserialize)]
struct OfferStatusResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    answer_sdp: Option<String>,
}

struct ActiveWebRtcPiece {
    buf: Vec<u8>,
    received_bytes: u32,
    total_bytes: u32,
}

/// Pure-Rust WebRTC DataChannel puller (`pipe-bt-v1`) enabling NAT-to-NAT downloads for both
/// `pipe models pull` and `pipe bt seed` auto-rebalance when direct TCP/uTP peers are unreachable.
///
/// Zero model bytes ever traverse `lattice-api`: Lattice relays only the tiny SDP offer/answer
/// (~2 KiB) and STUN server directory; all piece bytes travel peer-to-peer over DTLS/SCTP and are
/// cryptographically verified via `Swarm::write_verified_external_piece` (BEP-52 SHA-256).
///
/// Returns `Ok(true)` if the swarm completed (or made verified progress and finished), `Ok(false)`
/// if no peer answered or the peer disconnected before completion so the caller may retry.
pub async fn pull_swarm_via_webrtc(
    api_url: &str,
    swarm: Arc<Swarm>,
    allow_loopback: bool,
    mut shutdown: watch::Receiver<bool>,
) -> Result<bool> {
    if swarm.meta().is_private {
        return Ok(false);
    }
    let Some(ih2) = swarm.meta().infohash_v2 else {
        return Ok(false);
    };
    let mut missing = swarm.missing_wanted_pieces().await;
    if missing.is_empty() {
        return Ok(true);
    }

    let base = api_url.trim_end_matches('/');
    let http = Client::builder()
        .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| BtError::Protocol(format!("webrtc client http init failed: {e}")))?;

    // 1. Discover reachable STUN servers from Lattice (best-effort; continues with host candidate if empty).
    let mut stun_addrs = Vec::new();
    if let Ok(resp) = http
        .get(format!("{base}/v1/models/swarm/webrtc/ice"))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(parsed) = resp.json::<IceResponse>().await {
                stun_addrs = resolve_stun_urls(
                    parsed.ice_servers.into_iter().flat_map(|e| e.urls),
                    allow_loopback,
                )
                .await;
            }
        }
    }

    // 2. Bind ephemeral UDP socket, gather host + STUN srflx candidates, and create SDP offer.
    let local_ip = detect_local_udp_ip(allow_loopback);
    let socket = UdpSocket::bind(SocketAddr::new(local_ip, 0))
        .await
        .map_err(BtError::Io)?;
    let local_addr = socket.local_addr().map_err(BtError::Io)?;

    let mut rtc = Rtc::new(Instant::now());
    if let Ok(cand) = Candidate::host(local_addr, "udp") {
        rtc.add_local_candidate(cand);
    }
    for &stun_addr in stun_addrs.iter().take(2) {
        if let Some(srflx) =
            discover_reflexive_addr(&socket, stun_addr, Duration::from_millis(700)).await
        {
            if srflx != local_addr {
                if let Ok(cand) = Candidate::server_reflexive(srflx, local_addr, "udp") {
                    rtc.add_local_candidate(cand);
                }
            }
            break;
        }
    }

    let mut sdp_api = rtc.sdp_api();
    let client_cid = sdp_api.add_channel(WEBRTC_CHANNEL_LABEL.to_owned());
    let Some((offer, pending_offer)) = sdp_api.apply() else {
        return Ok(false);
    };
    let offer_sdp = offer.to_sdp_string();

    // 3. Submit offer to Lattice signaling rendezvous and poll for a Pipe node's SDP answer.
    let ih2_hex = hex::encode(ih2);
    let offer_resp = tokio::select! {
        r = http
            .post(format!("{base}/v1/models/swarm/webrtc/offers"))
            .json(&serde_json::json!({
                "infohash_v2": ih2_hex,
                "offers": [{ "sdp": offer_sdp }],
            }))
            .send() => r,
        _ = shutdown.changed() => return Ok(false),
    };
    let Ok(resp) = offer_resp else {
        return Ok(false);
    };
    if !resp.status().is_success() {
        return Ok(false);
    }
    let Ok(created) = resp.json::<CreateOffersResponse>().await else {
        return Ok(false);
    };
    let _ = &created.ice_servers;
    let Some(offer_id) = created.offer_ids.into_iter().next() else {
        return Ok(false);
    };

    let mut answer_sdp: Option<String> = None;
    for _ in 0..CLIENT_OFFER_POLL_ATTEMPTS {
        if *shutdown.borrow() || !swarm.has_uncompleted_wanted().await {
            return Ok(!swarm.has_uncompleted_wanted().await);
        }
        let poll_res = tokio::select! {
            r = http
                .get(format!("{base}/v1/models/swarm/webrtc/offers/{offer_id}?wait_ms=5000"))
                .send() => r,
            _ = shutdown.changed() => return Ok(false),
        };
        let Ok(resp) = poll_res else {
            return Ok(false);
        };
        if !resp.status().is_success() {
            return Ok(false);
        }
        let Ok(st) = resp.json::<OfferStatusResponse>().await else {
            return Ok(false);
        };
        if st.status == "answered" {
            answer_sdp = st.answer_sdp;
            break;
        }
        if st.status == "expired" {
            return Ok(false);
        }
    }
    let Some(raw_answer) = answer_sdp else {
        return Ok(false);
    };

    let filtered_answer =
        filter_answer_sdp_candidates(&raw_answer, local_addr.ip(), allow_loopback);
    let Ok(parsed_answer) = SdpAnswer::from_sdp_string(&filtered_answer) else {
        return Ok(false);
    };
    if rtc
        .sdp_api()
        .accept_answer(pending_offer, parsed_answer)
        .is_err()
    {
        return Ok(false);
    }

    // 4. Drive ICE + DTLS + SCTP and pull missing wanted pieces over `pipe-bt-v1`, verifying every
    //    piece cryptographically against BEP-52 SHA-256 via `Swarm::write_verified_external_piece`.
    let mut piece_queue: VecDeque<(u32, usize, u64, u32)> = missing.drain(..).collect();
    let mut pending_chunks: VecDeque<(u32, usize, u64, u32, u32)> = VecDeque::new();
    // Key: `(file_index, offset_in_file)` -> `(piece_idx, offset_in_piece, expected_len)`
    let mut inflight: HashMap<(usize, u64), (u32, u32, u32)> = HashMap::new();
    let mut active_pieces: HashMap<u32, ActiveWebRtcPiece> = HashMap::new();

    let mut channel_open = false;
    let started = Instant::now();
    let mut last_activity = started;
    let mut recv_buf = vec![0u8; 65_536];
    let mut peer_ok = true;

    let addr_allowed = |ip: IpAddr| -> bool {
        (allow_loopback && ip.is_loopback())
            || !is_non_public_ip(ip)
            || is_same_rfc1918_lan(ip, local_addr.ip())
    };

    while peer_ok && !*shutdown.borrow() && rtc.is_alive() {
        let now = Instant::now();
        if !channel_open && now.duration_since(started) >= HANDSHAKE_TIMEOUT {
            break;
        }
        if channel_open && now.duration_since(last_activity) >= CLIENT_CHUNK_TIMEOUT {
            break;
        }

        // Enqueue up to 2 pieces at a time into `pending_chunks` to bound memory to ~2 pieces.
        if channel_open {
            while active_pieces.len() < 2 && pending_chunks.len() < CLIENT_MAX_INFLIGHT_CHUNKS {
                let Some((piece_idx, file_index, offset_in_file, payload_len)) =
                    piece_queue.pop_front()
                else {
                    break;
                };
                active_pieces.insert(
                    piece_idx,
                    ActiveWebRtcPiece {
                        buf: vec![0u8; payload_len as usize],
                        received_bytes: 0,
                        total_bytes: payload_len,
                    },
                );
                let mut off_in_piece = 0u32;
                while off_in_piece < payload_len {
                    let chunk_len = (payload_len - off_in_piece).min(MAX_CHUNK_LEN);
                    pending_chunks.push_back((
                        piece_idx,
                        file_index,
                        offset_in_file + u64::from(off_in_piece),
                        off_in_piece,
                        chunk_len,
                    ));
                    off_in_piece += chunk_len;
                }
            }

            while inflight.len() < CLIENT_MAX_INFLIGHT_CHUNKS {
                let Some((piece_idx, file_index, file_off, off_in_piece, chunk_len)) =
                    pending_chunks.front().copied()
                else {
                    break;
                };
                let frame = encode_chunk_request(ChunkRequest {
                    file_index: file_index as u32,
                    offset: file_off,
                    length: chunk_len,
                });
                match rtc.channel(client_cid) {
                    Some(mut ch) => match ch.write(true, &frame) {
                        Ok(true) => {
                            pending_chunks.pop_front();
                            inflight.insert(
                                (file_index, file_off),
                                (piece_idx, off_in_piece, chunk_len),
                            );
                        }
                        Ok(false) => break, // SCTP buffer full; flush Transmit packets first
                        Err(_) => {
                            peer_ok = false;
                            break;
                        }
                    },
                    None => {
                        peer_ok = false;
                        break;
                    }
                }
            }
        }

        let mut next_timeout = Instant::now() + Duration::from_millis(250);
        let mut completed_pieces: Vec<(u32, Vec<u8>)> = Vec::new();
        loop {
            match rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    next_timeout = t;
                    break;
                }
                Ok(Output::Transmit(tx)) => {
                    if addr_allowed(tx.destination.ip()) {
                        let _ = socket.send_to(&tx.contents, tx.destination).await;
                    }
                }
                Ok(Output::Event(ev)) => match ev {
                    Event::ChannelOpen(cid, _) if cid == client_cid => {
                        channel_open = true;
                        last_activity = Instant::now();
                    }
                    Event::ChannelData(data) if data.id == client_cid && data.binary => {
                        last_activity = Instant::now();
                        if data.data.len() >= 13 && data.data[0] == MSG_CHUNK_OK {
                            let fidx =
                                u32::from_be_bytes(data.data[1..5].try_into().unwrap()) as usize;
                            let foff = u64::from_be_bytes(data.data[5..13].try_into().unwrap());
                            let payload = &data.data[13..];
                            if let Some((piece_idx, off_in_piece, expected_len)) =
                                inflight.remove(&(fidx, foff))
                            {
                                if payload.len() != expected_len as usize {
                                    peer_ok = false;
                                    break;
                                }
                                if let Some(ap) = active_pieces.get_mut(&piece_idx) {
                                    let start = off_in_piece as usize;
                                    let end = start + payload.len();
                                    ap.buf[start..end].copy_from_slice(payload);
                                    ap.received_bytes =
                                        ap.received_bytes.saturating_add(expected_len);
                                    if ap.received_bytes == ap.total_bytes {
                                        if let Some(done) = active_pieces.remove(&piece_idx) {
                                            completed_pieces.push((piece_idx, done.buf));
                                        }
                                    }
                                }
                            }
                        } else if data.data.len() >= 14 && data.data[0] == MSG_CHUNK_ERR {
                            peer_ok = false;
                            break;
                        }
                    }
                    Event::ChannelClose(cid) if cid == client_cid => {
                        peer_ok = false;
                        break;
                    }
                    Event::IceConnectionStateChange(str0m::IceConnectionState::Disconnected) => {
                        peer_ok = false;
                        break;
                    }
                    _ => {}
                },
                Err(_) => {
                    peer_ok = false;
                    break;
                }
            }
        }

        for (piece_idx, piece_buf) in completed_pieces {
            match swarm
                .write_verified_external_piece(piece_idx, piece_buf)
                .await
            {
                Ok(_) => {}
                Err(BtError::Integrity(_)) => {
                    // Malicious or corrupt WebRTC peer: terminate session immediately.
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }

        if piece_queue.is_empty()
            && pending_chunks.is_empty()
            && inflight.is_empty()
            && active_pieces.is_empty()
        {
            return Ok(!swarm.has_uncompleted_wanted().await);
        }
        if !swarm.has_uncompleted_wanted().await {
            return Ok(true);
        }
        if !peer_ok {
            break;
        }

        let sleep_dur = next_timeout
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(50));
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {
                if rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                    break;
                }
            }
            res = socket.recv_from(&mut recv_buf) => {
                if let Ok((n, source)) = res {
                    if addr_allowed(source.ip()) {
                        if let Ok(rx) = Receive::new(Protocol::Udp, source, local_addr, &recv_buf[..n]) {
                            let _ = rtc.handle_input(Input::Receive(Instant::now(), rx));
                        }
                    }
                }
            }
            _ = shutdown.changed() => break,
        }
    }

    Ok(!swarm.has_uncompleted_wanted().await)
}

#[derive(Deserialize)]
struct NextChallengeResponse {
    #[serde(default)]
    challenge: Option<NatPosChallengeStep>,
}

#[derive(Deserialize)]
struct AnswerChallengeResponse {
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    next_step: Option<NatPosChallengeStep>,
}

#[derive(Deserialize)]
struct NatPosChallengeStep {
    challenge_id: String,
    infohash_v2: String,
    step: u32,
    nonce_hex: String,
    pieces_root_hex: String,
    global_piece_index: u32,
    block_index_in_piece: u32,
    block_length: u32,
    need_leaf_hashes: bool,
    leaf_index: u32,
    req_len: u32,
    proof_layers: u32,
}

/// Background worker attached to `pipe bt seed` (when not `--standalone`) that completes
/// outbound-initiated BEP-52 Proof-of-Storage challenges with `lattice-api`.
///
/// This lets NATed residential nodes prove genuine local storage of public models without
/// requiring inbound TCP port-forwarding, so `verified_copies` and `active_nodes` stay accurate
/// while keeping publicly unreachable ports out of the STUN directory.
pub async fn run_pos_challenge_worker(
    api_url: String,
    node: Arc<SwarmNode>,
    node_key: Arc<SigningKey>,
    mut shutdown: watch::Receiver<bool>,
) {
    let base = api_url.trim_end_matches('/').to_owned();
    let http = match Client::builder()
        .user_agent(format!("pipe-bittorrent/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let node_pk = hex::encode(node_key.verifying_key().to_bytes());
    let mut verified_until: HashMap<String, Instant> = HashMap::new();
    // Give initial heartbeat a moment to register this node and its complete swarms first.
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(4)) => {}
        _ = shutdown.changed() => return,
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        let complete_ihs = node.complete_public_infohash_v2_hexes().await;
        let now = Instant::now();
        verified_until.retain(|_, exp| *exp > now);
        let due_ihs: Vec<String> = complete_ihs
            .into_iter()
            .filter(|ih| !verified_until.contains_key(ih))
            .take(32)
            .collect();

        if due_ihs.is_empty() {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                _ = shutdown.changed() => break,
            }
        }

        let headers = sign_node_origin_headers(&node_key, "swarm-challenge-next", "next");
        let next_res = tokio::select! {
            r = http
                .post(format!("{base}/v1/models/swarm/challenges/next"))
                .headers(headers)
                .json(&serde_json::json!({ "infohashes": due_ihs }))
                .send() => r,
            _ = shutdown.changed() => break,
        };
        let Ok(resp) = next_res else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                _ = shutdown.changed() => break,
            }
        };
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
        {
            // Older control-api without outbound NAT challenges: back off quietly.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(300)) => continue,
                _ = shutdown.changed() => break,
            }
        }
        if !status.is_success() {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                _ = shutdown.changed() => break,
            }
        }

        let Ok(body) = resp.json::<NextChallengeResponse>().await else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                _ = shutdown.changed() => break,
            }
        };
        let Some(mut cur_step) = body.challenge else {
            // Either already verified on the server, or a freshly handed-off/completed swarm has
            // not yet been reported by the next heartbeat. Retry after a short pause without
            // putting the swarm on a 10-minute verified cooldown.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(20)) => continue,
                _ = shutdown.changed() => break,
            }
        };

        let challenged_ih = cur_step.infohash_v2.clone();
        loop {
            if *shutdown.borrow() {
                return;
            }
            let Ok(ih2_vec) = hex::decode(&cur_step.infohash_v2) else {
                break;
            };
            let Ok(ih2) = <[u8; 32]>::try_from(ih2_vec.as_slice()) else {
                break;
            };
            let Ok(root_vec) = hex::decode(&cur_step.pieces_root_hex) else {
                break;
            };
            let Ok(pieces_root) = <[u8; 32]>::try_from(root_vec.as_slice()) else {
                break;
            };
            let Some(swarm) = node.public_swarm_by_infohash_v2(&ih2).await else {
                break;
            };
            let Ok(Some((block, hashes))) = swarm
                .answer_bep52_challenge(
                    cur_step.global_piece_index,
                    cur_step.block_index_in_piece,
                    cur_step.block_length,
                    cur_step.need_leaf_hashes,
                    &pieces_root,
                    cur_step.leaf_index,
                    cur_step.req_len,
                    cur_step.proof_layers,
                )
                .await
            else {
                break;
            };

            let block_sha256_hex = hex::encode(Sha256::digest(&block));
            let proof_msg = format!(
                "{NAT_POS_SIGNING_DOMAIN}{node_pk}\n{}\n{}\n{}\n{}\n{}",
                cur_step.challenge_id,
                cur_step.step,
                cur_step.nonce_hex,
                cur_step.infohash_v2,
                block_sha256_hex
            );
            let proof_sig_hex = hex::encode(node_key.sign(proof_msg.as_bytes()).to_bytes());
            let ans_hdrs = sign_node_origin_headers(
                &node_key,
                "swarm-challenge-answer",
                &cur_step.challenge_id,
            );
            let ans_res = tokio::select! {
                r = http
                    .post(format!(
                        "{base}/v1/models/swarm/challenges/{}/answer",
                        cur_step.challenge_id
                    ))
                    .headers(ans_hdrs)
                    .json(&serde_json::json!({
                        "step": cur_step.step,
                        "block_hex": hex::encode(&block),
                        "hashes_hex": hex::encode(&hashes),
                        "proof_sig_hex": proof_sig_hex,
                    }))
                    .send() => r,
                _ = shutdown.changed() => return,
            };
            let Ok(resp) = ans_res else {
                break;
            };
            if !resp.status().is_success() {
                break;
            }
            let Ok(reply) = resp.json::<AnswerChallengeResponse>().await else {
                break;
            };
            if reply.verified {
                verified_until.insert(
                    challenged_ih.clone(),
                    Instant::now() + Duration::from_secs(7200),
                );
                break;
            }
            if let Some(next) = reply.next_step {
                cur_step = next;
            } else {
                break;
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = shutdown.changed() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{pack_path, PackOptions};
    use crate::swarm::SwarmConfig;
    use sha2::{Digest, Sha256};

    #[test]
    fn chunk_framing_and_candidate_ssrf_filter() {
        let req = ChunkRequest {
            file_index: 2,
            offset: 65536,
            length: 16384,
        };
        let enc = encode_chunk_request(req);
        assert_eq!(decode_chunk_request(&enc), Some(req));
        assert_eq!(decode_chunk_request(&[0x01; 16]), None);
        let mut oversized = enc;
        oversized[13..17].copy_from_slice(&(MAX_CHUNK_LEN + 1).to_be_bytes());
        assert_eq!(decode_chunk_request(&oversized), None);

        let raw_sdp = concat!(
            "v=0\r\n",
            "a=candidate:1 1 udp 2122260223 127.0.0.1 50000 typ host\r\n",
            "a=candidate:2 1 udp 2122260223 169.254.169.254 50000 typ host\r\n",
            "a=candidate:3 1 udp 2122260223 10.0.0.5 50000 typ host\r\n",
            "a=candidate:4 1 udp 2122260223 198.51.100.7 50000 typ srflx\r\n",
        );
        let prod_filtered = filter_offer_sdp_candidates(raw_sdp, false);
        assert!(!prod_filtered.contains("127.0.0.1"));
        assert!(!prod_filtered.contains("169.254.169.254"));
        assert!(!prod_filtered.contains("10.0.0.5"));
        assert!(prod_filtered.contains("198.51.100.7"));

        let local_filtered = filter_offer_sdp_candidates(raw_sdp, true);
        assert!(local_filtered.contains("127.0.0.1"));
        assert!(!local_filtered.contains("169.254.169.254"));
    }

    #[tokio::test]
    async fn end_to_end_embedded_stun_and_webrtc_chunk_download_verifies_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("model");
        std::fs::create_dir_all(&src_dir).unwrap();
        let mut payload = vec![0u8; 160 * 1024]; // 160 KiB across multiple 64 KiB chunks & pieces
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 7) % 251) as u8;
        }
        let expected_sha = hex::encode(Sha256::digest(&payload));
        std::fs::write(src_dir.join("weights.safetensors"), &payload).unwrap();

        let packed = pack_path(
            &src_dir,
            &PackOptions {
                namespace: "acme".into(),
                name: "webrtc-demo".into(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        let started = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap();
        let node = started.node;
        let stun_addr = node.udp_addr();

        // 1. Verify embedded RFC 5389 STUN responder on SwarmNode's own UdpMux socket!
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe_local = probe_sock.local_addr().unwrap();
        let discovered = discover_reflexive_addr(&probe_sock, stun_addr, Duration::from_secs(2))
            .await
            .expect("embedded STUN on SwarmNode UdpMux must answer Binding Request");
        assert_eq!(discovered, probe_local);

        // 2. Seed model in SwarmNode
        let swarm = node
            .add_torrent(
                packed.meta.clone(),
                &src_dir,
                &[],
                SwarmConfig {
                    read_only_seed: true,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // 3. Create browser-side str0m offerer with DataChannel "pipe-bt-v1"
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_local = client_sock.local_addr().unwrap();
        let mut client_rtc = Rtc::new(Instant::now());
        client_rtc.add_local_candidate(Candidate::host(client_local, "udp").unwrap());
        let mut sdp_api = client_rtc.sdp_api();
        let client_cid = sdp_api.add_channel(WEBRTC_CHANNEL_LABEL.to_owned());
        let (offer, pending_offer) = sdp_api.apply().unwrap();

        // 4. Pipe node prepares answer session (using its own embedded STUN responder!)
        let (answer_sdp, prepared) =
            prepare_answer_session(&offer.to_sdp_string(), &[stun_addr], true)
                .await
                .unwrap();
        let answer = str0m::change::SdpAnswer::from_sdp_string(&answer_sdp).unwrap();
        client_rtc
            .sdp_api()
            .accept_answer(pending_offer, answer)
            .unwrap();

        let (shut_tx, shut_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_webrtc_session(
            prepared,
            node.clone(),
            swarm.clone(),
            shut_rx,
        ));

        // 5. Drive browser-side client_rtc to download all 64 KiB chunks & verify SHA-256
        let mut downloaded = vec![0u8; payload.len()];
        let mut got_bytes = 0usize;
        let mut sent_requests = false;
        let mut buf = vec![0u8; 65_536];
        let deadline = Instant::now() + Duration::from_secs(10);

        while got_bytes < payload.len() && Instant::now() < deadline {
            let next_timeout;
            loop {
                match client_rtc.poll_output().unwrap() {
                    Output::Timeout(t) => {
                        next_timeout = t;
                        break;
                    }
                    Output::Transmit(tx) => {
                        let _ = client_sock.send_to(&tx.contents, tx.destination).await;
                    }
                    Output::Event(Event::ChannelOpen(cid, _))
                        if cid == client_cid && !sent_requests =>
                    {
                        sent_requests = true;
                        let mut off = 0u64;
                        while (off as usize) < payload.len() {
                            let len =
                                ((payload.len() as u64 - off).min(u64::from(MAX_CHUNK_LEN))) as u32;
                            let frame = encode_chunk_request(ChunkRequest {
                                file_index: 0,
                                offset: off,
                                length: len,
                            });
                            client_rtc
                                .channel(cid)
                                .unwrap()
                                .write(true, &frame)
                                .unwrap();
                            off += u64::from(len);
                        }
                    }
                    Output::Event(Event::ChannelData(data)) if data.binary => {
                        assert_eq!(data.data[0], MSG_CHUNK_OK);
                        let off = u64::from_be_bytes(data.data[5..13].try_into().unwrap()) as usize;
                        let chunk = &data.data[13..];
                        downloaded[off..off + chunk.len()].copy_from_slice(chunk);
                        got_bytes += chunk.len();
                    }
                    _ => {}
                }
            }
            if got_bytes >= payload.len() {
                break;
            }
            let sleep_dur = next_timeout
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            tokio::select! {
                _ = tokio::time::sleep(sleep_dur) => {
                    client_rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
                }
                res = client_sock.recv_from(&mut buf) => {
                    if let Ok((n, src)) = res {
                        if let Ok(rx) = Receive::new(Protocol::Udp, src, client_local, &buf[..n]) {
                            client_rtc.handle_input(Input::Receive(Instant::now(), rx)).unwrap();
                        }
                    }
                }
            }
        }

        let _ = shut_tx.send(true);
        let _ = server_task.await;
        node.shutdown().await;

        assert_eq!(
            got_bytes,
            payload.len(),
            "did not receive full model over WebRTC"
        );
        assert_eq!(hex::encode(Sha256::digest(&downloaded)), expected_sha);
    }

    #[test]
    fn sign_node_origin_headers_matches_lattice_contract_and_fits_nginx_limits() {
        use ed25519_dalek::{Signature, Verifier as _};
        use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, verify_mldsa65_hex};

        let key = SigningKey::from_bytes(&[0x42; 32]);
        let headers = sign_node_origin_headers(&key, "swarm-webrtc-poll", "poll");

        let pk = headers.get("x-pipe-node-pubkey").unwrap().to_str().unwrap();
        let ts = headers.get("x-pipe-node-ts").unwrap().to_str().unwrap();
        let sig = headers.get("x-pipe-node-sig").unwrap().to_str().unwrap();
        let pq_pk = headers
            .get("x-pipe-node-pq-pubkey")
            .unwrap()
            .to_str()
            .unwrap();
        let pq_sig = headers.get("x-pipe-node-pq-sig").unwrap().to_str().unwrap();

        // Every individual header must stay well below Nginx's default 8 KiB header-line buffer.
        for (name, val) in &headers {
            assert!(
                name.as_str().len() + 2 + val.len() < 8192,
                "header {name} exceeded 8 KiB: {} bytes",
                val.len()
            );
        }

        // Exact Lattice `verify_node_origin_headers` message layout.
        let msg = format!("pipe-edge-origin-v1\n{pk}\n{ts}\nswarm-webrtc-poll\npoll");
        let sig_bytes: [u8; 64] = hex::decode(sig).unwrap().try_into().unwrap();
        key.verifying_key()
            .verify(msg.as_bytes(), &Signature::from_bytes(&sig_bytes))
            .expect("Ed25519 signature must match Lattice edge origin format");

        // Exact ML-DSA-65 verification & unified PIPE_NODE_MLDSA_DOMAIN pin match.
        verify_mldsa65_hex(pq_pk, pq_sig, msg.as_bytes())
            .expect("ML-DSA-65 signature must verify over Lattice edge origin message");
        let expected_fp =
            mldsa65_pubkey_sha256(&derive_mldsa_seed(PIPE_NODE_MLDSA_DOMAIN, &key.to_bytes()))
                .unwrap();
        let actual_fp = hex::encode(Sha256::digest(hex::decode(pq_pk).unwrap()));
        assert_eq!(actual_fp, expected_fp);
    }

    #[test]
    fn same_lan_filter_preserves_ssrf_defense_and_blocks_metadata() {
        let local: IpAddr = "192.168.1.42".parse().unwrap();
        assert!(is_same_rfc1918_lan("192.168.1.99".parse().unwrap(), local));
        assert!(is_same_rfc1918_lan(local, local));
        assert!(!is_same_rfc1918_lan("192.168.2.99".parse().unwrap(), local));
        assert!(!is_same_rfc1918_lan(
            "169.254.169.254".parse().unwrap(),
            local
        ));
        assert!(!is_same_rfc1918_lan(
            "169.254.169.10".parse().unwrap(),
            "169.254.169.20".parse().unwrap()
        ));
        assert!(!is_same_rfc1918_lan("127.0.0.1".parse().unwrap(), local));
        assert!(!is_same_rfc1918_lan("10.0.0.5".parse().unwrap(), local));

        let answer_sdp = concat!(
            "v=0\r\n",
            "a=candidate:1 1 udp 2122260223 192.168.1.77 50000 typ host\r\n",
            "a=candidate:2 1 udp 2122260223 192.168.9.77 50000 typ host\r\n",
            "a=candidate:3 1 udp 2122260223 169.254.169.254 50000 typ host\r\n",
            "a=candidate:4 1 udp 2122260223 10.0.0.5 50000 typ host\r\n",
            "a=candidate:5 1 udp 2122260223 198.51.100.7 50000 typ srflx\r\n",
        );
        let filtered = filter_answer_sdp_candidates(answer_sdp, local, false);
        assert!(filtered.contains("192.168.1.77"));
        assert!(filtered.contains("198.51.100.7"));
        assert!(!filtered.contains("192.168.9.77"));
        assert!(!filtered.contains("169.254.169.254"));
        assert!(!filtered.contains("10.0.0.5"));
    }

    #[tokio::test]
    async fn pull_swarm_via_webrtc_transfers_and_verifies_bep52_pieces_end_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let dst_dir = tmp.path().join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        // Multi-file archive spanning multiple pieces + multiple 16 KiB chunks.
        let mut weights = vec![0u8; 320 * 1024];
        for (i, b) in weights.iter_mut().enumerate() {
            *b = ((i * 73 + 19) % 251) as u8;
        }
        let cfg_bytes = b"{\"model_type\":\"llama\",\"webrtc_pull\":true}\n";
        std::fs::write(src_dir.join("config.json"), cfg_bytes).unwrap();
        std::fs::write(src_dir.join("model.gguf"), &weights).unwrap();

        let packed = pack_path(
            &src_dir,
            &PackOptions {
                namespace: "natlab".into(),
                name: "webrtc-pull-e2e".into(),
                override_piece_length: Some(65_536),
                ..PackOptions::default()
            },
        )
        .unwrap();

        // Start Seeder Node A (zero BitTorrent peers shared with Leecher Node B).
        let started_a = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap();
        let node_a = started_a.node;
        let stun_addr = node_a.udp_addr();
        let _swarm_a = node_a
            .add_torrent(
                packed.meta.clone(),
                &src_dir,
                &[],
                SwarmConfig {
                    read_only_seed: true,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // Start Leecher Node B (empty destination, no peers, no webseeds).
        let started_b = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap();
        let node_b = started_b.node;
        let swarm_b = node_b
            .add_torrent(
                packed.meta.clone(),
                &dst_dir,
                &[],
                SwarmConfig {
                    allow_webseed: false,
                    ..SwarmConfig::default()
                },
            )
            .await
            .unwrap();

        // Minimal in-memory Lattice WebRTC signaling server on loopback.
        #[derive(Default)]
        struct MockState {
            offer: Option<(String, String, String)>, // (id, ih2, sdp)
            claimed: bool,
            answer: Option<String>,
        }
        let state = Arc::new(tokio::sync::Mutex::new(MockState::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let state_srv = state.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let st = state_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    let mut total = 0usize;
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        total += n;
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while total < header_end + cl {
                        let Ok(n) = stream.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    let req_line = head.lines().next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let body = &buf[header_end..total];

                    let resp_json = if method == "GET" && path == "/v1/models/swarm/webrtc/ice" {
                        serde_json::json!({
                            "webrtc_enabled": true,
                            "ice_servers": [{ "urls": [format!("stun:{stun_addr}")] }]
                        })
                    } else if method == "POST" && path == "/v1/models/swarm/webrtc/offers" {
                        let v: serde_json::Value = serde_json::from_slice(body).unwrap();
                        let ih2 = v["infohash_v2"].as_str().unwrap().to_owned();
                        let sdp = v["offers"][0]["sdp"].as_str().unwrap().to_owned();
                        let offer_id = "offer-1".to_owned();
                        let mut g = st.lock().await;
                        g.offer = Some((offer_id.clone(), ih2, sdp));
                        g.claimed = false;
                        g.answer = None;
                        serde_json::json!({ "offer_ids": [offer_id], "ice_servers": [] })
                    } else if method == "POST" && path == "/v1/models/swarm/webrtc/poll" {
                        let mut g = st.lock().await;
                        if let Some((id, ih2, sdp)) = g.offer.clone() {
                            if !g.claimed {
                                g.claimed = true;
                                serde_json::json!({
                                    "offer": {
                                        "offer_id": id,
                                        "infohash_v2": ih2,
                                        "offer_sdp": sdp
                                    }
                                })
                            } else {
                                serde_json::json!({ "offer": null })
                            }
                        } else {
                            serde_json::json!({ "offer": null })
                        }
                    } else if method == "POST"
                        && path.starts_with("/v1/models/swarm/webrtc/answers/")
                    {
                        let v: serde_json::Value = serde_json::from_slice(body).unwrap();
                        let mut g = st.lock().await;
                        g.answer = v["sdp"].as_str().map(ToOwned::to_owned);
                        serde_json::json!({ "ok": true })
                    } else if method == "GET" && path.starts_with("/v1/models/swarm/webrtc/offers/")
                    {
                        let mut ans = None;
                        for _ in 0..40 {
                            if let Some(a) = st.lock().await.answer.clone() {
                                ans = Some(a);
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        if let Some(sdp) = ans {
                            serde_json::json!({ "status": "answered", "answer_sdp": sdp })
                        } else {
                            serde_json::json!({ "status": "pending", "answer_sdp": null })
                        }
                    } else {
                        serde_json::json!({})
                    };
                    let payload = resp_json.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (shut_tx, shut_rx) = watch::channel(false);
        let api_url = format!("http://{api_addr}");
        let worker_task = tokio::spawn(run_webrtc_signaling_worker(
            api_url.clone(),
            node_a.clone(),
            Arc::new(SigningKey::from_bytes(&[0x33; 32])),
            true,
            shut_rx.clone(),
        ));

        let completed = tokio::time::timeout(
            Duration::from_secs(15),
            pull_swarm_via_webrtc(&api_url, swarm_b.clone(), true, shut_rx),
        )
        .await
        .expect("WebRTC pull timed out")
        .expect("WebRTC pull failed");

        assert!(completed, "Leecher swarm must complete over WebRTC");
        assert!(swarm_b.stats().await.complete);
        assert_eq!(
            std::fs::read(dst_dir.join("config.json")).unwrap(),
            cfg_bytes
        );
        assert_eq!(std::fs::read(dst_dir.join("model.gguf")).unwrap(), weights);

        let _ = shut_tx.send(true);
        let _ = worker_task.await;
        srv_task.abort();
        node_b.shutdown().await;
        node_a.shutdown().await;
    }
}
