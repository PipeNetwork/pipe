//! Direct-to-Edge Solana gRPC Streaming Client:
//! - Mutual PQ TLS 1.3 (`X25519MLKEM768` + `h2`) pinning each Pipe Edge node's Ed25519 SPKI
//! - Zero-sidecar ephemeral in-memory Ed25519 mTLS certificate (customer `psol_` key never leaves Lattice)
//! - Top-3 startup tip-latency racing (`origin_lag_ms + edge_rtt`) selecting fastest primary + warm standby
//! - Sub-50ms hot failover on disconnect, invalid `origin_sig`, dropped `seq_no` censorship, or slot lag
//! - Opt-in Active-Active Dual-Stream Deduplication (`dual_stream = true`) for HFT / MEV workloads
//! - Live `update_filter(GeyserFilter)` without reconnecting
//! - Automatic client-countersigned `DeliveryReceipt` reporting

use crate::crypto::{EphemeralClientIdentity, OriginKeyCache};
use crate::error::{Result, StreamError};
use crate::proto::{
    drain_grpc_server_messages_with_decompressor, encode_grpc_frame, encode_stream_client_message,
    GeyserFilter, PingMsg, SignedFrame, SlotSummary, StreamClientMessage, StreamServerMessage,
    SubscribeRequest, HDR_STREAM_GRANT, STREAM_ROUTER_PATH,
};
use crate::session::{
    enroll_stream_session, EdgeNodeCandidate, SessionEnrollmentResponse, StreamSessionGrant,
};
use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, RwLock};
use tokio_rustls::TlsConnector;

const DEDUP_WINDOW_CAP: usize = 16_384;
const INTERNAL_STREAM_CHANNEL_CAP: usize = 2048;
const DEFAULT_RECEIPT_INTERVAL_BYTES: u64 = 1024 * 1024;
const DEFAULT_RECEIPT_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RACE_PING_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_FAILOVER_LAG_SLOTS: u64 = 4;

/// Configuration for [`PipeSolanaStreamClient`].
#[derive(Clone, Debug)]
pub struct PipeSolanaStreamConfig {
    /// Customer `psol_...` API key (sent strictly ONLY to `lattice_url` during enrollment).
    pub api_key: String,
    /// Lattice control-plane URL (default: `https://api.pipe.network`).
    pub lattice_url: String,
    /// Preferred client region hint (e.g. `"us-east"`, `"eu-central"`, `"ap-southeast"`).
    pub region: Option<String>,
    /// Pin trusted Pipe origin Ed25519 pubkeys (64 lowercase hex). If non-empty, frames signed by
    /// any other origin key are immediately rejected and trigger hot failover.
    pub trusted_origin_pubkeys: Vec<String>,
    /// Opt-in Active-Active Dual-Stream Deduplication across 2 independent Pipe nodes.
    pub dual_stream: bool,
    /// Negotiate `zstd` gRPC frame compression on edge streams (default: `true`).
    pub want_zstd: bool,
    /// Regional Pipe Gateway fallback URL if zero direct edge nodes are reachable.
    pub gateway_fallback_url: Option<String>,
    /// Cumulative bytes threshold before proactively sending a signed `DeliveryReceipt`.
    pub receipt_interval_bytes: u64,
    /// Maximum time between proactive signed `DeliveryReceipt` frames while receiving data.
    pub receipt_interval: Duration,
    /// Per-node TCP + PQ TLS 1.3 + HTTP/2 connect timeout.
    pub connect_timeout: Duration,
    /// Promote warm standby if its verified `head_slot` leads primary by at least this many slots.
    pub failover_lag_slots: u64,
}

impl PipeSolanaStreamConfig {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            lattice_url: "https://api.pipe.network".into(),
            region: None,
            trusted_origin_pubkeys: Vec::new(),
            dual_stream: false,
            want_zstd: true,
            gateway_fallback_url: Some("https://solana-rpc.pipedev.network".into()),
            receipt_interval_bytes: DEFAULT_RECEIPT_INTERVAL_BYTES,
            receipt_interval: DEFAULT_RECEIPT_INTERVAL,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            failover_lag_slots: DEFAULT_FAILOVER_LAG_SLOTS,
        }
    }
}

/// Verified event delivered to the application from a Pipe Edge node stream.
#[derive(Clone, Debug)]
pub enum StreamEvent {
    /// Cryptographically verified Solana data frame (`origin_sig` verified!).
    Frame {
        frame: SignedFrame,
        node_pubkey: String,
    },
    /// Cryptographically verified per-slot completeness digest (`origin_sig` verified!).
    SlotSummary {
        summary: SlotSummary,
        node_pubkey: String,
    },
    /// Automatic hot failover occurred (e.g. primary disconnected, tampered frame, or dropped seq_no).
    Failover {
        from_node: String,
        to_node: String,
        reason: String,
    },
}

/// Live stats snapshot for observability and benchmarking.
#[derive(Clone, Debug, Default)]
pub struct StreamStats {
    pub active_primary_node: String,
    pub standby_or_secondary_node: Option<String>,
    pub dual_stream_active: bool,
    pub frames_delivered: u64,
    pub bytes_delivered: u64,
    pub failovers: u64,
    pub receipts_sent: u64,
    pub head_slot: u64,
}

/// Lock-free hot-path backing store for [`StreamStats`] (zero async RwLock acquisition per frame).
struct StreamStatsInner {
    nodes: std::sync::RwLock<(String, Option<String>)>,
    dual_stream_active: AtomicBool,
    frames_delivered: AtomicU64,
    bytes_delivered: AtomicU64,
    failovers: AtomicU64,
    receipts_sent: AtomicU64,
    head_slot: AtomicU64,
}

impl StreamStatsInner {
    fn new(primary: String, standby: Option<String>, dual_stream_active: bool) -> Self {
        Self {
            nodes: std::sync::RwLock::new((primary, standby)),
            dual_stream_active: AtomicBool::new(dual_stream_active),
            frames_delivered: AtomicU64::new(0),
            bytes_delivered: AtomicU64::new(0),
            failovers: AtomicU64::new(0),
            receipts_sent: AtomicU64::new(0),
            head_slot: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> StreamStats {
        let (active_primary_node, standby_or_secondary_node) =
            self.nodes.read().unwrap_or_else(|e| e.into_inner()).clone();
        StreamStats {
            active_primary_node,
            standby_or_secondary_node,
            dual_stream_active: self.dual_stream_active.load(Ordering::Relaxed),
            frames_delivered: self.frames_delivered.load(Ordering::Relaxed),
            bytes_delivered: self.bytes_delivered.load(Ordering::Relaxed),
            failovers: self.failovers.load(Ordering::Relaxed),
            receipts_sent: self.receipts_sent.load(Ordering::Relaxed),
            head_slot: self.head_slot.load(Ordering::Relaxed),
        }
    }
}

struct LiveNodeLink {
    node: EdgeNodeCandidate,
    tip_score_ms: u64,
    edge_rtt_ms: u64,
    head_slot: u64,
    tx_client: mpsc::Sender<std::result::Result<Frame<Bytes>, std::convert::Infallible>>,
    rx_server: mpsc::Receiver<NodeIncoming>,
    _task: tokio::task::JoinHandle<()>,
}

impl LiveNodeLink {
    fn abort(&self) {
        self._task.abort();
    }
}

enum NodeIncoming {
    Msg(StreamServerMessage, usize),
    Error(String),
    Closed(String),
}

enum ControlCmd {
    UpdateFilter(GeyserFilter),
    FlushReceipts,
    Close,
}

/// Handle to a running direct-to-edge Solana gRPC subscription.
pub struct PipeStreamHandle {
    rx: mpsc::Receiver<StreamEvent>,
    ctrl_tx: mpsc::Sender<ControlCmd>,
    stats: Arc<StreamStatsInner>,
    _runner: tokio::task::JoinHandle<()>,
}

impl PipeStreamHandle {
    /// Receive the next cryptographically verified [`StreamEvent`] (`None` when stream ends).
    pub async fn next(&mut self) -> Option<StreamEvent> {
        self.rx.recv().await
    }

    /// Hot-update the edge-side local Yellowstone Geyser filter mid-stream with zero reconnect!
    pub async fn update_filter(&self, filter: GeyserFilter) -> Result<()> {
        self.ctrl_tx
            .send(ControlCmd::UpdateFilter(filter))
            .await
            .map_err(|_| StreamError::Closed("stream task ended".into()))
    }

    /// Immediately send signed `DeliveryReceipt` frames on all active node links.
    pub async fn flush_receipts(&self) -> Result<()> {
        self.ctrl_tx
            .send(ControlCmd::FlushReceipts)
            .await
            .map_err(|_| StreamError::Closed("stream task ended".into()))
    }

    /// Snapshot live connection, failover, receipt, and head-slot stats.
    pub async fn stats(&self) -> StreamStats {
        self.stats.snapshot()
    }

    /// Cleanly close the subscription and tear down edge connections.
    pub async fn close(self) {
        let _ = self.ctrl_tx.send(ControlCmd::Close).await;
        self._runner.abort();
    }
}

/// Zero-sidecar direct-to-edge Solana gRPC client.
pub struct PipeSolanaStreamClient {
    cfg: PipeSolanaStreamConfig,
    identity: Arc<EphemeralClientIdentity>,
    session: Arc<RwLock<SessionEnrollmentResponse>>,
    trusted_origins: Arc<HashSet<String>>,
}

impl PipeSolanaStreamClient {
    /// Generate an ephemeral in-memory Ed25519 mTLS identity and enroll a short-lived session
    /// grant with Lattice (`POST /v1/solana/stream/session`).
    pub async fn connect(cfg: PipeSolanaStreamConfig) -> Result<Self> {
        let identity = Arc::new(EphemeralClientIdentity::generate()?);
        let session = enroll_stream_session(
            &cfg.lattice_url,
            &cfg.api_key,
            &identity,
            cfg.region.as_deref(),
            cfg.dual_stream,
        )
        .await?;
        Ok(Self::from_preenrolled(cfg, identity, session))
    }

    /// Construct a client from an existing ephemeral identity and pre-enrolled session response
    /// (useful for deterministic testing or external session brokers).
    pub fn from_preenrolled(
        cfg: PipeSolanaStreamConfig,
        identity: Arc<EphemeralClientIdentity>,
        session: SessionEnrollmentResponse,
    ) -> Self {
        let mut trusted: HashSet<String> = cfg
            .trusted_origin_pubkeys
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        for pk in &session.trusted_origin_pubkeys {
            let norm = pk.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                trusted.insert(norm);
            }
        }
        Self {
            cfg,
            identity,
            session: Arc::new(RwLock::new(session)),
            trusted_origins: Arc::new(trusted),
        }
    }

    pub fn client_pubkey_hex(&self) -> &str {
        self.identity.pubkey_hex()
    }

    pub async fn current_grant(&self) -> StreamSessionGrant {
        self.session.read().await.grant.clone()
    }

    /// Renew the ephemeral mTLS session grant with Lattice before expiry.
    pub async fn renew_session(&self) -> Result<SessionEnrollmentResponse> {
        let fresh = enroll_stream_session(
            &self.cfg.lattice_url,
            &self.cfg.api_key,
            &self.identity,
            self.cfg.region.as_deref(),
            self.cfg.dual_stream,
        )
        .await?;
        *self.session.write().await = fresh.clone();
        Ok(fresh)
    }

    /// Open a direct-to-edge Solana gRPC subscription:
    /// 1. Races top-3 Lattice-ranked Pipe Edge nodes in parallel over mutual PQ TLS 1.3 (`h2`).
    /// 2. Scores each candidate on total tip latency (`origin_lag_ms + edge_rtt`) via local `Ping`/`Pong`.
    /// 3. Pins fastest primary + warm standby (or active-active secondary when `dual_stream == true`).
    /// 4. Continuously verifies `SignedFrame`/`SlotSummary` Ed25519 signatures, detects `seq_no`
    ///    censorship gaps, countersigns `DeliveryReceipt`s, and performs sub-50ms hot failover!
    pub async fn subscribe(&self, mut req: SubscribeRequest) -> Result<PipeStreamHandle> {
        req.want_zstd = req.want_zstd && self.cfg.want_zstd;
        let snapshot = self.session.read().await.clone();
        if snapshot.nodes.is_empty() {
            return Err(StreamError::Network(
                "no Pipe Edge nodes available in session (configure gateway_fallback_url for direct fallback)"
                    .into(),
            ));
        }

        // Race top 3 candidate nodes in parallel on `origin_lag_ms + edge_rtt`!
        let race_count = snapshot.nodes.len().min(3);
        let mut race_futs = Vec::with_capacity(race_count);
        for (idx, candidate) in snapshot.nodes.iter().take(race_count).enumerate() {
            let mut sub_i = req.clone();
            sub_i.stream_slot = idx as u32;
            let cand = candidate.clone();
            let grant = snapshot.grant.clone();
            let ident = Arc::clone(&self.identity);
            let connect_timeout = self.cfg.connect_timeout;
            let want_zstd = req.want_zstd;
            race_futs.push(tokio::spawn(async move {
                dial_and_probe_node(cand, grant, ident, sub_i, want_zstd, connect_timeout).await
            }));
        }

        let mut connected: Vec<LiveNodeLink> = Vec::new();
        let mut last_err: Option<StreamError> = None;
        for f in race_futs {
            match f.await {
                Ok(Ok(link)) => connected.push(link),
                Ok(Err(e)) => last_err = Some(e),
                Err(e) => last_err = Some(StreamError::Network(format!("race join error: {e}"))),
            }
        }
        if connected.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                StreamError::Network("all candidate Pipe Edge nodes failed to connect".into())
            }));
        }

        // Rank connected nodes by lowest `tip_score_ms = origin_lag_ms + edge_rtt`, breaking ties
        // by highest verified `head_slot`, then lowest `edge_rtt_ms`.
        connected.sort_by(|a, b| {
            a.tip_score_ms
                .cmp(&b.tip_score_ms)
                .then_with(|| b.head_slot.cmp(&a.head_slot))
                .then_with(|| a.edge_rtt_ms.cmp(&b.edge_rtt_ms))
        });

        let primary = connected.remove(0);
        let standby = if !connected.is_empty() {
            Some(connected.remove(0))
        } else {
            None
        };
        // Cleanly drop any 3rd raced node beyond primary + standby.
        for extra in connected {
            extra.abort();
        }

        let dual_stream_active =
            self.cfg.dual_stream && snapshot.grant.dual_stream && standby.is_some();
        let stats = Arc::new(StreamStatsInner::new(
            primary.node.node_pubkey.clone(),
            standby.as_ref().map(|s| s.node.node_pubkey.clone()),
            dual_stream_active,
        ));

        let (ev_tx, ev_rx) = mpsc::channel(INTERNAL_STREAM_CHANNEL_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(32);

        let runner_cfg = self.cfg.clone();
        let runner_ident = Arc::clone(&self.identity);
        let runner_session = Arc::clone(&self.session);
        let runner_origins = Arc::clone(&self.trusted_origins);
        let runner_stats = Arc::clone(&stats);

        let runner = tokio::spawn(async move {
            run_stream_supervisor(
                runner_cfg,
                runner_ident,
                runner_session,
                runner_origins,
                req,
                primary,
                standby,
                dual_stream_active,
                ev_tx,
                ctrl_rx,
                runner_stats,
            )
            .await;
        });

        Ok(PipeStreamHandle {
            rx: ev_rx,
            ctrl_tx,
            stats,
            _runner: runner,
        })
    }
}

async fn dial_and_probe_node(
    node: EdgeNodeCandidate,
    grant: StreamSessionGrant,
    identity: Arc<EphemeralClientIdentity>,
    sub_req: SubscribeRequest,
    want_zstd: bool,
    connect_timeout: Duration,
) -> Result<LiveNodeLink> {
    let tls_cfg = identity.build_pinned_node_pq_tls_config(&node.node_pubkey)?;
    let addr = node.socket_addr_string();
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| StreamError::Network(format!("TCP connect timeout to {addr}")))?
        .map_err(|e| StreamError::Network(format!("TCP connect to {addr}: {e}")))?;
    let _ = tcp.set_nodelay(true);

    // Connect by IP without SNI hostname so Pipe Edge serves its node-bound Ed25519 SPKI cert.
    let server_name = rustls::pki_types::ServerName::try_from(
        node.edge_ip
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_owned(),
    )
    .map_err(|_| StreamError::Tls(format!("invalid node edge_ip '{}'", node.edge_ip)))?;
    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| StreamError::Tls(format!("PQ TLS 1.3 handshake timeout with {addr}")))?
        .map_err(|e| StreamError::Tls(format!("PQ TLS 1.3 handshake with {addr} failed: {e}")))?;

    let mut h2_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    h2_builder
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(64 * 1024);
    let (mut sender, conn) = tokio::time::timeout(
        connect_timeout,
        h2_builder.handshake(TokioIo::new(tls_stream)),
    )
    .await
    .map_err(|_| StreamError::Network(format!("HTTP/2 handshake timeout with {addr}")))?
    .map_err(|e| StreamError::Network(format!("HTTP/2 handshake with {addr}: {e}")))?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let grant_hdr = grant.encode_header()?;
    let (up_tx, up_rx) =
        mpsc::channel::<std::result::Result<Frame<Bytes>, std::convert::Infallible>>(32);
    let sub_wire = encode_grpc_frame(&encode_stream_client_message(
        &StreamClientMessage::Subscribe(sub_req),
    ));
    let _ = up_tx.try_send(Ok(Frame::data(sub_wire)));
    let ping_sent_at = Instant::now();
    let ping_ts_ms = chrono::Utc::now().timestamp_millis();
    let ping_wire = encode_grpc_frame(&encode_stream_client_message(&StreamClientMessage::Ping(
        PingMsg {
            id: 1,
            client_ts_ms: ping_ts_ms,
        },
    )));
    let _ = up_tx.try_send(Ok(Frame::data(ping_wire)));

    let body = BodyExt::boxed(StreamBody::new(futures_util::stream::unfold(
        up_rx,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    )));
    let req_builder = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{addr}{STREAM_ROUTER_PATH}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header(HDR_STREAM_GRANT, grant_hdr)
        .header(
            "grpc-accept-encoding",
            if want_zstd {
                "zstd,identity"
            } else {
                "identity"
            },
        )
        .body(body)
        .map_err(|e| StreamError::Protocol(format!("build HTTP/2 request: {e}")))?;

    let resp = tokio::time::timeout(connect_timeout, sender.send_request(req_builder))
        .await
        .map_err(|_| StreamError::Network(format!("StreamRouter response timeout from {addr}")))?
        .map_err(|e| StreamError::Network(format!("StreamRouter send_request to {addr}: {e}")))?;
    if resp.status() != StatusCode::OK {
        conn_task.abort();
        return Err(StreamError::Network(format!(
            "node {addr} returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(gs) = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
    {
        if gs.trim() != "0" {
            let gm = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("gRPC error");
            conn_task.abort();
            return Err(StreamError::Auth(format!(
                "node rejected stream with grpc-status={gs}: {gm}"
            )));
        }
    }
    let resp_zstd = resp
        .headers()
        .get("grpc-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("zstd"));

    let (msg_tx, mut msg_rx) = mpsc::channel::<NodeIncoming>(INTERNAL_STREAM_CHANNEL_CAP);
    let pump_task = tokio::spawn(async move {
        let mut resp_body = resp.into_body();
        let mut buf = BytesMut::with_capacity(64 * 1024);
        let mut decoded = Vec::with_capacity(64);
        let mut zstd_dec: Option<zstd::bulk::Decompressor<'static>> = None;
        while let Some(frame_res) = resp_body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        buf.extend_from_slice(data);
                        match drain_grpc_server_messages_with_decompressor(
                            &mut buf,
                            resp_zstd,
                            &mut zstd_dec,
                            &mut decoded,
                        ) {
                            Ok(()) => {
                                for (m, wire_len) in decoded.drain(..) {
                                    if msg_tx.send(NodeIncoming::Msg(m, wire_len)).await.is_err() {
                                        conn_task.abort();
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = msg_tx.send(NodeIncoming::Error(e.to_string())).await;
                                conn_task.abort();
                                return;
                            }
                        }
                    }
                    if let Some(trailers) = frame.trailers_ref() {
                        let gs = trailers
                            .get("grpc-status")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("0");
                        let gm = trailers
                            .get("grpc-message")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let _ = msg_tx
                            .send(NodeIncoming::Closed(format!("grpc-status={gs} {gm}")))
                            .await;
                        conn_task.abort();
                        return;
                    }
                }
                Err(e) => {
                    let _ = msg_tx
                        .send(NodeIncoming::Error(format!("h2 stream read error: {e}")))
                        .await;
                    conn_task.abort();
                    return;
                }
            }
        }
        let _ = msg_tx
            .send(NodeIncoming::Closed("remote stream EOF".into()))
            .await;
        conn_task.abort();
    });

    // Wait briefly for the initial `<0.1ms` Pong (while preserving any early SignedFrames that
    // raced ahead of Pong by buffering them onto a tiny replay channel!).
    let mut buffered_early = Vec::new();
    let mut edge_rtt_ms = 500u64;
    let mut head_slot = 0u64;
    let mut origin_lag_ms = 0u64;
    let probe_deadline = Instant::now() + DEFAULT_RACE_PING_TIMEOUT;
    while let Some(rem) = probe_deadline.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(rem, msg_rx.recv()).await {
            Ok(Some(NodeIncoming::Msg(StreamServerMessage::Pong(p), _))) if p.id == 1 => {
                edge_rtt_ms = ping_sent_at.elapsed().as_millis().max(1) as u64;
                head_slot = p.head_slot;
                origin_lag_ms = p.origin_lag_ms.max(0) as u64;
                break;
            }
            Ok(Some(NodeIncoming::Error(e))) => {
                pump_task.abort();
                return Err(StreamError::Network(e));
            }
            Ok(Some(NodeIncoming::Closed(reason))) => {
                pump_task.abort();
                return Err(StreamError::Closed(reason));
            }
            Ok(Some(other)) => {
                if let NodeIncoming::Msg(StreamServerMessage::Frame(ref f), _) = other {
                    head_slot = head_slot.max(f.slot);
                }
                buffered_early.push(other);
                if buffered_early.len() >= 16 {
                    edge_rtt_ms = ping_sent_at.elapsed().as_millis().max(1) as u64;
                    break;
                }
            }
            Ok(None) => {
                pump_task.abort();
                return Err(StreamError::Closed("stream closed during probe".into()));
            }
            Err(_) => break,
        }
    }

    // Re-wrap `msg_rx` if early frames arrived before the initial Pong so zero frames are lost!
    let final_rx = if buffered_early.is_empty() {
        msg_rx
    } else {
        let (re_tx, re_rx) = mpsc::channel(INTERNAL_STREAM_CHANNEL_CAP);
        tokio::spawn(async move {
            for item in buffered_early {
                if re_tx.send(item).await.is_err() {
                    return;
                }
            }
            while let Some(item) = msg_rx.recv().await {
                if re_tx.send(item).await.is_err() {
                    return;
                }
            }
        });
        re_rx
    };

    let tip_score_ms = origin_lag_ms.saturating_add(edge_rtt_ms);
    Ok(LiveNodeLink {
        node,
        tip_score_ms,
        edge_rtt_ms,
        head_slot,
        tx_client: up_tx,
        rx_server: final_rx,
        _task: pump_task,
    })
}

struct NodeReceiptTracker {
    feed_id: String,
    seq_high_water: u64,
    frames_received: u64,
    bytes_received: u64,
    last_receipted_bytes: u64,
    last_receipt_at: Instant,
    last_canonical_seq: Option<u64>,
    head_slot: u64,
}

impl Default for NodeReceiptTracker {
    fn default() -> Self {
        Self {
            feed_id: String::new(),
            seq_high_water: 0,
            frames_received: 0,
            bytes_received: 0,
            last_receipted_bytes: 0,
            last_receipt_at: Instant::now(),
            last_canonical_seq: None,
            head_slot: 0,
        }
    }
}

struct BoundedDedup {
    seen: HashSet<(u64, u64)>,
    order: VecDeque<(u64, u64)>,
}

impl BoundedDedup {
    fn new() -> Self {
        Self {
            seen: HashSet::with_capacity(1024),
            order: VecDeque::with_capacity(1024),
        }
    }

    /// Returns `true` if `(slot, seq_no)` is NEW (not previously delivered).
    fn insert_if_new(&mut self, key: (u64, u64)) -> bool {
        if !self.seen.insert(key) {
            return false;
        }
        self.order.push_back(key);
        if self.order.len() > DEDUP_WINDOW_CAP {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stream_supervisor(
    cfg: PipeSolanaStreamConfig,
    identity: Arc<EphemeralClientIdentity>,
    session_lock: Arc<RwLock<SessionEnrollmentResponse>>,
    trusted_origins: Arc<HashSet<String>>,
    mut sub_req: SubscribeRequest,
    mut primary: LiveNodeLink,
    mut standby: Option<LiveNodeLink>,
    dual_stream_active: bool,
    ev_tx: mpsc::Sender<StreamEvent>,
    mut ctrl_rx: mpsc::Receiver<ControlCmd>,
    stats: Arc<StreamStatsInner>,
) {
    let canonical_monotonic = sub_req.is_canonical_monotonic();
    let mut cached_session_id = session_lock.read().await.grant.session_id.clone();
    let mut key_cache = OriginKeyCache::from_trusted(&trusted_origins);
    let mut sign_buf = Vec::with_capacity(256);
    let mut primary_state = NodeReceiptTracker::default();
    let mut standby_state = NodeReceiptTracker::default();
    let mut dedup = BoundedDedup::new();
    let mut penalized: HashMap<String, Instant> = HashMap::new();
    let mut ping_seq: i64 = 10;
    let mut ping_tick = tokio::time::interval(Duration::from_secs(5));
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut receipt_tick = tokio::time::interval(cfg.receipt_interval.max(Duration::from_secs(1)));
    receipt_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let send_receipt = |link: &LiveNodeLink,
                        st: &mut NodeReceiptTracker,
                        session_id: &str,
                        force: bool,
                        check_time: bool|
     -> bool {
        if st.feed_id.is_empty() || st.bytes_received == st.last_receipted_bytes {
            return false;
        }
        if !force
            && st.bytes_received.saturating_sub(st.last_receipted_bytes)
                < cfg.receipt_interval_bytes
            && (!check_time || st.last_receipt_at.elapsed() < cfg.receipt_interval)
        {
            return false;
        }
        let ts_ms = chrono::Utc::now().timestamp_millis();
        let rec = identity.sign_delivery_receipt(
            session_id,
            &link.node.node_pubkey,
            &st.feed_id,
            st.seq_high_water,
            st.frames_received,
            st.bytes_received,
            ts_ms,
        );
        let wire = encode_grpc_frame(&encode_stream_client_message(
            &StreamClientMessage::Receipt(rec),
        ));
        if link.tx_client.try_send(Ok(Frame::data(wire))).is_ok() {
            st.last_receipted_bytes = st.bytes_received;
            st.last_receipt_at = Instant::now();
            return true;
        }
        false
    };

    loop {
        let mut failover_reason: Option<String> = None;

        tokio::select! {
            biased;
            cmd = ctrl_rx.recv() => {
                match cmd {
                    Some(ControlCmd::UpdateFilter(new_filter)) => {
                        sub_req.filter = Some(new_filter.clone());
                        let wire = encode_grpc_frame(&encode_stream_client_message(
                            &StreamClientMessage::FilterUpdate(new_filter),
                        ));
                        let _ = primary.tx_client.try_send(Ok(Frame::data(wire.clone())));
                        if let Some(ref sb) = standby {
                            let _ = sb.tx_client.try_send(Ok(Frame::data(wire)));
                        }
                    }
                    Some(ControlCmd::FlushReceipts) => {
                        let mut sent = 0u64;
                        if send_receipt(&primary, &mut primary_state, &cached_session_id, true, false) {
                            sent += 1;
                        }
                        if let Some(ref sb) = standby {
                            if send_receipt(sb, &mut standby_state, &cached_session_id, true, false) {
                                sent += 1;
                            }
                        }
                        if sent > 0 {
                            stats.receipts_sent.fetch_add(sent, Ordering::Relaxed);
                        }
                    }
                    Some(ControlCmd::Close) | None => {
                        let _ = send_receipt(&primary, &mut primary_state, &cached_session_id, true, false);
                        if let Some(ref sb) = standby {
                            let _ = send_receipt(sb, &mut standby_state, &cached_session_id, true, false);
                        }
                        primary.abort();
                        if let Some(sb) = standby.take() {
                            sb.abort();
                        }
                        return;
                    }
                }
            }
            _ = ping_tick.tick() => {
                ping_seq += 1;
                let wire = encode_grpc_frame(&encode_stream_client_message(&StreamClientMessage::Ping(
                    PingMsg { id: ping_seq, client_ts_ms: chrono::Utc::now().timestamp_millis() },
                )));
                let _ = primary.tx_client.try_send(Ok(Frame::data(wire.clone())));
                if let Some(ref sb) = standby {
                    let _ = sb.tx_client.try_send(Ok(Frame::data(wire)));
                }
                // Background session grant renewal when within 5 minutes of expiry.
                let need_renew = {
                    let s = session_lock.read().await;
                    !cfg.api_key.is_empty()
                        && s.grant.should_renew(chrono::Utc::now().timestamp_millis(), 5 * 60 * 1000)
                };
                if need_renew {
                    if let Ok(fresh) = enroll_stream_session(
                        &cfg.lattice_url,
                        &cfg.api_key,
                        &identity,
                        cfg.region.as_deref(),
                        cfg.dual_stream,
                    ).await {
                        cached_session_id = fresh.grant.session_id.clone();
                        *session_lock.write().await = fresh;
                    }
                }
            }
            _ = receipt_tick.tick() => {
                let mut sent = 0u64;
                if send_receipt(&primary, &mut primary_state, &cached_session_id, false, true) {
                    sent += 1;
                }
                if let Some(ref sb) = standby {
                    if send_receipt(sb, &mut standby_state, &cached_session_id, false, true) {
                        sent += 1;
                    }
                }
                if sent > 0 {
                    stats.receipts_sent.fetch_add(sent, Ordering::Relaxed);
                }
            }
            item = primary.rx_server.recv() => {
                match item {
                    Some(NodeIncoming::Msg(msg, wire_len)) => {
                        match handle_node_message(
                            msg,
                            wire_len,
                            &primary.node.node_pubkey,
                            &mut primary_state,
                            &mut key_cache,
                            &mut sign_buf,
                            canonical_monotonic,
                            true,
                            &mut dedup,
                            &ev_tx,
                            &stats,
                        ).await {
                            Ok(true) => {
                                if send_receipt(&primary, &mut primary_state, &cached_session_id, false, false) {
                                    stats.receipts_sent.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Ok(false) => {
                                // Downstream receiver dropped.
                                primary.abort();
                                if let Some(sb) = standby.take() { sb.abort(); }
                                return;
                            }
                            Err(reason) => {
                                failover_reason = Some(reason);
                            }
                        }
                    }
                    Some(NodeIncoming::Error(e)) => failover_reason = Some(format!("primary error: {e}")),
                    Some(NodeIncoming::Closed(r)) => failover_reason = Some(format!("primary closed: {r}")),
                    None => failover_reason = Some("primary stream ended".into()),
                }
            }
            sb_item = async {
                match standby.as_mut() {
                    Some(sb) => sb.rx_server.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(ref sb) = standby {
                    match sb_item {
                        Some(NodeIncoming::Msg(msg, wire_len)) => {
                            match handle_node_message(
                                msg,
                                wire_len,
                                &sb.node.node_pubkey,
                                &mut standby_state,
                                &mut key_cache,
                                &mut sign_buf,
                                canonical_monotonic,
                                dual_stream_active,
                                &mut dedup,
                                &ev_tx,
                                &stats,
                            ).await {
                                Ok(true) => {
                                    if send_receipt(sb, &mut standby_state, &cached_session_id, false, false) {
                                        stats.receipts_sent.fetch_add(1, Ordering::Relaxed);
                                    }
                                    // Anti-censorship / tip-freshness check: if standby's verified
                                    // head_slot pulls significantly ahead of primary, promote standby!
                                    if !dual_stream_active
                                        && primary_state.head_slot > 0
                                        && standby_state.head_slot
                                            >= primary_state.head_slot.saturating_add(cfg.failover_lag_slots)
                                    {
                                        failover_reason = Some(format!(
                                            "primary lagged behind standby (slot {} vs {})",
                                            primary_state.head_slot, standby_state.head_slot
                                        ));
                                    }
                                }
                                Ok(false) => {
                                    primary.abort();
                                    if let Some(s) = standby.take() { s.abort(); }
                                    return;
                                }
                                Err(_) => {
                                    // Faulty standby: drop & penalize without disrupting primary!
                                    if let Some(bad) = standby.take() {
                                        penalized.insert(bad.node.node_pubkey.clone(), Instant::now());
                                        bad.abort();
                                        standby_state = NodeReceiptTracker::default();
                                    }
                                }
                            }
                        }
                        Some(NodeIncoming::Error(_)) | Some(NodeIncoming::Closed(_)) | None => {
                            if let Some(bad) = standby.take() {
                                penalized.insert(bad.node.node_pubkey.clone(), Instant::now());
                                bad.abort();
                                standby_state = NodeReceiptTracker::default();
                            }
                        }
                    }
                }
            }
        }

        if let Some(reason) = failover_reason {
            let failed_pk = primary.node.node_pubkey.clone();
            penalized.insert(failed_pk.clone(), Instant::now());
            primary.abort();

            if let Some(promoted) = standby.take() {
                let promoted_pk = promoted.node.node_pubkey.clone();
                primary = promoted;
                primary_state = standby_state;
                standby_state = NodeReceiptTracker::default();

                {
                    let mut nodes = stats.nodes.write().unwrap_or_else(|e| e.into_inner());
                    nodes.0 = promoted_pk.clone();
                    nodes.1 = None;
                }
                stats.failovers.fetch_add(1, Ordering::Relaxed);
                let _ = ev_tx
                    .send(StreamEvent::Failover {
                        from_node: failed_pk.clone(),
                        to_node: promoted_pk.clone(),
                        reason,
                    })
                    .await;

                // Dial a replacement standby from remaining non-penalized candidates if available.
                let snapshot = session_lock.read().await.clone();
                cached_session_id = snapshot.grant.session_id.clone();
                if let Some(next_cand) = snapshot.nodes.into_iter().find(|n| {
                    n.node_pubkey != promoted_pk
                        && !penalized
                            .get(&n.node_pubkey)
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
                }) {
                    let mut sb_req = sub_req.clone();
                    sb_req.stream_slot = 1;
                    if let Ok(new_sb) = dial_and_probe_node(
                        next_cand,
                        snapshot.grant,
                        Arc::clone(&identity),
                        sb_req,
                        sub_req.want_zstd,
                        cfg.connect_timeout,
                    )
                    .await
                    {
                        stats.nodes.write().unwrap_or_else(|e| e.into_inner()).1 =
                            Some(new_sb.node.node_pubkey.clone());
                        standby = Some(new_sb);
                    }
                }
            } else {
                // No warm standby ready: try dialing any other candidate node from session.
                let snapshot = session_lock.read().await.clone();
                cached_session_id = snapshot.grant.session_id.clone();
                let mut recovered = None;
                for cand in snapshot.nodes {
                    if cand.node_pubkey == failed_pk {
                        continue;
                    }
                    if let Ok(link) = dial_and_probe_node(
                        cand,
                        snapshot.grant.clone(),
                        Arc::clone(&identity),
                        sub_req.clone(),
                        sub_req.want_zstd,
                        cfg.connect_timeout,
                    )
                    .await
                    {
                        recovered = Some(link);
                        break;
                    }
                }
                if let Some(link) = recovered {
                    let new_pk = link.node.node_pubkey.clone();
                    primary = link;
                    primary_state = NodeReceiptTracker::default();
                    {
                        let mut nodes = stats.nodes.write().unwrap_or_else(|e| e.into_inner());
                        nodes.0 = new_pk.clone();
                    }
                    stats.failovers.fetch_add(1, Ordering::Relaxed);
                    let _ = ev_tx
                        .send(StreamEvent::Failover {
                            from_node: failed_pk,
                            to_node: new_pk,
                            reason,
                        })
                        .await;
                } else {
                    return;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_node_message(
    msg: StreamServerMessage,
    wire_len: usize,
    node_pubkey: &str,
    node_state: &mut NodeReceiptTracker,
    key_cache: &mut OriginKeyCache,
    sign_buf: &mut Vec<u8>,
    canonical_monotonic: bool,
    emit_to_app: bool,
    dedup: &mut BoundedDedup,
    ev_tx: &mpsc::Sender<StreamEvent>,
    stats: &Arc<StreamStatsInner>,
) -> std::result::Result<bool, String> {
    match msg {
        StreamServerMessage::Frame(frame) => {
            // 1. Cryptographic origin Ed25519 signature verification (blocks rogue node tampering!).
            key_cache
                .verify_signed_frame(&frame, sign_buf)
                .map_err(|e| format!("origin_sig verification failed: {e}"))?;

            // 2. Strict monotonic `seq_no` censorship detection on shared canonical feeds!
            if canonical_monotonic {
                if let Some(prev_seq) = node_state.last_canonical_seq {
                    if frame.seq_no != prev_seq.saturating_add(1) {
                        return Err(format!(
                            "non-monotonic seq_no gap detected (expected {}, got {})",
                            prev_seq.saturating_add(1),
                            frame.seq_no
                        ));
                    }
                }
                node_state.last_canonical_seq = Some(frame.seq_no);
            }

            if !frame.feed_id.is_empty() && node_state.feed_id != frame.feed_id {
                node_state.feed_id = frame.feed_id.clone();
            }
            node_state.seq_high_water = node_state.seq_high_water.max(frame.seq_no);
            node_state.frames_received = node_state.frames_received.saturating_add(1);
            node_state.bytes_received = node_state.bytes_received.saturating_add(wire_len as u64);
            node_state.head_slot = node_state.head_slot.max(frame.slot);

            if emit_to_app && dedup.insert_if_new((frame.slot, frame.seq_no)) {
                stats.frames_delivered.fetch_add(1, Ordering::Relaxed);
                stats
                    .bytes_delivered
                    .fetch_add(wire_len as u64, Ordering::Relaxed);
                stats.head_slot.fetch_max(frame.slot, Ordering::Relaxed);
                return Ok(ev_tx
                    .send(StreamEvent::Frame {
                        frame,
                        node_pubkey: node_pubkey.to_owned(),
                    })
                    .await
                    .is_ok());
            }
            Ok(true)
        }
        StreamServerMessage::SlotSummary(summary) => {
            key_cache
                .verify_slot_summary(&summary, sign_buf)
                .map_err(|e| format!("SlotSummary origin_sig failed: {e}"))?;
            node_state.head_slot = node_state.head_slot.max(summary.slot);
            if emit_to_app {
                return Ok(ev_tx
                    .send(StreamEvent::SlotSummary {
                        summary,
                        node_pubkey: node_pubkey.to_owned(),
                    })
                    .await
                    .is_ok());
            }
            Ok(true)
        }
        StreamServerMessage::Pong(p) => {
            node_state.head_slot = node_state.head_slot.max(p.head_slot);
            Ok(true)
        }
        StreamServerMessage::Error(e) => {
            if e.fatal {
                Err(format!("node fatal error {}: {}", e.code, e.message))
            } else {
                Ok(true)
            }
        }
    }
}
