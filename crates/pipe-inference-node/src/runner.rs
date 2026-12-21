//! High-level lifecycle runner for a `pipe-inference/2` node:
//! enroll → heartbeat (with hybrid authority check) → reverse QUIC tunnel sync
//! → receipt flush → optional direct HTTP listener.

use crate::backend::{BackendBody, InferenceBackend};
use crate::crypto::{self, NodeIdentity};
use crate::journal::{self, ReceiptJournal, ReplayGuard};
use crate::tunnel::{self, DispatchContext, TunnelManager};
use crate::wire;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt, Full, Limited};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{watch, Notify, Semaphore};

const MAX_DIRECT_HTTP_CONNECTIONS: usize = 64;
const MAX_DIRECT_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const DIRECT_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_HTTP_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const TRANSIENT_RECEIPT_RETRY_SECS: u64 = 300;

/// Optional hardware TEE attestation configuration (`sev_snp`, `tdx`,
/// `nvidia_cc`, or `tdx_nvidia_cc`) backed by a local quote-generator helper.
#[derive(Clone, Debug)]
pub struct TeeNodeConfig {
    pub platform: String,
    pub helper_bin: PathBuf,
}

#[derive(Clone, Debug)]
pub struct InferenceNodeConfig {
    pub control_url: String,
    pub endpoint: String,
    pub direct_bind: Option<SocketAddr>,
    pub label: String,
    pub payout_wallet: Option<String>,
    pub invite: Option<String>,
    pub state_dir: PathBuf,
    pub tunnel_overrides: HashMap<String, String>,
    pub allow_insecure_http_control: bool,
    pub tee: Option<TeeNodeConfig>,
    pub verbose: bool,
}

/// Validates that `control_url` uses `https://` for non-loopback hosts (unless explicitly allowed)
/// and contains no embedded userinfo, query, or fragment.
pub fn validate_control_url(url: &str, allow_insecure_http: bool) -> Result<String> {
    let trimmed = url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| anyhow!("invalid control_url {trimmed:?}: {e}"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        bail!("control_url must not contain userinfo, query parameters, or fragments");
    }
    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_http && !crate::backend::is_loopback_http_url(trimmed) {
                bail!("control_url must use https:// for non-loopback hosts (got {trimmed})");
            }
        }
        other => bail!("unsupported control_url scheme {other:?}; expected https://"),
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredEnrollment {
    control_url: String,
    node_pubkey: String,
    control_pubkey: String,
    control_pq_pubkey: String,
}

pub struct InferenceNodeHandle {
    pub identity: NodeIdentity,
    status: Arc<RwLock<Option<wire::NodeStatus>>>,
    journal: Arc<ReceiptJournal>,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl InferenceNodeHandle {
    pub async fn start(
        config: InferenceNodeConfig,
        node_key: SigningKey,
        backend: Arc<dyn InferenceBackend>,
    ) -> Result<Self> {
        let identity = NodeIdentity::from_signing_key(node_key)?;
        std::fs::create_dir_all(&config.state_dir)?;
        let journal = Arc::new(ReceiptJournal::open(&config.state_dir)?);
        let replay = Arc::new(ReplayGuard::default());
        let gateways = Arc::new(RwLock::new(Vec::<wire::GatewayInfo>::new()));
        let receipt_notify = Arc::new(Notify::new());
        let status = Arc::new(RwLock::new(None));

        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let control_base =
            validate_control_url(&config.control_url, config.allow_insecure_http_control)?;
        let stored_path = config.state_dir.join("inference-enrollment.json");
        let enrollment =
            enroll_or_load(&http, &control_base, &stored_path, &config, &identity).await?;
        if config.verbose {
            eprintln!(
                "pipe inference node enrolled pubkey={} endpoint={} status={}",
                &identity.pubkey_hex[..16],
                config.endpoint,
                status_text(status.read().unwrap_or_else(|e| e.into_inner()).as_ref())
            );
        }

        let ctx = Arc::new(DispatchContext {
            identity: identity.clone(),
            backend,
            journal: Arc::clone(&journal),
            replay,
            gateways,
            receipt_notify: Arc::clone(&receipt_notify),
        });

        let (stop_tx, stop_rx) = watch::channel(false);
        let tunnels = Arc::new(TunnelManager::new(
            Arc::clone(&ctx),
            config.tunnel_overrides.clone(),
        ));

        let direct_task = if let Some(bind) = config.direct_bind {
            let listener = tokio::net::TcpListener::bind(bind).await?;
            let direct_ctx = Arc::clone(&ctx);
            let mut direct_stop = stop_rx.clone();
            let direct_sem = Arc::new(Semaphore::new(MAX_DIRECT_HTTP_CONNECTIONS));
            Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = direct_stop.changed() => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            let Ok(permit) = Arc::clone(&direct_sem).try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let req_ctx = Arc::clone(&direct_ctx);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let svc = service_fn(move |req| {
                                    let ctx = Arc::clone(&req_ctx);
                                    async move { handle_direct_http(ctx, req).await }
                                });
                                let _ = http1::Builder::new()
                                    .timer(TokioTimer::new())
                                    .header_read_timeout(DIRECT_HTTP_HEADER_TIMEOUT)
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await;
                            });
                        }
                    }
                }
            }))
        } else {
            None
        };

        let status_bg = Arc::clone(&status);
        let task_id = identity.clone();
        let task = tokio::spawn(async move {
            let mut hb_stop = stop_rx.clone();
            let mut rc_stop = stop_rx.clone();
            let tee_task = if let Some(tee_cfg) = config.tee.clone() {
                let mut tee_stop = stop_rx.clone();
                let tee_base = control_base.clone();
                let tee_id = task_id.clone();
                let allow_http = config.allow_insecure_http_control;
                let tee_verbose = config.verbose;
                Some(tokio::spawn(async move {
                    let mut backoff = Duration::from_secs(15);
                    loop {
                        let wait =
                            match attest_tee_once(&tee_base, &tee_id, &tee_cfg, allow_http).await {
                                Ok(resp) => {
                                    backoff = Duration::from_secs(15);
                                    let now = crypto::now_unix();
                                    let ttl = resp.expires_at.saturating_sub(now);
                                    if tee_verbose {
                                        eprintln!(
                                            "pipe inference TEE attested platform={} expires_at={}",
                                            resp.platform, resp.expires_at
                                        );
                                    }
                                    Duration::from_secs((ttl / 2).clamp(30, 1_800))
                                }
                                Err(e) => {
                                    if tee_verbose {
                                        eprintln!("warning: inference TEE attestation failed: {e}");
                                    }
                                    let d = backoff;
                                    backoff = (backoff * 2).min(Duration::from_secs(300));
                                    d
                                }
                            };
                        tokio::select! {
                            _ = tee_stop.changed() => break,
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                }))
            } else {
                None
            };
            let rc_http = http.clone();
            let rc_base = control_base.clone();
            let rc_ctx = Arc::clone(&ctx);
            let receipt_task = tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(wire::RECEIPT_SECONDS));
                loop {
                    tokio::select! {
                        _ = rc_stop.changed() => {
                            let _ = flush_receipts(&rc_http, &rc_base, &rc_ctx).await;
                            break;
                        }
                        _ = tick.tick() => {
                            let _ = flush_receipts(&rc_http, &rc_base, &rc_ctx).await;
                        }
                        _ = rc_ctx.receipt_notify.notified() => {
                            let _ = flush_receipts(&rc_http, &rc_base, &rc_ctx).await;
                        }
                    }
                }
            });

            let mut seq = 1u64;
            let mut tick = tokio::time::interval(Duration::from_secs(wire::HEARTBEAT_SECONDS));
            loop {
                let beat = wire::NodeHeartbeat {
                    protocol: wire::PROTOCOL.to_owned(),
                    seq,
                    endpoint: config.endpoint.clone(),
                    version: ctx.backend.version(),
                    draining: false,
                    payout_wallet: config.payout_wallet.clone(),
                    models: ctx.backend.capacities(),
                };
                match send_heartbeat(&http, &control_base, &task_id, &enrollment, &beat).await {
                    Ok(signed) => {
                        seq = seq.saturating_add(1);
                        *status_bg.write().unwrap_or_else(|e| e.into_inner()) =
                            Some(signed.authority.status);
                        *ctx.gateways.write().unwrap_or_else(|e| e.into_inner()) =
                            signed.authority.gateways.clone();
                        if matches!(
                            signed.authority.status,
                            wire::NodeStatus::Active
                                | wire::NodeStatus::Probation
                                | wire::NodeStatus::Draining
                        ) {
                            tunnels.sync(&signed.authority.gateways).await;
                        } else {
                            tunnels.sync(&[]).await;
                        }
                    }
                    Err(e) => {
                        if config.verbose {
                            eprintln!("warning: inference heartbeat failed: {e}");
                        }
                    }
                }
                tokio::select! {
                    _ = hb_stop.changed() => break,
                    _ = tick.tick() => {}
                }
            }
            tunnels.shutdown().await;
            let _ = receipt_task.await;
            if let Some(tt) = tee_task {
                let _ = tt.await;
            }
            if let Some(dt) = direct_task {
                dt.abort();
            }
        });

        Ok(Self {
            identity,
            status,
            journal,
            stop_tx,
            task,
        })
    }

    pub fn current_status(&self) -> Option<wire::NodeStatus> {
        *self.status.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn pending_receipts(&self) -> usize {
        self.journal.pending_count()
    }

    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }
}

fn status_text(st: Option<&wire::NodeStatus>) -> &'static str {
    st.map(|s| s.as_str()).unwrap_or("enrolling")
}

async fn enroll_or_load(
    http: &reqwest::Client,
    control_base: &str,
    stored_path: &std::path::Path,
    config: &InferenceNodeConfig,
    identity: &NodeIdentity,
) -> Result<StoredEnrollment> {
    if stored_path.exists() {
        if let Ok(raw) = std::fs::read_to_string(stored_path) {
            if let Ok(saved) = serde_json::from_str::<StoredEnrollment>(&raw) {
                if saved.control_url == control_base && saved.node_pubkey == identity.pubkey_hex {
                    return Ok(saved);
                }
            }
        }
    }
    let req = identity.sign_enroll(
        config.invite.clone(),
        config.endpoint.clone(),
        config.label.clone(),
        config.payout_wallet.clone(),
        crypto::now_unix(),
    )?;
    let resp = http
        .post(format!("{control_base}{}", wire::ENROLL_PATH))
        .header(http::header::CONTENT_TYPE, "application/json")
        .json(&req)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        bail!(
            "inference enroll failed ({status}): {}",
            String::from_utf8_lossy(&body)
        );
    }
    let enrolled: wire::Enrolled = serde_json::from_slice(&body)?;
    if enrolled.protocol != wire::PROTOCOL {
        bail!("unexpected inference protocol {:?}", enrolled.protocol);
    }
    if enrolled.node_pubkey != identity.pubkey_hex
        || enrolled.node_pq_pubkey_sha256 != identity.pq_pubkey_sha256
    {
        bail!("control plane returned mismatched node identity");
    }
    let saved = StoredEnrollment {
        control_url: control_base.to_owned(),
        node_pubkey: identity.pubkey_hex.clone(),
        control_pubkey: enrolled.control_pubkey,
        control_pq_pubkey: enrolled.control_pq_pubkey,
    };
    journal::write_private_atomic(stored_path, &serde_json::to_vec_pretty(&saved)?)?;
    Ok(saved)
}

async fn send_heartbeat(
    http: &reqwest::Client,
    control_base: &str,
    identity: &NodeIdentity,
    enrollment: &StoredEnrollment,
    beat: &wire::NodeHeartbeat,
) -> Result<wire::SignedAuthority> {
    let body = serde_json::to_vec(beat)?;
    let now = crypto::now_unix();
    let headers = identity.sign_node_call_headers("POST", wire::HEARTBEAT_PATH, now, &body)?;
    let mut req = http
        .post(format!("{control_base}{}", wire::HEARTBEAT_PATH))
        .header(http::header::CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.body(body).send().await?;
    let status = resp.status();
    let resp_bytes = resp.bytes().await?;
    if !status.is_success() {
        bail!(
            "heartbeat HTTP {status}: {}",
            String::from_utf8_lossy(&resp_bytes)
        );
    }
    let signed: wire::SignedAuthority = serde_json::from_slice(&resp_bytes)?;
    crypto::verify_signed_authority(
        &signed,
        &identity.pubkey_hex,
        &enrollment.control_pubkey,
        &enrollment.control_pq_pubkey,
        crypto::now_unix(),
    )?;
    Ok(signed)
}

/// Classifies a receipt batch after control-plane submission into IDs to remove from the
/// journal and counts of permanently dropped vs retained transient rejections.
pub fn partition_receipt_removals(
    batch: &[wire::SignedReceipt],
    rejected: &[wire::ReceiptRejection],
    now: u64,
) -> (Vec<String>, usize, usize) {
    let rejected_by_id: HashMap<&str, &str> = rejected
        .iter()
        .map(|r| (r.request_id.as_str(), r.reason.as_str()))
        .collect();
    let mut remove_ids = Vec::with_capacity(batch.len());
    let mut dropped_permanent = 0usize;
    let mut retained_transient = 0usize;
    for entry in batch {
        let id = entry.receipt.request_id.as_str();
        match rejected_by_id.get(id).copied() {
            None => remove_ids.push(id.to_owned()),
            Some(
                reason @ ("bad_signature" | "not_this_node" | "conflicts_with_stored_receipt"),
            ) => {
                eprintln!("warning: dropping permanently rejected receipt {id} ({reason})");
                dropped_permanent += 1;
                remove_ids.push(id.to_owned());
            }
            Some(reason) => {
                if now
                    > entry
                        .receipt
                        .finished_at
                        .saturating_add(TRANSIENT_RECEIPT_RETRY_SECS)
                {
                    eprintln!("warning: dropping expired transient receipt {id} ({reason})");
                    dropped_permanent += 1;
                    remove_ids.push(id.to_owned());
                } else {
                    retained_transient += 1;
                }
            }
        }
    }
    (remove_ids, dropped_permanent, retained_transient)
}

pub async fn flush_receipts(
    http: &reqwest::Client,
    control_base: &str,
    ctx: &DispatchContext,
) -> Result<u64> {
    let batch = ctx.journal.snapshot(wire::MAX_RECEIPTS);
    if batch.is_empty() {
        return Ok(0);
    }
    let body = serde_json::to_vec(&wire::ReceiptBatch {
        protocol: wire::PROTOCOL.to_owned(),
        receipts: batch.clone(),
    })?;
    let now = crypto::now_unix();
    let headers = ctx
        .identity
        .sign_node_call_headers("POST", wire::RECEIPTS_PATH, now, &body)?;
    let mut req = http
        .post(format!("{control_base}{}", wire::RECEIPTS_PATH))
        .header(http::header::CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.body(body).send().await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if !status.is_success() {
        bail!(
            "receipts HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let accepted: wire::ReceiptsAccepted = serde_json::from_slice(&bytes)?;
    let (mut remove_ids, _dropped, _retained) =
        partition_receipt_removals(&batch, &accepted.rejected, crypto::now_unix());
    if remove_ids.len() > wire::MAX_RECEIPTS {
        remove_ids.truncate(wire::MAX_RECEIPTS);
    }
    ctx.journal.remove(&remove_ids)?;
    Ok(accepted.accepted.into())
}

pub async fn handle_direct_http(
    ctx: Arc<DispatchContext>,
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<
    hyper::Response<http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>>,
    std::convert::Infallible,
> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();
    let body = match tokio::time::timeout(
        DIRECT_HTTP_BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_DIRECT_HTTP_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(err)) => {
            if err
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                return Ok(box_json(413, br#"{"error":"body too large"}"#));
            }
            return Ok(box_json(400, br#"{"error":"invalid body"}"#));
        }
        Err(_) => {
            return Ok(box_json(408, br#"{"error":"request body timeout"}"#));
        }
    };
    let gateways = ctx
        .gateways
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let now = crypto::now_unix();
    let verified = match crypto::verify_gateway_request(
        &method,
        &path,
        &ctx.identity.pubkey_hex,
        &gateways,
        |name| headers.get(name).and_then(|v| v.to_str().ok()),
        &body,
        now,
    ) {
        Ok(v) => v,
        Err(e) => {
            let payload = serde_json::json!({"error":{"message":e.to_string(),"type":"authentication_error"}});
            return Ok(box_json(401, payload.to_string().as_bytes()));
        }
    };
    if !ctx
        .replay
        .check_and_record(&verified.request_id, verified.expires, now)
    {
        return Ok(box_json(409, br#"{"error":"replayed request id"}"#));
    }
    let model = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["model"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let started_at = now;
    let resp = match ctx.backend.handle_request(&path, body).await {
        Ok(r) => r,
        Err(e) => {
            let payload = serde_json::json!({"error":{"message":e.to_string(),"type":"api_error"}});
            return Ok(box_json(500, payload.to_string().as_bytes()));
        }
    };
    let status = resp.status;
    let ct = resp.content_type;
    match resp.body {
        BackendBody::Full { bytes, usage } => {
            tunnel::record_receipt(&ctx, &verified, &model, status, started_at, usage);
            let full = Full::new(bytes).boxed();
            Ok(hyper::Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, ct)
                .body(full)
                .unwrap())
        }
        BackendBody::Stream { rx, usage } => {
            struct StreamReceiptGuard {
                ctx: Arc<DispatchContext>,
                verified: crypto::VerifiedGatewayRequest,
                model: String,
                status: u16,
                started_at: u64,
                usage: Arc<std::sync::Mutex<crate::backend::ObservedUsage>>,
                recorded: bool,
            }
            impl Drop for StreamReceiptGuard {
                fn drop(&mut self) {
                    if !self.recorded {
                        self.recorded = true;
                        let u = self.usage.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        tunnel::record_receipt(
                            &self.ctx,
                            &self.verified,
                            &self.model,
                            self.status,
                            self.started_at,
                            u,
                        );
                    }
                }
            }
            let guard = StreamReceiptGuard {
                ctx: Arc::clone(&ctx),
                verified,
                model,
                status,
                started_at,
                usage,
                recorded: false,
            };
            let stream = futures_util::stream::unfold((rx, guard), |(mut rx, guard)| async move {
                rx.recv().await.map(|chunk| {
                    (
                        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                        (rx, guard),
                    )
                })
            });
            Ok(hyper::Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, ct)
                .body(http_body_util::StreamBody::new(stream).boxed())
                .unwrap())
        }
    }
}

fn box_json(
    status: u16,
    body: &[u8],
) -> hyper::Response<http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>> {
    hyper::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::copy_from_slice(body)).boxed())
        .unwrap()
}

/// Perform a hybrid-signed node GET request (used by `pipe inference status|earnings|audits`).
pub async fn node_signed_get(
    control_url: &str,
    identity: &NodeIdentity,
    path: &str,
) -> Result<serde_json::Value> {
    let base = validate_control_url(control_url, false)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let now = crypto::now_unix();
    let headers = identity.sign_node_call_headers("GET", path, now, b"")?;
    let mut req = http.get(format!("{base}{path}"));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        bail!(
            "{path} returned {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    serde_json::from_slice(&body).map_err(|e| anyhow!("invalid JSON from {path}: {e}"))
}

#[derive(Deserialize)]
struct HelperTeeOutput {
    measurement_hex: String,
    evidence_b64: String,
}

/// Executes one complete TEE attestation cycle:
/// 1. Requests a single-use hybrid-signed challenge bound to `(node_pubkey, pq_pubkey_sha256)`.
/// 2. Runs `tee.helper_bin` (bounded 15s, stdout <= 128 KiB) with `PIPE_TEE_*` env vars.
/// 3. Submits the hybrid-signed `TeeAttestRequest` to the control plane.
pub async fn attest_tee_once(
    control_url: &str,
    identity: &NodeIdentity,
    tee: &TeeNodeConfig,
    allow_insecure_http: bool,
) -> Result<wire::TeeAttestResponse> {
    if !wire::tee_platform_ok(&tee.platform) {
        bail!("unsupported TEE platform {:?}", tee.platform);
    }
    let base = validate_control_url(control_url, allow_insecure_http)?;
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let now = crypto::now_unix();
    let ch_headers = identity.sign_node_call_headers("POST", wire::TEE_CHALLENGE_PATH, now, b"")?;
    let mut ch_req = http.post(format!("{base}{}", wire::TEE_CHALLENGE_PATH));
    for (k, v) in ch_headers {
        ch_req = ch_req.header(k, v);
    }
    let ch_resp = ch_req.send().await?;
    let ch_status = ch_resp.status();
    let ch_bytes = ch_resp.bytes().await?;
    if !ch_status.is_success() {
        bail!(
            "TEE challenge failed ({ch_status}): {}",
            String::from_utf8_lossy(&ch_bytes)
        );
    }
    let challenge: wire::TeeChallengeResponse = serde_json::from_slice(&ch_bytes)?;
    let expected_report = wire::tee_binding_sha256(
        &identity.pubkey_hex,
        &identity.pq_pubkey_sha256,
        &challenge.nonce,
    );
    if challenge.report_data_sha256 != expected_report {
        bail!("control plane returned mismatched TEE report_data binding");
    }

    let raw_out = run_tee_helper(
        &tee.helper_bin,
        &tee.platform,
        &challenge.nonce,
        &expected_report,
        &identity.pubkey_hex,
        &identity.pq_pubkey_sha256,
        Duration::from_secs(15),
    )
    .await?;
    let helper_out: HelperTeeOutput =
        serde_json::from_slice(&raw_out).map_err(|e| anyhow!("invalid TEE helper JSON: {e}"))?;

    let attest_req = wire::TeeAttestRequest {
        protocol: wire::PROTOCOL.to_owned(),
        platform: tee.platform.clone(),
        measurement_hex: helper_out.measurement_hex,
        challenge_nonce: challenge.nonce,
        evidence_b64: helper_out.evidence_b64,
    };
    attest_req.check().map_err(|e| anyhow!("{e}"))?;
    let body = serde_json::to_vec(&attest_req)?;
    let at_headers = identity.sign_node_call_headers(
        "POST",
        wire::TEE_ATTEST_PATH,
        crypto::now_unix(),
        &body,
    )?;
    let mut at_req = http
        .post(format!("{base}{}", wire::TEE_ATTEST_PATH))
        .header(http::header::CONTENT_TYPE, "application/json");
    for (k, v) in at_headers {
        at_req = at_req.header(k, v);
    }
    let at_resp = at_req.body(body).send().await?;
    let at_status = at_resp.status();
    let at_bytes = at_resp.bytes().await?;
    if !at_status.is_success() {
        bail!(
            "TEE attestation failed ({at_status}): {}",
            String::from_utf8_lossy(&at_bytes)
        );
    }
    serde_json::from_slice(&at_bytes).map_err(|e| anyhow!("invalid TeeAttestResponse JSON: {e}"))
}

/// Runs the TEE quote-generator helper with `kill_on_drop(true)`, bounded stdout/stderr
/// reads, and a hard timeout so a hung helper is terminated cleanly.
pub async fn run_tee_helper(
    helper_bin: &std::path::Path,
    platform: &str,
    nonce: &str,
    report_data_hex: &str,
    node_pubkey: &str,
    node_pq_sha256: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    const MAX_HELPER_STDOUT_BYTES: usize = 128 * 1024;
    let mut child = tokio::process::Command::new(helper_bin)
        .env("PIPE_TEE_PLATFORM", platform)
        .env("PIPE_TEE_CHALLENGE_NONCE", nonce)
        .env("PIPE_TEE_REPORT_DATA_HEX", report_data_hex)
        .env("PIPE_TEE_NODE_PUBKEY", node_pubkey)
        .env("PIPE_TEE_NODE_PQ_SHA256", node_pq_sha256)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| anyhow!("spawn TEE helper {}: {e}", helper_bin.display()))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let fut = async move {
        let mut stdout = Vec::new();
        if let Some(out) = stdout_pipe.as_mut() {
            out.take((MAX_HELPER_STDOUT_BYTES + 1) as u64)
                .read_to_end(&mut stdout)
                .await?;
        }
        let mut stderr = Vec::new();
        if let Some(err) = stderr_pipe.as_mut() {
            err.take(1024).read_to_end(&mut stderr).await?;
        }
        let status = child.wait().await?;
        if !status.success() {
            let msg = String::from_utf8_lossy(&stderr);
            bail!("TEE helper exited with {status}: {}", msg.trim());
        }
        if stdout.len() > MAX_HELPER_STDOUT_BYTES {
            bail!("TEE helper stdout exceeded 128 KiB limit");
        }
        Ok(stdout)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("TEE helper timed out after {}s", timeout.as_secs()))?
}

fn constant_time_bearer_ok(headers: &http::HeaderMap, expected: &str) -> bool {
    use sha2::Digest;
    let Some(presented) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let a = sha2::Sha256::digest(presented.as_bytes());
    let b = sha2::Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Serve an [`InferenceBackend`] over a loopback-only HTTP/1.1 listener (used by
/// `pipe inference serve-local` for process-isolated inference workers).
pub async fn serve_local_http(
    bind: SocketAddr,
    backend: Arc<dyn InferenceBackend>,
    port_file: Option<&std::path::Path>,
    bearer_token: Option<String>,
) -> Result<()> {
    if !bind.ip().is_loopback() {
        bail!("serve-local must bind a loopback address (got {bind})");
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let local_addr = listener.local_addr()?;
    let url = format!("http://{local_addr}");
    if let Some(path) = port_file {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        journal::write_private_atomic(path, url.as_bytes())?;
    }
    eprintln!("pipe inference serve-local listening on {url}");
    let sem = Arc::new(Semaphore::new(MAX_DIRECT_HTTP_CONNECTIONS));
    let auth = bearer_token.map(Arc::new);
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let be = Arc::clone(&backend);
        let tok = auth.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req| {
                let be = Arc::clone(&be);
                let tok = tok.clone();
                async move { handle_local_http(be, tok.as_deref().map(String::as_str), req).await }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(DIRECT_HTTP_HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

async fn handle_local_http(
    backend: Arc<dyn InferenceBackend>,
    bearer_token: Option<&str>,
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<
    hyper::Response<http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>>,
    std::convert::Infallible,
> {
    if let Some(expected) = bearer_token {
        if !constant_time_bearer_ok(req.headers(), expected) {
            return Ok(box_json(401, br#"{"error":"unauthorized"}"#));
        }
    }
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if method == http::Method::GET && path == "/health" {
        let payload = serde_json::json!({
            "ok": true,
            "version": backend.version(),
            "models": backend.capacities(),
        });
        return Ok(box_json(200, payload.to_string().as_bytes()));
    }
    if method != http::Method::POST {
        return Ok(box_json(405, br#"{"error":"method not allowed"}"#));
    }
    let body = match tokio::time::timeout(
        DIRECT_HTTP_BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_DIRECT_HTTP_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(err)) => {
            if err
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                return Ok(box_json(413, br#"{"error":"body too large"}"#));
            }
            return Ok(box_json(400, br#"{"error":"invalid body"}"#));
        }
        Err(_) => {
            return Ok(box_json(408, br#"{"error":"request body timeout"}"#));
        }
    };
    let resp = match backend.handle_request(&path, body).await {
        Ok(r) => r,
        Err(e) => {
            let payload = serde_json::json!({"error":{"message":e.to_string(),"type":"api_error"}});
            return Ok(box_json(500, payload.to_string().as_bytes()));
        }
    };
    let status = resp.status;
    let ct = resp.content_type;
    match resp.body {
        BackendBody::Full { bytes, .. } => Ok(hyper::Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, ct)
            .body(Full::new(bytes).boxed())
            .unwrap()),
        BackendBody::Stream { rx, .. } => {
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|chunk| {
                    (
                        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                        rx,
                    )
                })
            });
            Ok(hyper::Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, ct)
                .body(http_body_util::StreamBody::new(stream).boxed())
                .unwrap())
        }
    }
}
