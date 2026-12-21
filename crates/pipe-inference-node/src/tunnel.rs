//! Reverse QUIC tunnel client (`ALPN = b"pipe-inference-tunnel/2"`) with
//! hybrid post-quantum key exchange (`X25519MLKEM768`) and RFC 7250 raw
//! Ed25519 public keys pinned strictly to the `Authority`'s gateway list.

use crate::backend::{BackendBody, InferenceBackend};
use crate::crypto::{self, NodeIdentity, VerifiedGatewayRequest};
use crate::journal::{ReceiptJournal, ReplayGuard};
use crate::wire;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Notify;

const IDLE_TIMEOUT_MS: u32 = 30_000;
const KEEP_ALIVE_SECS: u64 = 10;
const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_TOTAL_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONCURRENT_TUNNEL_STREAMS: usize = 128;

#[derive(Debug)]
struct PinnedGatewayVerifier {
    gateway_pubkey: [u8; 32],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedGatewayVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "gateway must present a single raw Ed25519 public key".into(),
            ));
        }
        match wire::tunnel_spki_pubkey(end_entity) {
            Some(key) if key == self.gateway_pubkey => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::General(
                "gateway key does not match pinned authority".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub fn build_client_config(
    identity: &NodeIdentity,
    gateway_pubkey: [u8; 32],
) -> Result<quinn::ClientConfig> {
    let provider = crypto::quic_crypto_provider();
    let certified = identity.certified_key(&provider)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("rustls TLS 1.3 config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedGatewayVerifier {
            gateway_pubkey,
            algorithms: provider.signature_verification_algorithms,
        }))
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(certified),
        ));
    tls.alpn_protocols = vec![wire::TUNNEL_ALPN.to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::with_initial(
        Arc::new(tls),
        crypto::quic_initial_suite(),
    )
    .map_err(|e| anyhow!("quinn crypto config: {e}"))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .keep_alive_interval(Some(Duration::from_secs(KEEP_ALIVE_SECS)))
        .max_idle_timeout(Some(quinn::VarInt::from_u32(IDLE_TIMEOUT_MS).into()))
        .max_concurrent_bidi_streams(256u32.into())
        .max_concurrent_uni_streams(0u32.into());
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// Shared live tunnel context used by both the QUIC tunnel worker and the optional direct HTTP listener.
pub struct DispatchContext {
    pub identity: NodeIdentity,
    pub backend: Arc<dyn InferenceBackend>,
    pub journal: Arc<ReceiptJournal>,
    pub replay: Arc<ReplayGuard>,
    pub gateways: Arc<RwLock<Vec<wire::GatewayInfo>>>,
    pub receipt_notify: Arc<Notify>,
}

/// Maintains one persistent QUIC reverse tunnel per authorized gateway with a tunnel address.
pub struct TunnelManager {
    ctx: Arc<DispatchContext>,
    overrides: HashMap<String, String>,
    active: tokio::sync::Mutex<HashMap<String, (String, tokio::task::JoinHandle<()>)>>,
}

impl TunnelManager {
    pub fn new(ctx: Arc<DispatchContext>, overrides: HashMap<String, String>) -> Self {
        Self {
            ctx,
            overrides,
            active: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub async fn sync(&self, gateways: &[wire::GatewayInfo]) {
        let mut desired: HashMap<String, wire::GatewayInfo> = HashMap::new();
        for g in gateways {
            if let Some(addr) = self
                .overrides
                .get(&g.pubkey)
                .cloned()
                .or_else(|| g.tunnel_addr.clone())
            {
                let mut cloned = g.clone();
                cloned.tunnel_addr = Some(addr);
                desired.insert(g.pubkey.clone(), cloned);
            }
        }
        let mut active = self.active.lock().await;
        active.retain(|pubkey, (addr, handle)| {
            let keep =
                desired.get(pubkey).and_then(|g| g.tunnel_addr.as_deref()) == Some(addr.as_str());
            if !keep {
                handle.abort();
            }
            keep
        });
        for (pubkey, gw) in desired {
            let addr = gw.tunnel_addr.clone().unwrap();
            if active.contains_key(&pubkey) {
                continue;
            }
            let ctx = Arc::clone(&self.ctx);
            let addr_clone = addr.clone();
            let handle = tokio::spawn(run_tunnel_loop(ctx, gw, addr_clone));
            active.insert(pubkey, (addr, handle));
        }
    }

    pub async fn shutdown(&self) {
        let mut active = self.active.lock().await;
        for (_, (_, handle)) in active.drain() {
            handle.abort();
        }
    }
}

async fn resolve_socket_addr(addr: &str) -> Result<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let resolved = tokio::net::lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| anyhow!("tunnel address {addr:?} resolved to no addresses"))?;
    Ok(resolved)
}

async fn run_tunnel_loop(ctx: Arc<DispatchContext>, gw: wire::GatewayInfo, addr: String) {
    let Some(raw_pk) = wire::hex_decode(&gw.pubkey) else {
        return;
    };
    let Ok(pk_bytes) = <[u8; 32]>::try_from(raw_pk.as_slice()) else {
        return;
    };
    let Ok(client_cfg) = build_client_config(&ctx.identity, pk_bytes) else {
        return;
    };
    let mut backoff = Duration::from_millis(250);
    loop {
        let server_addr = match resolve_socket_addr(&addr).await {
            Ok(a) => a,
            Err(_) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(15));
                continue;
            }
        };
        let bind_addr: SocketAddr = if server_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let Ok(mut endpoint) = quinn::Endpoint::client(bind_addr) else {
            tokio::time::sleep(backoff).await;
            continue;
        };
        endpoint.set_default_client_config(client_cfg.clone());
        let server_name = addr
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(['[', ']']))
            .filter(|h| !h.is_empty())
            .unwrap_or("localhost");
        let connecting = match endpoint.connect(server_addr, server_name) {
            Ok(c) => c,
            Err(_) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(15));
                continue;
            }
        };
        let conn = match tokio::time::timeout(Duration::from_secs(15), connecting).await {
            Ok(Ok(c)) => c,
            _ => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(15));
                continue;
            }
        };
        let connected_at = tokio::time::Instant::now();
        serve_connection(Arc::clone(&ctx), conn).await;
        if connected_at.elapsed() >= Duration::from_secs(5) {
            backoff = Duration::from_millis(250);
            tokio::time::sleep(backoff).await;
        } else {
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

/// Accept bidirectional HTTP/1.1 request streams on an established QUIC tunnel connection.
pub async fn serve_connection(ctx: Arc<DispatchContext>, conn: quinn::Connection) {
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TUNNEL_STREAMS));
    loop {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_tunnel_stream(ctx, send, recv).await;
        });
    }
}

async fn handle_tunnel_stream(
    ctx: Arc<DispatchContext>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let total_deadline = tokio::time::Instant::now() + STREAM_TOTAL_READ_TIMEOUT;
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEAD_BYTES {
            let _ = write_simple_response(
                &mut send,
                431,
                "application/json",
                br#"{"error":"headers too large"}"#,
            )
            .await;
            return Ok(());
        }
        let step_deadline = total_deadline.min(tokio::time::Instant::now() + STREAM_READ_TIMEOUT);
        match tokio::time::timeout_at(step_deadline, recv.read_chunk(16 * 1024, true)).await {
            Ok(Ok(Some(chunk))) => buf.extend_from_slice(&chunk.bytes),
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = write_simple_response(
                    &mut send,
                    408,
                    "application/json",
                    br#"{"error":"request header timeout"}"#,
                )
                .await;
                return Ok(());
            }
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| anyhow!("non-UTF-8 HTTP head"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_length: usize = match headers.get("content-length") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                let _ = write_simple_response(
                    &mut send,
                    400,
                    "application/json",
                    br#"{"error":"invalid content-length"}"#,
                )
                .await;
                return Ok(());
            }
        },
        None => 0,
    };
    if content_length > MAX_REQUEST_BYTES {
        let _ = write_simple_response(
            &mut send,
            413,
            "application/json",
            br#"{"error":"body too large"}"#,
        )
        .await;
        return Ok(());
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let step_deadline = total_deadline.min(tokio::time::Instant::now() + STREAM_READ_TIMEOUT);
        match tokio::time::timeout_at(step_deadline, recv.read_chunk(64 * 1024, true)).await {
            Ok(Ok(Some(chunk))) => body.extend_from_slice(&chunk.bytes),
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = write_simple_response(
                    &mut send,
                    408,
                    "application/json",
                    br#"{"error":"request body timeout"}"#,
                )
                .await;
                return Ok(());
            }
        }
    }
    if body.len() < content_length {
        let _ = write_simple_response(
            &mut send,
            400,
            "application/json",
            br#"{"error":"truncated request body"}"#,
        )
        .await;
        return Ok(());
    }
    body.truncate(content_length);
    let body_bytes = Bytes::from(body);

    let gateways = ctx
        .gateways
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let now = crypto::now_unix();
    let verified = match crypto::verify_gateway_request(
        method,
        path,
        &ctx.identity.pubkey_hex,
        &gateways,
        |name| headers.get(&name.to_ascii_lowercase()).map(String::as_str),
        &body_bytes,
        now,
    ) {
        Ok(v) => v,
        Err(e) => {
            let err = serde_json::json!({"error":{"message":e.to_string(),"type":"authentication_error"}});
            let _ = write_simple_response(
                &mut send,
                401,
                "application/json",
                err.to_string().as_bytes(),
            )
            .await;
            return Ok(());
        }
    };
    if !ctx
        .replay
        .check_and_record(&verified.request_id, verified.expires, now)
    {
        let _ = write_simple_response(
            &mut send,
            409,
            "application/json",
            br#"{"error":{"message":"replayed request id","type":"conflict"}}"#,
        )
        .await;
        return Ok(());
    }

    let model = serde_json::from_slice::<serde_json::Value>(&body_bytes)
        .ok()
        .and_then(|v| v["model"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let started_at = now;
    let resp = ctx.backend.handle_request(path, body_bytes).await?;
    let status = resp.status;
    let content_type = resp.content_type;

    let usage = match resp.body {
        BackendBody::Full { bytes, usage } => {
            write_simple_response(&mut send, status, &content_type, &bytes).await?;
            usage
        }
        BackendBody::Stream { mut rx, usage } => {
            // Stream raw bytes with `Connection: close` (matches lattice-api tunnel expectations).
            let head = format!(
                "HTTP/1.1 {status} {}\r\ncontent-type: {content_type}\r\nconnection: close\r\n\r\n",
                reason_phrase(status)
            );
            send.write_all(head.as_bytes()).await?;
            while let Some(chunk) = rx.recv().await {
                if send.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = send.finish();
            usage.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    };

    record_receipt(&ctx, &verified, &model, status, started_at, usage);
    Ok(())
}

pub fn record_receipt(
    ctx: &DispatchContext,
    verified: &VerifiedGatewayRequest,
    model: &str,
    status: u16,
    started_at: u64,
    usage: crate::backend::ObservedUsage,
) {
    if !usage.observed || model.is_empty() || !(200..300).contains(&status) {
        return;
    }
    let finished_at = crypto::now_unix().max(started_at);
    let receipt = wire::Receipt {
        request_id: verified.request_id.clone(),
        gateway: verified.gateway_pubkey.clone(),
        node: ctx.identity.pubkey_hex.clone(),
        model: model.to_owned(),
        prompt_tokens: usage.prompt_tokens.min(wire::MAX_TOKENS),
        cached_tokens: usage
            .cached_tokens
            .min(usage.prompt_tokens)
            .min(wire::MAX_TOKENS),
        completion_tokens: usage.completion_tokens.min(wire::MAX_TOKENS),
        finish_reason: if usage.finish_reason.is_empty() {
            "stop".into()
        } else {
            usage.finish_reason.chars().take(64).collect()
        },
        status,
        started_at,
        finished_at,
    };
    if let Ok(signed) = ctx.identity.sign_receipt(receipt) {
        let _ = ctx.journal.push(signed);
        ctx.receipt_notify.notify_one();
    }
}

async fn write_simple_response(
    send: &mut quinn::SendStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        reason_phrase(status),
        body.len()
    );
    send.write_all(head.as_bytes()).await?;
    send.write_all(body).await?;
    let _ = send.finish();
    Ok(())
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Response",
    }
}
