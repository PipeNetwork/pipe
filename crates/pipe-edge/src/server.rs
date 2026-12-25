//! Dual HTTP/1.1 + HTTP/2 (`h2c`) Pipe Edge CDN Server embedded in `pipe bt seed`.
//!
//! Serves:
//! - `GET /_pipe/edge/health?nonce=<nonce>` (Ed25519-signed Tier-1 liveness + RTT probe)
//! - `GET/HEAD /edge/api/{*path}` (public REST API singleflight cache)
//! - `POST /edge/solana-rpc` (Solana JSON-RPC finalized + short-TTL coalesced cache; writes bypass)
//! - `POST /{package.Service}/{Method}` (`content-type: application/grpc*`): unary gRPC cache
//!   and 1-to-N server-streaming gRPC fan-out over HTTP/2 (`h2c`).

use crate::cache::{
    CachedResponse, DiskInflightSlot, DiskReadOutcome, EdgeCache, EdgeCacheStats, InFlightError,
    SingleflightSlotWith,
};
use crate::envelope::{
    canonicalize_rest_query, classify_and_key_solana_rpc, find_top_level_json_id_value_span,
    grpc_stream_feed_key, grpc_unary_cache_key, rest_cache_key, rewrite_jsonrpc_id,
    rewrite_jsonrpc_id_slices_with_span, sign_health_challenge, sign_health_challenge_pq,
    sign_node_origin_request, sign_node_origin_request_pq, EdgeEnvelope, SolanaRpcClassification,
    HDR_EDGE_CACHE, HDR_EDGE_RAW, HDR_NODE_PQ_PUBKEY, HDR_NODE_PQ_SIG, HDR_NODE_PUBKEY,
    HDR_NODE_SIG, HDR_NODE_TS,
};
use crate::error::{EdgeError, Result};
use crate::gateway_auth::{
    GatewayCredential, GatewayRequestAuth, GATEWAY_HELLO_PATH, HDR_EDGE_OVERLOAD, HDR_GATEWAY_AUTH,
    HDR_GATEWAY_AUTH_STATUS, MAX_GATEWAY_CREDENTIAL_BYTES,
};
use crate::grpc_fanout::{
    grpc_ok_trailers, grpc_status_trailers, headers_have_only_identity_grpc_encoding,
    GrpcFanoutHub, GrpcFanoutStats, GrpcFeedEvent, SubscriberLimits,
};
use crate::policy::{
    explicit_pq_edge_pins_configured, fetch_verified_policy_with_pq, path_matches_prefix,
    require_pq_edge, trusted_pq_edge_witness_sha256, validate_origin_url, EdgeOriginRoute,
    EdgeRouteKind, MethodCacheRule, SignedEdgePolicy, DEFAULT_MAX_CACHE_FRACTION_PCT,
};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use pipe_bittorrent::catalog::CatalogClient;
use pipe_bittorrent::manifest::TrustedWitnessKeySet;
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_bittorrent::webseed::{LoopbackOrPublicDnsResolver, PublicDnsResolver};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io::IoSlice;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};

const MAX_EDGE_CONNS: usize = 256;
/// Maximum concurrent data-plane TCP connections anonymous (non-gateway) peers may hold so
/// direct floods always leave connection capacity for authenticated Pipe gateways.
const MAX_EDGE_CONNS_ANONYMOUS: usize = 192;
const MAX_EDGE_HEALTH_OVERFLOW_CONNS: usize = 16;
const MAX_EDGE_HEALTH_CONNS_PER_IP: usize = 2;
const MAX_EDGE_CONNS_PER_IP: usize = 16;
const MAX_EDGE_H2_CONCURRENT_STREAMS: u32 = 64;
const MAX_SUBSCRIBER_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
const MAX_RPM_PER_IP: usize = 600;
const MAX_MISS_RPM_PER_IP: usize = 60;
const MAX_HEALTH_RPM_PER_IP: usize = 60;
const MAX_RPM_BUCKETS: usize = 8192;
const EDGE_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const EDGE_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const EDGE_H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const EDGE_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(15);
const EDGE_MIN_WRITE_BYTES_PER_WINDOW: usize = 4096;
/// Sustained per-15s write floor (~8.5 KiB/s) enforced on large responses when not server-side
/// rate-limited so 64 KiB / 14s HTTP/2 tricklers disconnect promptly instead of pinning buffers
/// for 10–60 minutes.
const EDGE_LARGE_TRANSFER_MIN_BYTES_PER_WINDOW: usize = 128 * 1024;
const EDGE_RESPONSE_CHUNK_BYTES: usize = 64 * 1024;
const EDGE_RESPONSE_MIN_THROUGHPUT_BPS: u64 = 16 * 1024;
const EDGE_RESPONSE_MIN_DEADLINE: Duration = Duration::from_secs(30);
const EDGE_REQUEST_HANDLER_DEADLINE: Duration = Duration::from_secs(90);
const EDGE_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const EDGE_HEALTH_CONN_TIMEOUT: Duration = Duration::from_secs(3);
const EDGE_SINGLEFLIGHT_FILL_TIMEOUT: Duration = Duration::from_secs(25);
const EDGE_SINGLEFLIGHT_FOLLOWER_TIMEOUT: Duration = Duration::from_secs(26);
const MAX_CONCURRENT_ORIGIN_FILLS: usize = 128;
const MAX_CONCURRENT_ORIGIN_FILLS_PER_IP: usize = 4;
const MAX_CONCURRENT_ORIGIN_FILLS_PER_ROUTE: usize = MAX_CONCURRENT_ORIGIN_FILLS_PER_GATEWAY;
const MAX_CONCURRENT_ORIGIN_FILLS_PER_ROUTE_ANONYMOUS: usize = 32;
/// Origin fills anonymous (non-gateway) clients may hold in total, so a flood of direct clients
/// always leaves fill capacity for authenticated gateway traffic.
const MAX_CONCURRENT_ORIGIN_FILLS_ANONYMOUS: usize = 96;
// Budgets for an authenticated Pipe gateway (see `gateway_auth`). One gateway fronts every
// customer behind it, so it gets a multiple of what a single anonymous address may use.
const MAX_RPM_PER_GATEWAY: usize = 60_000;
const MAX_MISS_RPM_PER_GATEWAY: usize = 6_000;
const MAX_GATEWAY_HELLO_RPM_PER_IP: usize = 30;
const MAX_CONCURRENT_ORIGIN_FILLS_PER_GATEWAY: usize = 96;
const MAX_INFLIGHT_RESPONSE_BYTES_PER_GATEWAY: usize = 192 * 1024 * 1024;
const MAX_EDGE_CONNS_PER_GATEWAY_IP: usize = 128;
const MAX_GATEWAY_SESSIONS: usize = 16;
const MAX_GATEWAY_IPS: usize = 64;
const MAX_CONCURRENT_HEALTH_PQ_SIGNS: usize = 16;
const MAX_CONCURRENT_GATEWAY_HELLO_VERIFIES: usize = 16;
const MAX_CONCURRENT_RPC_CLASSIFIES: usize = 32;
const MAX_CONCURRENT_ENVELOPE_VERIFIES: usize = 16;
const MAX_INFLIGHT_REQUEST_BYTES_GLOBAL: usize = 64 * 1024 * 1024;
const MAX_INFLIGHT_REQUEST_BYTES_ANONYMOUS: usize = 32 * 1024 * 1024;
const MAX_INFLIGHT_REQUEST_BYTES_PER_IP: usize = 4 * 1024 * 1024;
const MAX_INFLIGHT_REQUEST_BYTES_PER_GATEWAY: usize = 32 * 1024 * 1024;
const MAX_INFLIGHT_HELLO_BYTES_GLOBAL: usize = 4 * 1024 * 1024;
const MAX_INFLIGHT_HELLO_BYTES_ANONYMOUS: usize = 2 * 1024 * 1024;
const MAX_INFLIGHT_HELLO_BYTES_PER_IP: usize = 128 * 1024;
const MAX_INFLIGHT_HELLO_BYTES_PER_GATEWAY: usize = 1024 * 1024;
const MAX_INFLIGHT_RESPONSE_BYTES_GLOBAL: usize = 256 * 1024 * 1024;
const MAX_INFLIGHT_RESPONSE_BYTES_ANONYMOUS: usize = 128 * 1024 * 1024;
const MAX_INFLIGHT_RESPONSE_BYTES_PER_IP: usize = 32 * 1024 * 1024;
const MAX_INFLIGHT_GRPC_STREAM_BYTES_GLOBAL: usize = 64 * 1024 * 1024;
const MAX_INFLIGHT_GRPC_STREAM_BYTES_ANONYMOUS: usize = 32 * 1024 * 1024;
const MAX_INFLIGHT_GRPC_STREAM_BYTES_PER_IP: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_GRPC_STREAM_BYTES_PER_GATEWAY: usize = 48 * 1024 * 1024;
const POLICY_WATERMARK_FILE: &str = "edge-policy-watermark.json";
const DEFAULT_RAM_CACHE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DISK_CACHE_CAP_BYTES: u64 = 50 * 1024 * 1024 * 1024;
const POLICY_POLL_INTERVAL: Duration = Duration::from_secs(120);
/// Upper bound on the safety margin kept before a cached envelope's expiry (see
/// [`cached_serve_margin_ms`]).
const MAX_CACHED_SERVE_MARGIN_MS: i64 = 150;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

/// How long before `expires_ms` a cached response stops being served: a quarter of the
/// envelope's lifetime, capped at [`MAX_CACHED_SERVE_MARGIN_MS`]. This absorbs network transit
/// plus modest clock skew between this node and whoever verifies the envelope next.
fn cached_serve_margin_ms(envelope: &EdgeEnvelope) -> i64 {
    (envelope
        .expires_ms
        .saturating_sub(envelope.issued_ms)
        .max(0)
        / 4)
    .min(MAX_CACHED_SERVE_MARGIN_MS)
}

fn full_body(bytes: Bytes) -> BoxBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

/// Error codes for rejections that mean "this node is protecting itself right now" (a rate or
/// concurrency limit), not "this node failed". They carry [`HDR_EDGE_OVERLOAD`] so a gateway
/// backs off briefly instead of scoring the response against the node.
fn is_local_overload_error(code: &str) -> bool {
    matches!(
        code,
        "edge_rate_limited"
            | "edge_origin_miss_rate_limited"
            | "edge_overloaded"
            | "edge_response_memory_saturated"
            | "edge_busy"
    )
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<BoxBody> {
    let overloaded = value
        .get("error")
        .and_then(|v| v.as_str())
        .is_some_and(is_local_overload_error);
    let body = Bytes::from(serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()));
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store");
    if overloaded {
        builder = builder.header(HDR_EDGE_OVERLOAD, "1");
    }
    builder.body(full_body(body)).unwrap()
}

/// Configuration for running `EdgeServer` inside `pipe bt seed` (or tests).
#[derive(Clone)]
pub struct EdgeServerOptions {
    pub bind_addr: SocketAddr,
    pub cache_dir: PathBuf,
    pub api_url: String,
    pub witness_keys: Vec<String>,
    pub node_key: Arc<SigningKey>,
    pub upload_limiter: Arc<RateLimiter>,
    /// Total node storage budget; edge disk cache automatically uses up to 20% (capped at 50 GiB)
    /// unless `disk_cache_override_bytes` is explicitly supplied.
    pub total_storage_budget_bytes: u64,
    pub disk_cache_override_bytes: Option<u64>,
    pub ram_cache_bytes: u64,
    /// Optional pre-loaded signed policy (useful in tests or instant startup).
    pub initial_policy: Option<SignedEdgePolicy>,
    /// Allow `http://127.0.0.1` / `http://[::1]` origins and policy URLs (tests / local dev).
    pub allow_loopback_origins: bool,
    /// Optional post-quantum TLS 1.3 (`X25519MLKEM768` + 256-bit ciphers) server configuration
    /// built via [`build_pq_tls_server_config`]. When `None`, serves cleartext HTTP/1.1 + `h2c`.
    pub tls_server_config: Option<Arc<rustls::ServerConfig>>,
    pub verbose: bool,
}

/// Returns true when cleartext `h2c`/HTTP must be refused on the Pipe Edge listener
/// (`PIPE_EDGE_REQUIRE_TLS=1`), forcing every connection onto PQ TLS 1.3 (`X25519MLKEM768`).
pub fn require_edge_tls() -> bool {
    matches!(
        std::env::var("PIPE_EDGE_REQUIRE_TLS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Optional TLS 1.3 Ed25519 mTLS client certificate verifier for Pipe Edge servers.
///
/// Sets `client_auth_mandatory() == false` so existing HTTPS/HTTP2 callers (`/_pipe/edge/health`,
/// regional gateways, REST/RPC readers) without client certificates continue working identically,
/// while `/pipe.edge.v1.StreamRouter/Subscribe` strictly verifies the negotiated Ed25519 client
/// leaf SPKI against the Witness-signed `StreamSessionGrant.client_pubkey`.
#[derive(Debug)]
struct OptionalEd25519ClientCertVerifier;

impl rustls::server::danger::ClientCertVerifier for OptionalEd25519ClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(end_entity.as_ref()).ok_or(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if vk.is_weak() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != rustls::SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        let pk_bytes = pipe_pq::tls::extract_ed25519_spki_pubkey(cert.as_ref()).ok_or(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if vk.is_weak() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let sig_arr: [u8; 64] = dss.signature().try_into().map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        })?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        })?;
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

/// Build a post-quantum hybrid (`X25519MLKEM768` preferred), 256-bit-only `rustls::ServerConfig`
/// advertising HTTP/2 (`h2`) and HTTP/1.1 ALPN for encrypted gateway-to-node edge links.
/// When `PIPE_TLS_REQUIRE_PQ=1` is set, strictly enforces TLS 1.3 + ML-KEM hybrid KEX only.
pub fn build_pq_tls_server_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>> {
    let builder = if pipe_pq::tls::strict_pq_tls_enabled() {
        rustls::ServerConfig::builder_with_provider(pipe_pq::tls::arc_strict_pq_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        rustls::ServerConfig::builder_with_provider(pipe_pq::tls::arc_provider())
            .with_safe_default_protocol_versions()
    };
    let mut cfg = builder
        .map_err(|e| EdgeError::Tls(format!("PQ TLS version config failed: {e}")))?
        .with_client_cert_verifier(Arc::new(OptionalEd25519ClientCertVerifier))
        .with_single_cert(certs, key)
        .map_err(|e| EdgeError::Tls(format!("PQ TLS server certificate invalid: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

/// Deterministically generate a zero-config, node-bound PQ TLS 1.3 (`X25519MLKEM768` + 256-bit
/// AEAD) `ServerConfig` whose X.509 leaf SubjectPublicKeyInfo carries the node's exact Ed25519
/// identity public key.
pub fn build_auto_node_pq_tls_server_config(
    node_key: &SigningKey,
) -> Result<Arc<rustls::ServerConfig>> {
    let (certs, key) = pipe_pq::tls::generate_node_self_signed_tls_cert(&node_key.to_bytes(), "")
        .map_err(|e| EdgeError::Tls(format!("auto PQ TLS node cert failed: {e}")))?;
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(pipe_pq::tls::arc_strict_pq_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| EdgeError::Tls(format!("auto PQ TLS version config failed: {e}")))?
            .with_client_cert_verifier(Arc::new(OptionalEd25519ClientCertVerifier))
            .with_single_cert(certs, key)
            .map_err(|e| EdgeError::Tls(format!("auto PQ TLS cert invalid: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct EdgeSniCertResolver {
    custom: Arc<rustls::sign::CertifiedKey>,
    node_identity: Arc<rustls::sign::CertifiedKey>,
}

impl rustls::server::ResolvesServerCert for EdgeSniCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // Named-host clients send an SNI hostname and receive the operator's custom CA-signed
        // certificate chain; raw-IP Lattice Tier-1 health probes and `edge-gateway` connections
        // omit SNI per RFC 6066 and pin the node's Ed25519 leaf SPKI (`node_pubkey`).
        if client_hello.server_name().is_some() {
            Some(Arc::clone(&self.custom))
        } else {
            Some(Arc::clone(&self.node_identity))
        }
    }
}

/// Build an SNI-aware post-quantum hybrid `rustls::ServerConfig` that serves `certs`/`key` for
/// clients presenting an SNI hostname and falls back to the deterministic node-identity Ed25519
/// certificate when clients connect by raw IP without SNI (Lattice Tier-1 probes and gateways).
pub fn build_pq_tls_server_config_with_node_fallback(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    node_key: &SigningKey,
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = if pipe_pq::tls::strict_pq_tls_enabled() {
        pipe_pq::tls::arc_strict_pq_provider()
    } else {
        pipe_pq::tls::arc_provider()
    };
    let custom = Arc::new(
        rustls::sign::CertifiedKey::from_der(certs, key, provider.as_ref())
            .map_err(|e| EdgeError::Tls(format!("PQ TLS server certificate invalid: {e}")))?,
    );
    let (node_certs, node_priv) =
        pipe_pq::tls::generate_node_self_signed_tls_cert(&node_key.to_bytes(), "")
            .map_err(|e| EdgeError::Tls(format!("auto PQ TLS node cert failed: {e}")))?;
    let node_identity = Arc::new(
        rustls::sign::CertifiedKey::from_der(node_certs, node_priv, provider.as_ref())
            .map_err(|e| EdgeError::Tls(format!("auto PQ TLS node cert invalid: {e}")))?,
    );
    let builder = if pipe_pq::tls::strict_pq_tls_enabled() {
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
    };
    let mut cfg = builder
        .map_err(|e| EdgeError::Tls(format!("PQ TLS version config failed: {e}")))?
        .with_client_cert_verifier(Arc::new(OptionalEd25519ClientCertVerifier))
        .with_cert_resolver(Arc::new(EdgeSniCertResolver {
            custom,
            node_identity,
        }));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

/// Load a PEM certificate chain and matching PEM private key from disk into an SNI-aware
/// post-quantum `rustls::ServerConfig` that also serves the node-bound Ed25519 leaf certificate
/// for raw-IP (non-SNI) Lattice gateway and Tier-1 probe connections.
pub fn load_pq_tls_server_config_with_node_fallback(
    cert_path: &Path,
    key_path: &Path,
    node_key: &SigningKey,
) -> Result<Arc<rustls::ServerConfig>> {
    let (certs, key) = read_pem_cert_and_key(cert_path, key_path)?;
    build_pq_tls_server_config_with_node_fallback(certs, key, node_key)
}

fn read_pem_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
)> {
    use rustls::pki_types::pem::PemObject;
    const MAX_CERT_PEM_BYTES: u64 = 1024 * 1024;
    const MAX_KEY_PEM_BYTES: u64 = 128 * 1024;

    let cert_meta = std::fs::metadata(cert_path).map_err(|e| {
        EdgeError::Tls(format!(
            "cannot stat PQ TLS certificate {}: {e}",
            cert_path.display()
        ))
    })?;
    if !cert_meta.is_file() || cert_meta.len() > MAX_CERT_PEM_BYTES {
        return Err(EdgeError::Tls(format!(
            "PQ TLS certificate {} must be a regular file <= {MAX_CERT_PEM_BYTES} bytes",
            cert_path.display()
        )));
    }
    let key_meta = std::fs::metadata(key_path).map_err(|e| {
        EdgeError::Tls(format!(
            "cannot stat PQ TLS private key {}: {e}",
            key_path.display()
        ))
    })?;
    if !key_meta.is_file() || key_meta.len() > MAX_KEY_PEM_BYTES {
        return Err(EdgeError::Tls(format!(
            "PQ TLS private key {} must be a regular file <= {MAX_KEY_PEM_BYTES} bytes",
            key_path.display()
        )));
    }

    let cert_bytes = std::fs::read(cert_path).map_err(|e| {
        EdgeError::Tls(format!(
            "failed reading PQ TLS certificate {}: {e}",
            cert_path.display()
        ))
    })?;
    let key_bytes = std::fs::read(key_path).map_err(|e| {
        EdgeError::Tls(format!(
            "failed reading PQ TLS private key {}: {e}",
            key_path.display()
        ))
    })?;

    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                EdgeError::Tls(format!(
                    "invalid PEM certificate chain {}: {e}",
                    cert_path.display()
                ))
            })?;
    if certs.is_empty() {
        return Err(EdgeError::Tls(format!(
            "PQ TLS certificate file {} contains no PEM certificates",
            cert_path.display()
        )));
    }
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
        EdgeError::Tls(format!(
            "invalid PEM private key {}: {e}",
            key_path.display()
        ))
    })?;
    Ok((certs, key))
}

/// Load a PEM certificate chain and matching PEM private key from disk and construct a
/// post-quantum hybrid (`X25519MLKEM768` preferred), 256-bit-only `rustls::ServerConfig`.
pub fn load_pq_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>> {
    let (certs, key) = read_pem_cert_and_key(cert_path, key_path)?;
    build_pq_tls_server_config(certs, key)
}

impl EdgeServerOptions {
    pub fn effective_disk_cache_bytes(&self) -> u64 {
        if let Some(explicit) = self.disk_cache_override_bytes {
            return explicit.min(self.total_storage_budget_bytes);
        }
        ((self.total_storage_budget_bytes as u128 * u128::from(DEFAULT_MAX_CACHE_FRACTION_PCT))
            / 100)
            .min(MAX_DISK_CACHE_CAP_BYTES as u128) as u64
    }

    pub fn effective_ram_cache_bytes(&self) -> u64 {
        if self.ram_cache_bytes == 0 {
            DEFAULT_RAM_CACHE_BYTES
        } else {
            self.ram_cache_bytes
        }
    }
}

/// Live status snapshot exposed in `pipe bt status --output json` and health checks.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EdgeServerStatus {
    pub running: bool,
    pub listen_addr: String,
    pub edge_port: u16,
    pub tls_enabled: bool,
    #[serde(default)]
    pub tls_required: bool,
    pub policy_loaded: bool,
    pub policy_version: Option<u64>,
    pub rollout_mode: Option<String>,
    pub routes_count: usize,
    pub cache: EdgeCacheStats,
    pub grpc: GrpcFanoutStats,
    #[serde(default)]
    pub sbpf_v1: bool,
}

struct EdgeIpConnGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: Option<IpAddr>,
}

impl EdgeIpConnGuard {
    fn try_acquire(
        counts: &Arc<Mutex<HashMap<IpAddr, usize>>>,
        raw_ip: IpAddr,
        max_per_ip: usize,
    ) -> Option<Self> {
        if raw_ip.is_loopback() {
            return Some(Self {
                counts: counts.clone(),
                ip: None,
            });
        }
        let ip = IpRateLimiter::normalize(raw_ip);
        let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
        let cnt = map.entry(ip).or_insert(0);
        if *cnt >= max_per_ip {
            return None;
        }
        *cnt += 1;
        Some(Self {
            counts: counts.clone(),
            ip: Some(ip),
        })
    }

    fn current_count(&self) -> usize {
        let Some(ip) = self.ip else {
            return 0;
        };
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }
}

impl Drop for EdgeIpConnGuard {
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

/// Who a request's budgets are charged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ClientKey {
    /// Anonymous client, keyed by address (normalized before use; loopback is exempt).
    Ip(IpAddr),
    /// Authenticated Pipe gateway, keyed by the first bytes of its session public key.
    Gateway([u8; 8]),
}

impl From<IpAddr> for ClientKey {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}

impl ClientKey {
    fn is_gateway(self) -> bool {
        matches!(self, Self::Gateway(_))
    }

    /// Loopback callers are local tooling and tests, never subject to per-client limits.
    fn is_exempt(self) -> bool {
        matches!(self, Self::Ip(ip) if ip.is_loopback())
    }

    fn normalized(self) -> Self {
        match self {
            Self::Ip(ip) => Self::Ip(IpRateLimiter::normalize(ip)),
            gateway => gateway,
        }
    }

    /// Pick the anonymous or the gateway value of a limit.
    fn limit(self, anonymous: usize, gateway: usize) -> usize {
        if self.is_gateway() {
            gateway
        } else {
            anonymous
        }
    }
}

struct IpRateBucket {
    last_seen: Instant,
    allowed_hits: VecDeque<Instant>,
}

struct IpRateLimiter {
    buckets: Mutex<HashMap<ClientKey, IpRateBucket>>,
    miss_buckets: Mutex<HashMap<ClientKey, IpRateBucket>>,
    health_buckets: Mutex<HashMap<ClientKey, IpRateBucket>>,
    hello_buckets: Mutex<HashMap<ClientKey, IpRateBucket>>,
}

impl IpRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            miss_buckets: Mutex::new(HashMap::new()),
            health_buckets: Mutex::new(HashMap::new()),
            hello_buckets: Mutex::new(HashMap::new()),
        }
    }

    fn normalize(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    IpAddr::V4(v4)
                } else if v6.is_loopback() {
                    IpAddr::V6(v6)
                } else {
                    let s = v6.segments();
                    IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
                }
            }
            v4 => v4,
        }
    }

    fn allow_in(
        buckets: &Mutex<HashMap<ClientKey, IpRateBucket>>,
        who: ClientKey,
        max_rpm: usize,
    ) -> bool {
        if who.is_exempt() {
            return true;
        }
        let ip = who.normalized();
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut map = buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_RPM_BUCKETS && !map.contains_key(&ip) {
            map.retain(|_, b| {
                while let Some(&front) = b.allowed_hits.front() {
                    if now.saturating_duration_since(front) >= window {
                        b.allowed_hits.pop_front();
                    } else {
                        break;
                    }
                }
                !b.allowed_hits.is_empty() || now.saturating_duration_since(b.last_seen) < window
            });
            if map.len() >= MAX_RPM_BUCKETS {
                // Batch-evict the oldest ~10% least-recently-seen IP buckets so saturated botnet
                // floods do not trigger O(8192) scans on every request and throttled spammers
                // (whose `last_seen` keeps advancing) are not preferentially evicted and reset.
                let evict_n = (MAX_RPM_BUCKETS / 10).max(1);
                let mut by_age: Vec<(Instant, ClientKey)> =
                    map.iter().map(|(&k, b)| (b.last_seen, k)).collect();
                let nth = evict_n.min(by_age.len().saturating_sub(1));
                by_age.select_nth_unstable_by_key(nth, |(ts, _)| *ts);
                for (_, k) in by_age.into_iter().take(evict_n) {
                    map.remove(&k);
                }
            }
        }
        let bucket = map.entry(ip).or_insert_with(|| IpRateBucket {
            last_seen: now,
            allowed_hits: VecDeque::new(),
        });
        bucket.last_seen = now;
        while let Some(&front) = bucket.allowed_hits.front() {
            if now.saturating_duration_since(front) >= window {
                bucket.allowed_hits.pop_front();
            } else {
                break;
            }
        }
        if bucket.allowed_hits.len() >= max_rpm {
            return false;
        }
        bucket.allowed_hits.push_back(now);
        true
    }

    fn allow(&self, who: impl Into<ClientKey>) -> bool {
        let who = who.into();
        Self::allow_in(
            &self.buckets,
            who,
            who.limit(MAX_RPM_PER_IP, MAX_RPM_PER_GATEWAY),
        )
    }

    /// Separate tighter per-IP budget for origin-fill cache misses so cache-busting floods cannot
    /// thrash an honest permissionless node's LRU cache or exhaust its origin quota while cache
    /// hits continue serving at full speed.
    fn allow_miss(&self, who: impl Into<ClientKey>) -> bool {
        let who = who.into();
        Self::allow_in(
            &self.miss_buckets,
            who,
            who.limit(MAX_MISS_RPM_PER_IP, MAX_MISS_RPM_PER_GATEWAY),
        )
    }

    /// Isolated per-IP budget for `/_pipe/edge/health` probes so traffic floods on public data
    /// routes never interfere with Lattice Tier-1 health verification.
    fn allow_health(&self, raw_ip: IpAddr) -> bool {
        Self::allow_in(&self.health_buckets, raw_ip.into(), MAX_HEALTH_RPM_PER_IP)
    }

    /// Isolated per-IP budget for `POST /_pipe/edge/gateway/hello` so in-flight gateway requests
    /// or co-located anonymous cache misses can never self-lockout gateway re-authentication.
    fn allow_hello(&self, raw_ip: IpAddr) -> bool {
        Self::allow_in(
            &self.hello_buckets,
            raw_ip.into(),
            MAX_GATEWAY_HELLO_RPM_PER_IP,
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct PolicyWatermark {
    policy_version: u64,
    issued_at_unix: i64,
}

fn load_policy_watermark(cache_dir: &Path) -> Option<PolicyWatermark> {
    let path = cache_dir.join(POLICY_WATERMARK_FILE);
    let md = std::fs::symlink_metadata(&path).ok()?;
    if md.file_type().is_symlink() || !md.is_file() || md.len() > 4096 {
        return None;
    }
    let raw = std::fs::read(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn save_policy_watermark(cache_dir: &Path, wm: PolicyWatermark) {
    let path = cache_dir.join(POLICY_WATERMARK_FILE);
    if let Ok(bytes) = serde_json::to_vec(&wm) {
        let _ = pipe_bittorrent::config::write_private_file(&path, &bytes);
    }
}

/// Rewind wrapper that replays up to 2 already-read protocol-detection bytes before reading from
/// the underlying TCP stream (eliminating zero-byte `peek` fallthrough).
struct PrefixedTcpStream {
    prefix: [u8; 2],
    pos: usize,
    len: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.len {
            let avail = &self.prefix[self.pos..self.len];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug)]
struct StreamDeadlines {
    total: Option<tokio::time::Instant>,
    progress: Option<tokio::time::Instant>,
    rate_limited: bool,
    unread_frames: usize,
    in_flight_chunk: bool,
}

/// Shared per-connection stream/request watchdog state connecting `ActiveRequestGuard` and
/// `GuardedResponseBody` directly to `GuardedEdgeIo::poll_read`.
///
/// Tracks active stream membership in `deadlines` so asynchronous producers (e.g. `GrpcStream`)
/// can NEVER re-insert a leaked deadline after `ActiveRequestGuard::drop` removes the stream.
/// Also tracks per-stream progress deadlines and active server-side rate-limit waiters so
/// `SETTINGS_INITIAL_WINDOW_SIZE = 0` stalls are terminated within 15s even when another stream on
/// the same H2 connection writes health responses, while honest throttled clients are never killed.
#[derive(Default)]
struct ConnStreamTracker {
    active_requests: AtomicUsize,
    active_large_transfers: AtomicUsize,
    rate_limit_waiters: AtomicUsize,
    throughput_epoch: AtomicU64,
    request_seq: AtomicU64,
    next_stream_id: AtomicU64,
    deadlines: Mutex<BTreeMap<u64, StreamDeadlines>>,
    read_waker: Mutex<Option<Waker>>,
}

impl ConnStreamTracker {
    fn register_read_waker(&self, waker: &Waker) {
        let mut slot = self.read_waker.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_none_or(|old| !old.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }

    fn wake_reader(&self) {
        if let Some(w) = self
            .read_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            w.wake_by_ref();
        }
    }

    fn register_stream(&self, stream_id: u64, initial_deadline: tokio::time::Instant) {
        self.deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                stream_id,
                StreamDeadlines {
                    total: Some(initial_deadline),
                    progress: None,
                    rate_limited: false,
                    unread_frames: 0,
                    in_flight_chunk: false,
                },
            );
        self.wake_reader();
    }

    fn set_deadline(&self, stream_id: u64, deadline: tokio::time::Instant) {
        let updated = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.total = Some(deadline);
                true
            } else {
                false
            }
        };
        if updated {
            self.wake_reader();
        }
    }

    fn set_clean_drain_deadlines(
        &self,
        stream_id: u64,
        total_deadline: tokio::time::Instant,
        progress_deadline: tokio::time::Instant,
    ) {
        let updated = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.total = Some(total_deadline);
                if slot.progress.is_none() {
                    slot.progress = Some(progress_deadline);
                }
                true
            } else {
                false
            }
        };
        if updated {
            self.wake_reader();
        }
    }

    fn set_progress_deadline(&self, stream_id: u64, deadline: tokio::time::Instant) {
        let updated = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.progress = Some(deadline);
                true
            } else {
                false
            }
        };
        if updated {
            self.wake_reader();
        }
    }

    fn on_grpc_frame_queued(&self, stream_id: u64, progress_deadline: tokio::time::Instant) {
        let wake = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.unread_frames = slot.unread_frames.saturating_add(1);
                if slot.unread_frames == 1 && !slot.in_flight_chunk {
                    slot.progress = Some(progress_deadline);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if wake {
            self.wake_reader();
        }
    }

    fn on_grpc_frame_queue_aborted(&self, stream_id: u64) {
        let wake = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.unread_frames = slot.unread_frames.saturating_sub(1);
                if slot.unread_frames == 0 && !slot.in_flight_chunk {
                    slot.progress.take().is_some()
                } else {
                    false
                }
            } else {
                false
            }
        };
        if wake {
            self.wake_reader();
        }
    }

    fn on_grpc_frame_dequeued(&self, stream_id: u64, progress_deadline: tokio::time::Instant) {
        let wake = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.unread_frames = slot.unread_frames.saturating_sub(1);
                slot.in_flight_chunk = true;
                slot.progress = Some(progress_deadline);
                true
            } else {
                false
            }
        };
        if wake {
            self.wake_reader();
        }
    }

    fn on_grpc_chunk_drained(
        &self,
        stream_id: u64,
        has_more_in_frame: bool,
        progress_deadline: tokio::time::Instant,
    ) {
        let wake = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                if has_more_in_frame {
                    slot.in_flight_chunk = true;
                    slot.progress = Some(progress_deadline);
                    true
                } else {
                    slot.in_flight_chunk = false;
                    if slot.unread_frames == 0 {
                        slot.progress.take().is_some()
                    } else {
                        slot.progress = Some(progress_deadline);
                        true
                    }
                }
            } else {
                false
            }
        };
        if wake {
            self.wake_reader();
        }
    }

    fn set_rate_limited(&self, stream_id: u64, limited: bool) {
        let changed = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                if slot.rate_limited != limited {
                    slot.rate_limited = limited;
                    if limited {
                        let prev = self.rate_limit_waiters.fetch_add(1, Ordering::AcqRel);
                        if prev == 0 {
                            self.throughput_epoch.fetch_add(1, Ordering::Release);
                        }
                    } else {
                        let prev = self.rate_limit_waiters.fetch_sub(1, Ordering::AcqRel);
                        if prev == 1 {
                            self.throughput_epoch.fetch_add(1, Ordering::Release);
                        }
                        if slot.progress.is_some() {
                            slot.progress =
                                Some(tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT);
                        }
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if changed {
            self.wake_reader();
        }
    }

    fn clear_deadline(&self, stream_id: u64) {
        let changed = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&stream_id) {
                slot.total.take().is_some() || slot.progress.take().is_some()
            } else {
                false
            }
        };
        if changed {
            self.wake_reader();
        }
    }

    fn remove_stream(&self, stream_id: u64) {
        let removed = {
            let mut map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&stream_id)
        };
        if let Some(slot) = removed {
            if slot.rate_limited {
                let prev = self.rate_limit_waiters.fetch_sub(1, Ordering::AcqRel);
                if prev == 1 {
                    self.throughput_epoch.fetch_add(1, Ordering::Release);
                }
            }
            self.wake_reader();
        }
    }

    fn earliest_deadline(&self) -> Option<tokio::time::Instant> {
        let map = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
        let mut earliest: Option<tokio::time::Instant> = None;
        for slot in map.values() {
            if let Some(t) = slot.total {
                earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
            }
            if !slot.rate_limited {
                if let Some(p) = slot.progress {
                    earliest = Some(earliest.map_or(p, |cur| cur.min(p)));
                }
            }
        }
        earliest
    }
}

/// Connection-level I/O guard enforcing:
/// 1. `EDGE_WRITE_STALL_TIMEOUT` on stalled TCP/TLS writes, vectored writes, flushes, and
///    `poll_shutdown` (plus a `>= 4 KiB / 15s` write floor across large active responses so HTTP/2
///    `SETTINGS_INITIAL_WINDOW_SIZE = 1` + 1-byte/14s `WINDOW_UPDATE` trickles are terminated).
/// 2. External per-stream transfer deadlines registered in [`ConnStreamTracker`], polled directly
///    from `poll_read` so HTTP/2 `SETTINGS_INITIAL_WINDOW_SIZE = 0` clients cannot pin connection
///    slots or response buffers indefinitely even when Hyper never polls `Body::poll_frame`.
/// 3. True request-activity idle timeout (`EDGE_HEADER_READ_TIMEOUT` before the first request,
///    `EDGE_CONN_IDLE_TIMEOUT` between requests) driven strictly by actual HTTP requests entering
///    `service_fn` rather than raw H2 control frames.
struct GuardedEdgeIo<S> {
    inner: S,
    tracker: Arc<ConnStreamTracker>,
    last_seen_seq: u64,
    last_throughput_epoch: u64,
    write_stall_timeout: Duration,
    /// Strictly for `Poll::Pending` on `poll_write`/`poll_write_vectored`/`poll_flush`/`poll_shutdown`.
    write_stall_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Connection-level minimum write floor whenever socket writes hit backpressure (`Poll::Pending`)
    /// and are not server-side rate-limited, catching slow HTTP/1.1 trickles even after Hyper has
    /// drained a response into its write buffer and dropped `GuardedResponseBody`.
    backpressure_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    backpressure_bytes: usize,
    /// Strictly for the per-window write floor when `active_large_transfers > 0 && rate_limit_waiters == 0`.
    throughput_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    write_window_bytes: usize,
    min_throughput_window_bytes: usize,
    idle_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    stream_deadline_timer: Option<(tokio::time::Instant, Pin<Box<tokio::time::Sleep>>)>,
}

fn min_window_bytes_for_rate(upload_rate_bps: u64) -> usize {
    if upload_rate_bps > 0 {
        let scaled = (upload_rate_bps / 4)
            .saturating_mul(EDGE_WRITE_STALL_TIMEOUT.as_secs())
            .clamp(
                EDGE_MIN_WRITE_BYTES_PER_WINDOW as u64,
                EDGE_LARGE_TRANSFER_MIN_BYTES_PER_WINDOW as u64,
            );
        scaled as usize
    } else {
        EDGE_LARGE_TRANSFER_MIN_BYTES_PER_WINDOW
    }
}

impl<S> GuardedEdgeIo<S> {
    fn new_with_rate(inner: S, tracker: Arc<ConnStreamTracker>, upload_rate_bps: u64) -> Self {
        let last_throughput_epoch = tracker.throughput_epoch.load(Ordering::Acquire);
        Self {
            inner,
            tracker,
            last_seen_seq: 0,
            last_throughput_epoch,
            write_stall_timeout: EDGE_WRITE_STALL_TIMEOUT,
            write_stall_timer: None,
            backpressure_timer: None,
            backpressure_bytes: 0,
            throughput_timer: None,
            write_window_bytes: 0,
            min_throughput_window_bytes: min_window_bytes_for_rate(upload_rate_bps),
            idle_timer: None,
            stream_deadline_timer: None,
        }
    }

    #[cfg(test)]
    fn new(inner: S, tracker: Arc<ConnStreamTracker>) -> Self {
        Self::new_with_rate(inner, tracker, 0)
    }

    #[cfg(test)]
    fn with_write_stall_timeout(
        inner: S,
        tracker: Arc<ConnStreamTracker>,
        write_stall_timeout: Duration,
    ) -> Self {
        let mut io = Self::new_with_rate(inner, tracker, 0);
        io.write_stall_timeout = write_stall_timeout;
        io.min_throughput_window_bytes = EDGE_MIN_WRITE_BYTES_PER_WINDOW;
        io
    }

    fn sync_throughput_state(&mut self) -> bool {
        let large_active = self.tracker.active_large_transfers.load(Ordering::Acquire) > 0;
        let rate_limited = self.tracker.rate_limit_waiters.load(Ordering::Acquire) > 0;
        let cur_epoch = self.tracker.throughput_epoch.load(Ordering::Acquire);
        if !large_active || rate_limited || cur_epoch != self.last_throughput_epoch {
            self.throughput_timer = None;
            self.write_window_bytes = 0;
            self.last_throughput_epoch = cur_epoch;
        }
        large_active && !rate_limited
    }

    fn poll_stream_deadlines(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        if let Some(dl) = self.tracker.earliest_deadline() {
            if tokio::time::Instant::now() >= dl {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "edge response transfer deadline exceeded",
                ));
            }
            let need_new = self
                .stream_deadline_timer
                .as_ref()
                .is_none_or(|(cur, _)| *cur != dl);
            if need_new {
                self.stream_deadline_timer = Some((dl, Box::pin(tokio::time::sleep_until(dl))));
            }
            if let Some((_, timer)) = self.stream_deadline_timer.as_mut() {
                if timer.as_mut().poll(cx).is_ready() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "edge response transfer deadline exceeded",
                    ));
                }
            }
        } else {
            self.stream_deadline_timer = None;
        }
        if self.sync_throughput_state() {
            if let Some(timer) = self.throughput_timer.as_mut() {
                if timer.as_mut().poll(cx).is_ready() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "edge client write throughput below minimum floor",
                    ));
                }
            }
        }
        Ok(())
    }

    fn poll_idle_deadline(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        let cur_seq = self.tracker.request_seq.load(Ordering::Acquire);
        if self.tracker.active_requests.load(Ordering::Acquire) > 0 {
            self.last_seen_seq = cur_seq;
            self.idle_timer = None;
            return Ok(());
        }
        if cur_seq != self.last_seen_seq {
            // A request finished since our last poll: reset AND immediately arm/poll the new
            // post-request idle deadline so HTTP/2 connections never sit unarmed until keepalive.
            self.last_seen_seq = cur_seq;
            self.idle_timer = None;
        }
        let deadline = if cur_seq == 0 {
            EDGE_HEADER_READ_TIMEOUT
        } else {
            EDGE_CONN_IDLE_TIMEOUT
        };
        let timer = self
            .idle_timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(deadline)));
        if timer.as_mut().poll(cx).is_ready() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "edge connection idle with zero HTTP request progress",
            ));
        }
        Ok(())
    }

    fn handle_write_result(
        &mut self,
        cx: &mut Context<'_>,
        res: Poll<std::io::Result<usize>>,
    ) -> Poll<std::io::Result<usize>> {
        if let Err(err) = self.poll_stream_deadlines(cx) {
            return Poll::Ready(Err(err));
        }
        let rate_limited = self.tracker.rate_limit_waiters.load(Ordering::Acquire) > 0;
        if rate_limited {
            self.backpressure_timer = None;
            self.backpressure_bytes = 0;
        }
        match res {
            Poll::Ready(Ok(n)) => {
                // Any ready write clears the `Poll::Pending` write-stall timer immediately.
                self.write_stall_timer = None;
                // If socket backpressure was previously hit, require at least
                // `EDGE_MIN_WRITE_BYTES_PER_WINDOW` (4 KiB) within `write_stall_timeout` before
                // clearing the backpressure floor, stopping 1-byte/14s HTTP/1.1 buffer trickles.
                if self.backpressure_timer.is_some() {
                    self.backpressure_bytes = self.backpressure_bytes.saturating_add(n);
                    if self.backpressure_bytes >= EDGE_MIN_WRITE_BYTES_PER_WINDOW {
                        self.backpressure_timer = None;
                        self.backpressure_bytes = 0;
                    } else if let Some(timer) = self.backpressure_timer.as_mut() {
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "edge client write throughput below minimum floor",
                            )));
                        }
                    }
                }
                // Enforce a minimum throughput floor (`>= 4 KiB` per `write_stall_timeout`
                // window whenever a large response is actively transferring and NOT server-side
                // upload-rate-limited) so a 1-byte/14s HTTP/2 `WINDOW_UPDATE` trickle cannot reset
                // the throughput floor via small 10-byte frames.
                if self.sync_throughput_state() {
                    self.write_window_bytes = self.write_window_bytes.saturating_add(n);
                    if self.write_window_bytes >= self.min_throughput_window_bytes {
                        self.throughput_timer = None;
                        self.write_window_bytes = 0;
                    } else {
                        let was_none = self.throughput_timer.is_none();
                        let timeout = self.write_stall_timeout;
                        let timer = self
                            .throughput_timer
                            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "edge client write throughput below minimum floor",
                            )));
                        }
                        if was_none {
                            self.tracker.wake_reader();
                        }
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.write_stall_timer = None;
                self.backpressure_timer = None;
                self.backpressure_bytes = 0;
                self.throughput_timer = None;
                self.write_window_bytes = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                let timeout = self.write_stall_timeout;
                if !rate_limited {
                    let bp_timer = self
                        .backpressure_timer
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if bp_timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "edge client write throughput below minimum floor",
                        )));
                    }
                }
                let timer = self
                    .write_stall_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "edge client write stalled",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GuardedEdgeIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.tracker.register_read_waker(cx.waker());
        if let Err(err) = self.poll_stream_deadlines(cx) {
            return Poll::Ready(Err(err));
        }
        if let Err(err) = self.poll_idle_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuardedEdgeIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.handle_write_result(cx, res)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.handle_write_result(cx, res)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Err(err) = self.poll_stream_deadlines(cx) {
            return Poll::Ready(Err(err));
        }
        let rate_limited = self.tracker.rate_limit_waiters.load(Ordering::Acquire) > 0;
        if rate_limited {
            self.backpressure_timer = None;
            self.backpressure_bytes = 0;
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                self.write_stall_timer = None;
                self.backpressure_timer = None;
                self.backpressure_bytes = 0;
                if res.is_err() {
                    self.throughput_timer = None;
                    self.write_window_bytes = 0;
                } else {
                    let _ = self.sync_throughput_state();
                }
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timeout = self.write_stall_timeout;
                if !rate_limited {
                    let bp_timer = self
                        .backpressure_timer
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if bp_timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "edge client write throughput below minimum floor",
                        )));
                    }
                }
                let timer = self
                    .write_stall_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "edge client flush stalled",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(res) => {
                self.write_stall_timer = None;
                self.backpressure_timer = None;
                self.backpressure_bytes = 0;
                self.throughput_timer = None;
                self.write_window_bytes = 0;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timeout = self.write_stall_timeout;
                let timer = self
                    .write_stall_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "edge client shutdown stalled",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

struct ActiveRequestGuard {
    tracker: Arc<ConnStreamTracker>,
    stream_id: u64,
    large_transfer: bool,
}

impl ActiveRequestGuard {
    fn enter(tracker: &Arc<ConnStreamTracker>) -> Self {
        let stream_id = tracker.next_stream_id.fetch_add(1, Ordering::Relaxed) + 1;
        tracker.active_requests.fetch_add(1, Ordering::AcqRel);
        tracker.request_seq.fetch_add(1, Ordering::AcqRel);
        tracker.register_stream(
            stream_id,
            tokio::time::Instant::now() + EDGE_REQUEST_HANDLER_DEADLINE,
        );
        Self {
            tracker: tracker.clone(),
            stream_id,
            large_transfer: false,
        }
    }

    fn set_deadline(&self, deadline: tokio::time::Instant) {
        self.tracker.set_deadline(self.stream_id, deadline);
    }

    fn set_progress_deadline(&self, deadline: tokio::time::Instant) {
        self.tracker.set_progress_deadline(self.stream_id, deadline);
    }

    fn on_grpc_frame_dequeued(&self, progress_deadline: tokio::time::Instant) {
        self.tracker
            .on_grpc_frame_dequeued(self.stream_id, progress_deadline);
    }

    fn on_grpc_chunk_drained(
        &self,
        has_more_in_frame: bool,
        progress_deadline: tokio::time::Instant,
    ) {
        self.tracker
            .on_grpc_chunk_drained(self.stream_id, has_more_in_frame, progress_deadline);
    }

    fn set_rate_limited(&self, limited: bool) {
        self.tracker.set_rate_limited(self.stream_id, limited);
    }

    fn clear_deadline(&self) {
        self.tracker.clear_deadline(self.stream_id);
    }

    fn handle(&self) -> (Arc<ConnStreamTracker>, u64) {
        (self.tracker.clone(), self.stream_id)
    }

    fn mark_large_transfer(&mut self) {
        if !self.large_transfer {
            self.large_transfer = true;
            let prev = self
                .tracker
                .active_large_transfers
                .fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                self.tracker
                    .throughput_epoch
                    .fetch_add(1, Ordering::Release);
            }
        }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        if self.large_transfer {
            let prev = self
                .tracker
                .active_large_transfers
                .fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                self.tracker
                    .throughput_epoch
                    .fetch_add(1, Ordering::Release);
            }
        }
        self.tracker.remove_stream(self.stream_id);
        self.tracker.active_requests.fetch_sub(1, Ordering::AcqRel);
        self.tracker.wake_reader();
    }
}

#[derive(Default)]
struct ResponseByteStateInner {
    global_bytes: usize,
    anonymous_bytes: usize,
    per_client: HashMap<ClientKey, usize>,
}

type ResponseByteState = Arc<Mutex<ResponseByteStateInner>>;

#[derive(Clone, Copy)]
struct ResponseByteLimits {
    global: usize,
    anonymous: usize,
    per_ip: usize,
    per_gateway: usize,
}

/// Bounded global + anonymous + per-IP in-flight response body byte budget preventing
/// `SETTINGS_INITIAL_WINDOW_SIZE = 0` attackers from pinning multi-GiB of cached/rewritten
/// response bodies in RAM simultaneously or starving authenticated gateway responses.
struct ResponseByteBudget {
    state: ResponseByteState,
    limits: ResponseByteLimits,
}

struct ResponseByteGuard {
    state: ResponseByteState,
    limits: ResponseByteLimits,
    ip: Option<ClientKey>,
    bytes: usize,
    client_scope_rejected: bool,
}

impl ResponseByteGuard {
    /// Returns true if an anonymous client hit its own per-IP or anonymous byte ceiling
    /// (rather than the global node cap), allowing gateway singleflight followers to retry once
    /// under their own larger gateway budget.
    fn client_scope_rejected(&self) -> bool {
        self.client_scope_rejected
    }

    /// Incrementally release `n` bytes once a response chunk has been drained by Hyper.
    fn release(&mut self, n: usize) {
        let delta = n.min(self.bytes);
        if delta == 0 {
            return;
        }
        self.bytes -= delta;
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.global_bytes = g.global_bytes.saturating_sub(delta);
        if let Some(ip) = self.ip {
            if !ip.is_gateway() {
                g.anonymous_bytes = g.anonymous_bytes.saturating_sub(delta);
            }
            if let Some(cur) = g.per_client.get_mut(&ip) {
                *cur = cur.saturating_sub(delta);
                if *cur == 0 {
                    g.per_client.remove(&ip);
                }
            }
        }
    }

    /// Pre-check headroom for a declared total payload size before streaming body chunks.
    fn check_headroom_for_total(&mut self, expected_total: usize) -> bool {
        let extra = expected_total.saturating_sub(self.bytes);
        if extra == 0 {
            return true;
        }
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.global_bytes.saturating_add(extra) > self.limits.global {
            return false;
        }
        if let Some(ip) = self.ip {
            let per_client_cap = ip.limit(self.limits.per_ip, self.limits.per_gateway);
            if !ip.is_gateway() && g.anonymous_bytes.saturating_add(extra) > self.limits.anonymous {
                self.client_scope_rejected = true;
                return false;
            }
            let ip_cur = g.per_client.get(&ip).copied().unwrap_or(0);
            if ip_cur.saturating_add(extra) > per_client_cap {
                if !ip.is_gateway() {
                    self.client_scope_rejected = true;
                }
                return false;
            }
        }
        true
    }

    /// Incrementally charge `extra` bytes (used while buffering upstream origin-fill chunks).
    fn try_grow(&mut self, extra: usize) -> bool {
        if extra == 0 {
            return true;
        }
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.global_bytes.saturating_add(extra) > self.limits.global {
            return false;
        }
        if let Some(ip) = self.ip {
            let per_client_cap = ip.limit(self.limits.per_ip, self.limits.per_gateway);
            if !ip.is_gateway() && g.anonymous_bytes.saturating_add(extra) > self.limits.anonymous {
                self.client_scope_rejected = true;
                return false;
            }
            let ip_cur = g.per_client.get(&ip).copied().unwrap_or(0);
            if ip_cur.saturating_add(extra) > per_client_cap {
                if !ip.is_gateway() {
                    self.client_scope_rejected = true;
                }
                return false;
            }
            *g.per_client.entry(ip).or_insert(0) = ip_cur.saturating_add(extra);
            if !ip.is_gateway() {
                g.anonymous_bytes = g.anonymous_bytes.saturating_add(extra);
            }
        }
        g.global_bytes = g.global_bytes.saturating_add(extra);
        self.bytes = self.bytes.saturating_add(extra);
        true
    }
    /// Adjust the reserved byte count to `target`, releasing any excess or growing if needed.
    fn resize(&mut self, target: usize) -> bool {
        if target <= self.bytes {
            self.release(self.bytes - target);
            true
        } else {
            self.try_grow(target - self.bytes)
        }
    }
}

fn canonical_exact_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

impl Drop for ResponseByteGuard {
    fn drop(&mut self) {
        self.release(self.bytes);
    }
}

impl ResponseByteBudget {
    fn new() -> Self {
        Self::with_limits(
            MAX_INFLIGHT_RESPONSE_BYTES_GLOBAL,
            MAX_INFLIGHT_RESPONSE_BYTES_ANONYMOUS,
            MAX_INFLIGHT_RESPONSE_BYTES_PER_IP,
            MAX_INFLIGHT_RESPONSE_BYTES_PER_GATEWAY,
        )
    }

    fn with_limits(global: usize, anonymous: usize, per_ip: usize, per_gateway: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(ResponseByteStateInner::default())),
            limits: ResponseByteLimits {
                global,
                anonymous,
                per_ip,
                per_gateway,
            },
        }
    }

    fn empty_guard(&self, who: impl Into<ClientKey>) -> ResponseByteGuard {
        let who = who.into();
        let norm_ip = (!who.is_exempt()).then(|| who.normalized());
        ResponseByteGuard {
            state: self.state.clone(),
            limits: self.limits,
            ip: norm_ip,
            bytes: 0,
            client_scope_rejected: false,
        }
    }

    fn try_reserve(&self, who: impl Into<ClientKey>, bytes: usize) -> Option<ResponseByteGuard> {
        let mut guard = self.empty_guard(who);
        if guard.try_grow(bytes) {
            Some(guard)
        } else {
            None
        }
    }

    fn has_headroom(&self, who: impl Into<ClientKey>, min_bytes: usize) -> bool {
        let who = who.into();
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.global_bytes.saturating_add(min_bytes) > self.limits.global {
            return false;
        }
        if !who.is_exempt() {
            let ip = who.normalized();
            let per_client_cap = ip.limit(self.limits.per_ip, self.limits.per_gateway);
            if !ip.is_gateway()
                && g.anonymous_bytes.saturating_add(min_bytes) > self.limits.anonymous
            {
                return false;
            }
            let ip_cur = g.per_client.get(&ip).copied().unwrap_or(0);
            if ip_cur.saturating_add(min_bytes) > per_client_cap {
                return false;
            }
        }
        true
    }
}

fn edge_error_to_inflight(err: &EdgeError) -> InFlightError {
    match err {
        EdgeError::Bypass(msg) => InFlightError::Bypass(msg.clone()),
        EdgeError::Rejected(msg) => InFlightError::Rejected(msg.clone()),
        EdgeError::Envelope(msg) => InFlightError::Envelope(msg.clone()),
        other => InFlightError::Upstream(other.to_string()),
    }
}

fn inflight_error_to_edge(err: InFlightError) -> EdgeError {
    match err {
        InFlightError::Bypass(msg) => EdgeError::Bypass(msg),
        InFlightError::Rejected(msg) | InFlightError::LeaderBudgetSaturated(msg) => {
            EdgeError::Rejected(msg)
        }
        InFlightError::Envelope(msg) => EdgeError::Envelope(msg),
        InFlightError::Upstream(msg) => EdgeError::Upstream(msg),
    }
}

type PendingRateLimitChunk = (Bytes, Pin<Box<dyn Future<Output = ()> + Send>>);

/// Zero-copy chunked response body with adaptive `upload_limiter` pacing, per-stream stall/rate
/// coordination, incremental in-flight response byte release, and exact `Body::size_hint()`.
struct ChunkedRateLimitedBody {
    slices: VecDeque<Bytes>,
    trailers: Option<HeaderMap>,
    remaining_bytes: u64,
    chunk_bytes: usize,
    emitted_any: bool,
    upload_limiter: Arc<RateLimiter>,
    cache: Arc<EdgeCache>,
    stream_handle: Option<(Arc<ConnStreamTracker>, u64)>,
    rate_limited: bool,
    byte_guard: Option<ResponseByteGuard>,
    pending: Mutex<Option<PendingRateLimitChunk>>,
}

impl ChunkedRateLimitedBody {
    fn from_slices(
        slices: impl IntoIterator<Item = Bytes>,
        trailers: Option<HeaderMap>,
        upload_limiter: Arc<RateLimiter>,
        cache: Arc<EdgeCache>,
        stream_handle: Option<(Arc<ConnStreamTracker>, u64)>,
        byte_guard: Option<ResponseByteGuard>,
    ) -> BoxBody {
        let mut queue = VecDeque::new();
        let mut total: u64 = 0;
        for b in slices {
            if !b.is_empty() {
                total = total.saturating_add(b.len() as u64);
                queue.push_back(b);
            }
        }
        let rate_bps = upload_limiter.rate_bps();
        let chunk_bytes = if rate_bps > 0 {
            ((rate_bps / 8) as usize).clamp(4096, EDGE_RESPONSE_CHUNK_BYTES)
        } else {
            EDGE_RESPONSE_CHUNK_BYTES
        };
        BodyExt::boxed(Self {
            slices: queue,
            trailers,
            remaining_bytes: total,
            chunk_bytes,
            emitted_any: false,
            upload_limiter,
            cache,
            stream_handle,
            rate_limited: false,
            byte_guard,
            pending: Mutex::new(None),
        })
    }

    fn set_rate_limited(&mut self, limited: bool) {
        if self.rate_limited != limited {
            self.rate_limited = limited;
            if let Some((ref tracker, stream_id)) = self.stream_handle {
                tracker.set_rate_limited(stream_id, limited);
            }
        }
    }

    fn next_chunk(&mut self) -> Option<Bytes> {
        while let Some(front) = self.slices.front_mut() {
            if front.is_empty() {
                self.slices.pop_front();
                continue;
            }
            if front.len() > self.chunk_bytes {
                return Some(front.split_to(self.chunk_bytes));
            }
            return self.slices.pop_front();
        }
        None
    }
}

impl Drop for ChunkedRateLimitedBody {
    fn drop(&mut self) {
        self.set_rate_limited(false);
    }
}

impl hyper::body::Body for ChunkedRateLimitedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Self::Data>>>> {
        let this = self.as_mut().get_mut();
        // Keep `byte_guard` pinned for the full backing `Bytes` lifetime: `Bytes::split_to`
        // shares the underlying multi-MiB heap allocation until the final slice drains/drops,
        // so releasing per 64 KiB sub-chunk would undercount retained RAM by up to 256x.
        loop {
            if let Some((chunk, mut fut)) = this
                .pending
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        this.set_rate_limited(false);
                        let len = chunk.len() as u64;
                        this.remaining_bytes = this.remaining_bytes.saturating_sub(len);
                        this.emitted_any = true;
                        this.cache.record_bytes_served(len);
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    Poll::Pending => {
                        this.set_rate_limited(true);
                        *this.pending.get_mut().unwrap_or_else(|e| e.into_inner()) =
                            Some((chunk, fut));
                        return Poll::Pending;
                    }
                }
            }
            if let Some(chunk) = this.next_chunk() {
                let len = chunk.len();
                if this.upload_limiter.rate_bps() > 0 {
                    let limiter = this.upload_limiter.clone();
                    let fut: Pin<Box<dyn Future<Output = ()> + Send>> =
                        Box::pin(async move { limiter.acquire(len).await });
                    *this.pending.get_mut().unwrap_or_else(|e| e.into_inner()) = Some((chunk, fut));
                    continue;
                }
                this.remaining_bytes = this.remaining_bytes.saturating_sub(len as u64);
                this.emitted_any = true;
                this.cache.record_bytes_served(len as u64);
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
            if let Some(trailers) = this.trailers.take() {
                this.emitted_any = true;
                return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
            }
            this.byte_guard = None;
            return Poll::Ready(None);
        }
    }

    fn is_end_stream(&self) -> bool {
        // Never report `is_end_stream() == true` after yielding a chunk (including `<= 64 KiB`
        // single-chunk responses) so Hyper keeps `GuardedResponseBody` and `ActiveRequestGuard`
        // alive until the post-data EOF poll rather than dropping them while bytes sit in `h2`.
        !self.emitted_any
            && self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
            && self.slices.is_empty()
            && self.trailers.is_none()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.remaining_bytes)
    }
}

fn compute_transfer_deadline(
    size_bytes: u64,
    upload_rate_bps: u64,
    min_deadline: Duration,
) -> Duration {
    let effective_min_bps = if upload_rate_bps > 0 {
        EDGE_RESPONSE_MIN_THROUGHPUT_BPS.min((upload_rate_bps / 4).max(1024))
    } else {
        EDGE_RESPONSE_MIN_THROUGHPUT_BPS
    };
    let max_secs = if upload_rate_bps > 0 { 3600 } else { 600 };
    let secs = (size_bytes / effective_min_bps)
        .max(min_deadline.as_secs())
        .min(max_secs);
    Duration::from_secs(secs)
}

/// Response body wrapper that keeps `ActiveRequestGuard` alive until the full response finishes
/// writing while enforcing BOTH a hard total transfer deadline AND a per-stream 15s progress
/// deadline directly in [`GuardedEdgeIo::poll_read`] via [`ConnStreamTracker`].
struct GuardedResponseBody {
    // Declared BEFORE `inner` so Rust's field drop order drops `guard` first, decrementing
    // `active_large_transfers` and removing the stream before `ChunkedRateLimitedBody::drop`
    // decrements `rate_limit_waiters` and wakes the reader.
    guard: ActiveRequestGuard,
    inner: BoxBody,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl GuardedResponseBody {
    fn wrap(inner: BoxBody, mut guard: ActiveRequestGuard, upload_rate_bps: u64) -> BoxBody {
        let hint = hyper::body::Body::size_hint(&inner);
        let size_hint = hint.upper().unwrap_or(0).max(hint.lower());
        let transfer_dur =
            compute_transfer_deadline(size_hint, upload_rate_bps, EDGE_RESPONSE_MIN_DEADLINE);
        let now = tokio::time::Instant::now();
        let deadline_at = now + transfer_dur;
        guard.set_deadline(deadline_at);
        if size_hint > 0 {
            guard.set_progress_deadline(now + EDGE_WRITE_STALL_TIMEOUT);
        }
        if size_hint >= EDGE_MIN_WRITE_BYTES_PER_WINDOW as u64 {
            guard.mark_large_transfer();
        }
        BodyExt::boxed(Self {
            guard,
            inner,
            deadline: Box::pin(tokio::time::sleep_until(deadline_at)),
        })
    }
}

impl hyper::body::Body for GuardedResponseBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Self::Data>>>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "edge response transfer deadline exceeded",
            ))));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.is_data() {
                    self.guard.set_progress_deadline(
                        tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                    );
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Default)]
struct OriginFillCountsState {
    per_client: HashMap<ClientKey, usize>,
    /// Per-route `(total_fills, anonymous_fills)`.
    per_route: HashMap<String, (usize, usize)>,
    anonymous_total: usize,
}

type OriginFillCounts = Arc<Mutex<OriginFillCountsState>>;

/// Per-client + per-route + global origin-fill concurrency guard preventing a single IP or slow
/// route from exhausting `origin_fill_sem` and causing cross-route head-of-line `503` outages.
/// Anonymous clients share [`MAX_CONCURRENT_ORIGIN_FILLS_ANONYMOUS`] globally and
/// [`MAX_CONCURRENT_ORIGIN_FILLS_PER_ROUTE_ANONYMOUS`] per route so direct floods can never
/// starve authenticated gateway traffic even on the primary route.
struct OriginFillLimiter {
    global: Arc<Semaphore>,
    counts: OriginFillCounts,
}

struct OriginFillPermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    counts: OriginFillCounts,
    ip: Option<ClientKey>,
    route_id: String,
}

impl Drop for OriginFillPermit {
    fn drop(&mut self) {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let is_anon = self.ip.is_some_and(|ip| !ip.is_gateway());
        if let Some(ip) = self.ip {
            if let Some(c) = guard.per_client.get_mut(&ip) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    guard.per_client.remove(&ip);
                }
            }
            if is_anon {
                guard.anonymous_total = guard.anonymous_total.saturating_sub(1);
            }
        }
        if let Some((tot, anon)) = guard.per_route.get_mut(&self.route_id) {
            *tot = tot.saturating_sub(1);
            if is_anon {
                *anon = anon.saturating_sub(1);
            }
            if *tot == 0 {
                guard.per_route.remove(&self.route_id);
            }
        }
    }
}

impl OriginFillLimiter {
    fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(MAX_CONCURRENT_ORIGIN_FILLS)),
            counts: Arc::new(Mutex::new(OriginFillCountsState::default())),
        }
    }

    fn try_acquire(&self, who: impl Into<ClientKey>, route_id: &str) -> Option<OriginFillPermit> {
        let who = who.into();
        let global = self.global.clone().try_acquire_owned().ok()?;
        let norm_ip = (!who.is_exempt()).then(|| who.normalized());
        let is_anon = norm_ip.is_some_and(|ip| !ip.is_gateway());
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = norm_ip {
            let ip_cur = guard.per_client.get(&ip).copied().unwrap_or(0);
            if ip_cur
                >= who.limit(
                    MAX_CONCURRENT_ORIGIN_FILLS_PER_IP,
                    MAX_CONCURRENT_ORIGIN_FILLS_PER_GATEWAY,
                )
            {
                return None;
            }
            if is_anon && guard.anonymous_total >= MAX_CONCURRENT_ORIGIN_FILLS_ANONYMOUS {
                return None;
            }
        }
        let (route_tot, route_anon) = guard.per_route.get(route_id).copied().unwrap_or((0, 0));
        if route_tot >= MAX_CONCURRENT_ORIGIN_FILLS_PER_ROUTE {
            return None;
        }
        if is_anon && route_anon >= MAX_CONCURRENT_ORIGIN_FILLS_PER_ROUTE_ANONYMOUS {
            return None;
        }
        if let Some(ip) = norm_ip {
            *guard.per_client.entry(ip).or_insert(0) += 1;
            if is_anon {
                guard.anonymous_total += 1;
            }
        }
        let entry = guard.per_route.entry(route_id.to_owned()).or_insert((0, 0));
        entry.0 += 1;
        if is_anon {
            entry.1 += 1;
        }
        Some(OriginFillPermit {
            _global: global,
            counts: self.counts.clone(),
            ip: norm_ip,
            route_id: route_id.to_owned(),
        })
    }
}

struct EdgeRuntime {
    local_addr: SocketAddr,
    advertised_port: AtomicU16,
    tls_enabled: bool,
    tls_required: bool,
    api_url: String,
    cache_dir: PathBuf,
    explicit_witnesses: bool,
    /// Atomic `(witness_epoch, envelope_epoch, trusted_witnesses)` triple:
    /// - `witness_epoch` increments ONLY when the witness keyset changes (invalidating witness-signed
    ///   gateway sessions without disrupting gateways when policy `trust.response_signers` rotate).
    /// - `envelope_epoch` increments on EVERY witness keyset change, policy `response_signers`
    ///   change, or revoked-policy drop so cached RAM entries can never outlive signer revocation.
    witness_state: RwLock<(u64, u64, Arc<TrustedWitnessKeySet>)>,
    node_key: Arc<SigningKey>,
    node_pubkey_hex: String,
    upload_limiter: Arc<RateLimiter>,
    allow_loopback_origins: bool,
    policy: RwLock<Option<Arc<SignedEdgePolicy>>>,
    policy_watermark: Arc<Mutex<Option<PolicyWatermark>>>,
    watermark_io_lock: Arc<Mutex<()>>,
    total_storage_budget_bytes: u64,
    disk_cache_override_bytes: Option<u64>,
    local_disk_cache_cap_bytes: u64,
    cache: Arc<EdgeCache>,
    grpc_hub: Arc<GrpcFanoutHub>,
    stream_router: Arc<crate::stream_router::StreamRouterState>,
    sbpf: Option<crate::stream_router::EdgeSbpfHandle>,
    privacy_ring: Option<Arc<crate::privacy::PrivacyEdgeState>>,
    origin_http: reqwest::Client,
    ip_limiter: IpRateLimiter,
    origin_fill_limiter: OriginFillLimiter,
    request_bytes: ResponseByteBudget,
    gateway_hello_bytes: ResponseByteBudget,
    response_bytes: ResponseByteBudget,
    grpc_stream_bytes: ResponseByteBudget,
    origin_fill_bytes: ResponseByteBudget,
    health_sign_sem: Arc<Semaphore>,
    gateway_hello_sem: Arc<Semaphore>,
    rpc_classify_sem: Arc<Semaphore>,
    envelope_verify_sem: Arc<Semaphore>,
    /// Live gateway sessions by session public key (see `gateway_auth`).
    gateway_sessions: Mutex<HashMap<[u8; 32], GatewaySession>>,
    /// Exact canonical peer IP addresses that proved possession of a live gateway session key for
    /// this node, with `(expires_at_ms, witness_epoch)`; they get the larger connection cap.
    gateway_ips: Mutex<HashMap<IpAddr, (i64, u64)>>,
    /// Timestamp and previous `witness_epoch` from the most recent witness keyset rotation,
    /// granting previously authenticated gateway IPs a brief TCP admission grace window while
    /// they re-present credentials via `POST /_pipe/edge/gateway/hello`.
    last_witness_rotation: Mutex<Option<(Instant, u64)>>,
    /// Per-exact-IP token bucket throttling failed `HDR_GATEWAY_AUTH` verification attempts
    /// `(last_refill, tokens)` so unauth floods cannot burn Ed25519 CPU while legitimate gateways
    /// recover immediately after transient token expiry without a 60s lockout.
    gateway_auth_failures: Mutex<HashMap<IpAddr, (Instant, f64)>>,
}

/// A gateway session key this node accepted a witness-signed credential for.
struct GatewaySession {
    expires_at_ms: i64,
    /// Witness epoch the credential was verified under; a key-set change voids the session.
    witness_epoch: u64,
    /// SHA-256 digest of the already-verified credential payload so exact replays do not re-burn
    /// ML-DSA-65 verification CPU.
    cred_digest: [u8; 32],
    /// Last request signature that verified, so a gateway reusing one header value for a few
    /// seconds costs one Ed25519 verification, not one per request.
    last_verified: Option<(i64, [u8; 64])>,
}

fn gateway_credential_digest(cred: &GatewayCredential) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pipe-edge-gw-cred-cache-v1\n");
    h.update(cred.gateway_pubkey.as_bytes());
    h.update(b"\n");
    h.update(cred.issued_at_ms.to_be_bytes());
    h.update(cred.expires_at_ms.to_be_bytes());
    h.update(cred.witness_id.as_bytes());
    h.update(b"\n");
    h.update(cred.public_key_hex.as_bytes());
    h.update(b"\n");
    h.update(cred.signature_hex.as_bytes());
    if let Some(ref pq) = cred.pq_signature {
        h.update(b"\n");
        h.update(pq.algorithm.as_bytes());
        h.update(b"\n");
        h.update(pq.pubkey_hex.as_bytes());
        h.update(b"\n");
        h.update(pq.signature_hex.as_bytes());
    }
    h.finalize().into()
}

impl EdgeRuntime {
    fn snapshot_witnesses(&self) -> (u64, Arc<TrustedWitnessKeySet>) {
        let g = self.witness_state.read().unwrap_or_else(|e| e.into_inner());
        (g.0, Arc::clone(&g.2))
    }

    fn snapshot_envelope_state(&self) -> (u64, Arc<TrustedWitnessKeySet>) {
        let g = self.witness_state.read().unwrap_or_else(|e| e.into_inner());
        (g.1, Arc::clone(&g.2))
    }

    fn current_trusted_witnesses(&self) -> Arc<TrustedWitnessKeySet> {
        self.snapshot_witnesses().1
    }

    /// Fast-path verification for cached entries (entries within
    /// [`cached_serve_margin_ms`] of expiry are treated as misses and refetched): in-memory RAM
    /// hits already verified under the
    /// active `witness_epoch` skip redundant SHA-256 + Ed25519 + ML-DSA-65 checks (only checking
    /// expiry + route/key binding), while disk-loaded entries (`verified_epoch == 0`) or entries
    /// from an older witness epoch always run full cryptographic verification before promotion.
    /// Evicts invalid/revoked entries immediately and counts cache hits only upon success.
    async fn check_cached_hit(
        self: &Arc<Self>,
        hit: &CachedResponse,
        route_id: &str,
        cache_key: &str,
        now_ms: i64,
    ) -> Result<bool> {
        // Never hand out an entry that is about to lapse: the receiver (gateway or client)
        // re-checks expiry on ITS clock after the network hop, and an authentic response that
        // expires in flight is indistinguishable there from a node replaying stale data.
        if hit.envelope.expires_ms <= now_ms.saturating_add(cached_serve_margin_ms(&hit.envelope)) {
            self.cache.invalidate(cache_key);
            return Ok(false);
        }
        let (cur_epoch, _) = self.snapshot_envelope_state();
        if hit.verified_epoch != 0 && hit.verified_epoch == cur_epoch {
            if self.current_policy().is_some()
                && hit.envelope.expires_ms > now_ms
                && hit.envelope.route_id == route_id
                && hit.envelope.cache_key == cache_key
            {
                self.cache.record_hit();
                return Ok(true);
            }
            self.cache.invalidate(cache_key);
            return Ok(false);
        }
        match self
            .verify_envelope_async(
                &hit.envelope,
                &hit.body,
                route_id,
                cache_key,
                hit.status,
                now_ms,
            )
            .await
        {
            Ok(verified_epoch) => {
                let mut promoted = hit.clone();
                promoted.verified_epoch = verified_epoch;
                self.cache.promote_verified_ram(cache_key, promoted);
                self.cache.record_hit();
                Ok(true)
            }
            Err(EdgeError::Rejected(msg)) => Err(EdgeError::Rejected(msg)),
            Err(_) => {
                self.cache.invalidate(cache_key);
                Ok(false)
            }
        }
    }

    /// Look up a cached response with upfront memory budgeting on disk hits:
    /// - RAM hits are verified inline without touching `disk_read_sem`.
    /// - Cold disk hits reserve `response_bytes` for the indexed disk size *before* scheduling
    ///   a detached, singleflight-coalesced disk loader that reads the entry, cryptographically
    ///   verifies its envelope ONCE, promotes the verified entry to RAM, and broadcasts the
    ///   verified hit to all coalesced followers.
    ///   Detaching the loader guarantees that leader cancellation (`RST_STREAM`) can neither
    ///   poison followers with `503` nor release `disk_guard` before the blocking read completes.
    ///
    /// Returns `Err(EdgeError::Rejected(_))` when memory or disk/verify queues are saturated so
    /// callers shed load (`503` / gRPC `8`) instead of causing OOM or unnecessary origin fills.
    async fn lookup_cached_hit(
        self: &Arc<Self>,
        peer_ip: ClientKey,
        route_id: &str,
        cache_key: &str,
        now_ms: i64,
    ) -> Result<Option<(CachedResponse, Option<ResponseByteGuard>)>> {
        if let Some(hit) = self.cache.get_ram_uncounted(cache_key, now_ms) {
            if self
                .check_cached_hit(&hit, route_id, cache_key, now_ms)
                .await?
            {
                return Ok(Some((hit, None)));
            }
            return Ok(None);
        }
        let Some(disk_sz) = self.cache.disk_entry_size(cache_key) else {
            return Ok(None);
        };
        let reserve_bytes = usize::try_from(disk_sz).unwrap_or(usize::MAX);
        let Some(disk_guard) = self.response_bytes.try_reserve(peer_ip, reserve_bytes) else {
            return Err(EdgeError::Rejected(
                "In-flight edge response memory budget saturated".into(),
            ));
        };
        let (hit, disk_guard) = match self.cache.enter_disk_inflight(cache_key) {
            DiskInflightSlot::Overloaded => {
                return Err(EdgeError::Rejected(
                    "Edge disk cache read queue saturated".into(),
                ));
            }
            DiskInflightSlot::Follower(mut rx) => {
                match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
                    Ok(Ok(DiskReadOutcome::Hit(entry))) => (*entry, disk_guard),
                    Ok(Ok(DiskReadOutcome::Miss)) => return Ok(None),
                    _ => {
                        return Err(EdgeError::Rejected(
                            "Edge disk cache read queue saturated".into(),
                        ));
                    }
                }
            }
            DiskInflightSlot::Leader(leader) => {
                let rt_bg = Arc::clone(self);
                let route_id_bg = route_id.to_owned();
                let cache_key_bg = cache_key.to_owned();
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let _disk_guard_ref = &disk_guard;
                    match rt_bg
                        .cache
                        .read_disk_once_uncounted(&cache_key_bg, now_ms)
                        .await
                    {
                        DiskReadOutcome::Hit(mut entry) => {
                            if entry.envelope.expires_ms
                                <= now_ms.saturating_add(cached_serve_margin_ms(&entry.envelope))
                            {
                                rt_bg.cache.invalidate(&cache_key_bg);
                                leader.finish(DiskReadOutcome::Miss);
                                let _ = done_tx.send(Ok((None, disk_guard)));
                                return;
                            }
                            match rt_bg
                                .verify_envelope_async(
                                    &entry.envelope,
                                    &entry.body,
                                    &route_id_bg,
                                    &cache_key_bg,
                                    entry.status,
                                    now_ms,
                                )
                                .await
                            {
                                Ok(verified_epoch) => {
                                    entry.verified_epoch = verified_epoch;
                                    rt_bg
                                        .cache
                                        .promote_verified_ram(&cache_key_bg, (*entry).clone());
                                    leader.finish(DiskReadOutcome::Hit(entry.clone()));
                                    let _ = done_tx.send(Ok((Some(*entry), disk_guard)));
                                }
                                Err(EdgeError::Rejected(msg)) => {
                                    leader.finish(DiskReadOutcome::Overloaded);
                                    drop(entry);
                                    drop(disk_guard);
                                    let _ = done_tx.send(Err(EdgeError::Rejected(msg)));
                                }
                                Err(_) => {
                                    rt_bg.cache.invalidate(&cache_key_bg);
                                    leader.finish(DiskReadOutcome::Miss);
                                    let _ = done_tx.send(Ok((None, disk_guard)));
                                }
                            }
                        }
                        DiskReadOutcome::Miss => {
                            leader.finish(DiskReadOutcome::Miss);
                            let _ = done_tx.send(Ok((None, disk_guard)));
                        }
                        DiskReadOutcome::Overloaded => {
                            leader.finish(DiskReadOutcome::Overloaded);
                            drop(disk_guard);
                            let _ = done_tx.send(Err(EdgeError::Rejected(
                                "Edge disk cache read queue saturated".into(),
                            )));
                        }
                    }
                });
                match done_rx.await {
                    Ok(Ok((Some(entry), disk_guard))) => (entry, disk_guard),
                    Ok(Ok((None, _))) => return Ok(None),
                    Ok(Err(err)) => return Err(err),
                    Err(_) => {
                        return Err(EdgeError::Rejected(
                            "Edge disk cache loader terminated".into(),
                        ));
                    }
                }
            }
        };
        if self
            .check_cached_hit(&hit, route_id, cache_key, now_ms)
            .await?
        {
            Ok(Some((hit, Some(disk_guard))))
        } else {
            Ok(None)
        }
    }

    /// Resolve effective ML-DSA-65 PQ witness pins, ALWAYS honoring explicit
    /// `PIPE_EDGE_PQ_WITNESS_KEYS` / `PIPE_BT_PQ_WITNESS_KEYS` / compiled-in PQ pins over remote
    /// JWKS pins (even when empty after revocation/malformation so verification fails closed).
    /// Gateway credentials and request signatures are only honoured over TLS (or loopback, for
    /// local development): on a plaintext connection anyone on the path could copy them.
    fn gateway_auth_transport_ok(peer_ip: IpAddr, conn_is_tls: bool) -> bool {
        conn_is_tls || peer_ip.is_loopback()
    }

    /// Verify a gateway's witness-signed credential and open (or extend) its session.
    ///
    /// Note: `peer_ip` is NOT promoted into `gateway_ips` here because `GatewayCredential` is a
    /// witness-signed bearer object seen by every node; an IP only receives the larger gateway
    /// connection cap after proving possession of the session private key for *this* node in
    /// [`Self::classify_caller`].
    fn cached_gateway_credential_expiry(
        &self,
        cred: &GatewayCredential,
        now_ms: i64,
    ) -> Option<i64> {
        let mut gateway_key = [0u8; 32];
        hex::decode_to_slice(cred.gateway_pubkey.trim(), &mut gateway_key).ok()?;
        let digest = gateway_credential_digest(cred);
        let epoch = self.snapshot_witnesses().0;
        let sessions = self
            .gateway_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sessions
            .get(&gateway_key)
            .filter(|s| {
                s.witness_epoch == epoch
                    && s.expires_at_ms > now_ms
                    && s.cred_digest == digest
                    && cred.expires_at_ms > now_ms
            })
            .map(|s| s.expires_at_ms)
    }

    fn accept_gateway_credential(
        &self,
        _peer_ip: IpAddr,
        cred: &GatewayCredential,
        now_ms: i64,
    ) -> Result<i64> {
        let cred_digest = gateway_credential_digest(cred);
        let (epoch, ks) = self.snapshot_witnesses();
        let pq_pins = self.effective_pq_pins(&ks);
        let req_pq = require_pq_edge() || ks.requires_pq() || !pq_pins.is_empty();
        let gateway_key =
            cred.verify_with_pq_pins(&ks.ed25519_pubkeys, &pq_pins, req_pq, now_ms)?;
        {
            let mut sessions = self
                .gateway_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Re-check witness epoch under lock so an in-flight verification started under a
            // previous (possibly revoked) witness epoch can never overwrite or evict a live
            // session from a newer epoch.
            if self.snapshot_witnesses().0 != epoch {
                return Err(EdgeError::Policy(
                    "witness keyset rotated during gateway credential verification".into(),
                ));
            }
            if !sessions.contains_key(&gateway_key) && sessions.len() >= MAX_GATEWAY_SESSIONS {
                sessions.retain(|_, s| s.expires_at_ms > now_ms && s.witness_epoch == epoch);
                if sessions.len() >= MAX_GATEWAY_SESSIONS {
                    let oldest = sessions
                        .iter()
                        .min_by_key(|(_, s)| s.expires_at_ms)
                        .map(|(k, _)| *k);
                    if let Some(k) = oldest {
                        sessions.remove(&k);
                    }
                }
            }
            match sessions.entry(gateway_key) {
                std::collections::hash_map::Entry::Occupied(mut occ) => {
                    let session = occ.get_mut();
                    if session.witness_epoch != epoch {
                        // Never carry forward an inflated expiry or cached request signature
                        // minted under a previous (possibly revoked) witness epoch.
                        *session = GatewaySession {
                            expires_at_ms: cred.expires_at_ms,
                            witness_epoch: epoch,
                            cred_digest,
                            last_verified: None,
                        };
                    } else {
                        session.expires_at_ms = session.expires_at_ms.max(cred.expires_at_ms);
                        session.cred_digest = cred_digest;
                    }
                }
                std::collections::hash_map::Entry::Vacant(vac) => {
                    vac.insert(GatewaySession {
                        expires_at_ms: cred.expires_at_ms,
                        witness_epoch: epoch,
                        cred_digest,
                        last_verified: None,
                    });
                }
            }
        }
        Ok(cred.expires_at_ms)
    }

    fn record_authenticated_gateway_ip(
        &self,
        peer_ip: IpAddr,
        expires_at_ms: i64,
        epoch: u64,
        now_ms: i64,
    ) {
        if peer_ip.is_loopback() {
            return;
        }
        let ip = canonical_exact_ip(peer_ip);
        let mut ips = self.gateway_ips.lock().unwrap_or_else(|e| e.into_inner());
        if !ips.contains_key(&ip) && ips.len() >= MAX_GATEWAY_IPS {
            ips.retain(|_, (until, e)| *until > now_ms && *e == epoch);
            if ips.len() >= MAX_GATEWAY_IPS {
                let oldest = ips
                    .iter()
                    .min_by_key(|(_, (until, _))| *until)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    ips.remove(&k);
                }
            }
        }
        let entry = ips.entry(ip).or_insert((expires_at_ms, epoch));
        if entry.1 != epoch {
            *entry = (expires_at_ms, epoch);
        } else {
            entry.0 = entry.0.max(expires_at_ms);
        }
    }

    #[cfg(test)]
    fn is_authenticated_gateway_ip(&self, peer_ip: IpAddr) -> bool {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let cur_epoch = self.snapshot_witnesses().0;
        let ips = self.gateway_ips.lock().unwrap_or_else(|e| e.into_inner());
        ips.get(&canonical_exact_ip(peer_ip))
            .is_some_and(|(until, epoch)| *until > now_ms && *epoch == cur_epoch)
    }

    /// TCP connection admission check for known gateway IPs: honours the active witness epoch and
    /// gives previously authenticated gateway IPs a 60s admission grace window after a witness
    /// keyset rotation so anonymous connection floods cannot lock them out before re-hello.
    fn is_gateway_ip_for_conn_admission(&self, peer_ip: IpAddr) -> bool {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let cur_epoch = self.snapshot_witnesses().0;
        let grace_epoch = {
            let rot = self
                .last_witness_rotation
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rot.and_then(|(at, prev)| (at.elapsed() < Duration::from_secs(60)).then_some(prev))
        };
        let ips = self.gateway_ips.lock().unwrap_or_else(|e| e.into_inner());
        ips.get(&canonical_exact_ip(peer_ip))
            .is_some_and(|(until, epoch)| {
                *until > now_ms && (*epoch == cur_epoch || grace_epoch == Some(*epoch))
            })
    }

    /// Connection cap for a peer address: larger for addresses with a live gateway session
    /// verified under the active witness epoch.
    #[cfg(test)]
    fn max_conns_for(&self, peer_ip: IpAddr) -> usize {
        if self.is_authenticated_gateway_ip(peer_ip) {
            MAX_EDGE_CONNS_PER_GATEWAY_IP
        } else {
            MAX_EDGE_CONNS_PER_IP
        }
    }

    /// Check whether this exact peer IP still has failure-budget tokens available to run an
    /// uncached Ed25519 gateway-auth signature verification (burst 10, refill 1/sec).
    fn gateway_auth_failure_throttled(&self, peer_ip: IpAddr) -> bool {
        if peer_ip.is_loopback() {
            return false;
        }
        const BURST_TOKENS: f64 = 10.0;
        const REFILL_PER_SEC: f64 = 1.0;
        let ip = canonical_exact_ip(peer_ip);
        let now = Instant::now();
        let fails = self
            .gateway_auth_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        fails.get(&ip).is_some_and(|(last, tokens)| {
            let elapsed = now.saturating_duration_since(*last).as_secs_f64();
            let avail = (*tokens + elapsed * REFILL_PER_SEC).min(BURST_TOKENS);
            avail < 1.0
        })
    }

    fn note_gateway_auth_failure(&self, peer_ip: IpAddr) {
        if peer_ip.is_loopback() {
            return;
        }
        const MAX_FAIL_TRACKED_IPS: usize = 4096;
        const BURST_TOKENS: f64 = 10.0;
        const REFILL_PER_SEC: f64 = 1.0;
        let ip = canonical_exact_ip(peer_ip);
        let now = Instant::now();
        let mut fails = self
            .gateway_auth_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !fails.contains_key(&ip) && fails.len() >= MAX_FAIL_TRACKED_IPS {
            fails.retain(|_, (last, tokens)| {
                let elapsed = now.saturating_duration_since(*last).as_secs_f64();
                (*tokens + elapsed * REFILL_PER_SEC) < BURST_TOKENS
            });
            if fails.len() >= MAX_FAIL_TRACKED_IPS {
                if let Some(oldest) = fails
                    .iter()
                    .min_by_key(|(_, (last, _))| *last)
                    .map(|(k, _)| *k)
                {
                    fails.remove(&oldest);
                }
            }
        }
        let entry = fails.entry(ip).or_insert((now, BURST_TOKENS));
        let elapsed = now.saturating_duration_since(entry.0).as_secs_f64();
        let refilled = (entry.1 + elapsed * REFILL_PER_SEC).min(BURST_TOKENS);
        entry.0 = now;
        entry.1 = (refilled - 1.0).max(0.0);
    }

    /// Decide whose budgets a request is charged to.
    ///
    /// Returns the gateway key when the request carries a valid [`HDR_GATEWAY_AUTH`] for a live
    /// session, otherwise the peer address. The flag is `true` when the header named a session
    /// this node does not hold (restart, expiry, witness rotation) so the response can ask the
    /// gateway to present its credential again.
    fn classify_caller(
        &self,
        peer_ip: IpAddr,
        conn_is_tls: bool,
        headers: &HeaderMap,
    ) -> (ClientKey, bool) {
        let anonymous = ClientKey::Ip(peer_ip);
        let Some(raw) = headers.get(HDR_GATEWAY_AUTH) else {
            return (anonymous, false);
        };
        if !Self::gateway_auth_transport_ok(peer_ip, conn_is_tls) {
            return (anonymous, false);
        }
        let Some(auth) = raw.to_str().ok().and_then(GatewayRequestAuth::parse) else {
            self.note_gateway_auth_failure(peer_ip);
            return (anonymous, false);
        };
        let now_ms = chrono::Utc::now().timestamp_millis();
        let epoch = self.snapshot_witnesses().0;
        let mut key8 = [0u8; 8];
        key8.copy_from_slice(&auth.gateway_pubkey[..8]);
        let cached_expiry = {
            let mut sessions = self
                .gateway_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(session) = sessions.get(&auth.gateway_pubkey) else {
                return (anonymous, true);
            };
            if session.expires_at_ms <= now_ms || session.witness_epoch != epoch {
                sessions.remove(&auth.gateway_pubkey);
                return (anonymous, true);
            }
            if session.last_verified == Some((auth.ts_ms, auth.signature))
                && now_ms.abs_diff(auth.ts_ms)
                    <= crate::gateway_auth::GATEWAY_REQ_MAX_SKEW_MS as u64
            {
                Some(session.expires_at_ms)
            } else {
                None
            }
        };
        if let Some(expires_at_ms) = cached_expiry {
            self.record_authenticated_gateway_ip(peer_ip, expires_at_ms, epoch, now_ms);
            return (ClientKey::Gateway(key8), false);
        }
        // Throttle only uncached Ed25519 verifications (after the O(1) `last_verified` cache) so
        // an unauth flood cannot burn CPU while a live gateway with a valid header is never
        // demoted and a freshly re-signed header recovers immediately.
        if self.gateway_auth_failure_throttled(peer_ip) {
            return (anonymous, false);
        }
        // Verify outside the lock; remember the value so the next request with it is free.
        if !auth.verify(self.node_pubkey_hex(), now_ms) {
            self.note_gateway_auth_failure(peer_ip);
            return (anonymous, false);
        }
        let verified_expiry = {
            let mut sessions = self
                .gateway_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match sessions.get_mut(&auth.gateway_pubkey) {
                Some(session)
                    if session.expires_at_ms > now_ms && session.witness_epoch == epoch =>
                {
                    session.last_verified = Some((auth.ts_ms, auth.signature));
                    Some(session.expires_at_ms)
                }
                _ => None,
            }
        };
        match verified_expiry {
            Some(expires_at_ms) => {
                self.record_authenticated_gateway_ip(peer_ip, expires_at_ms, epoch, now_ms);
                (ClientKey::Gateway(key8), false)
            }
            None => (anonymous, true),
        }
    }

    fn effective_pq_pins(&self, ks: &TrustedWitnessKeySet) -> Vec<String> {
        if explicit_pq_edge_pins_configured() {
            trusted_pq_edge_witness_sha256()
        } else {
            ks.pq_pubkey_sha256.clone()
        }
    }

    /// Verify `envelope` against the current policy/witness snapshot and return the exact
    /// `envelope_epoch` that authenticated it (eliminating TOCTOU races across revocations).
    fn verify_envelope(
        &self,
        envelope: &EdgeEnvelope,
        body: &[u8],
        route_id: &str,
        cache_key: &str,
        status: u16,
        now_ms: i64,
    ) -> Result<u64> {
        let (env_epoch, ks) = self.snapshot_envelope_state();
        // Fail closed when no unexpired policy is loaded so an expired policy naming dedicated
        // `trust.response_signers` can never fall back to verifying envelopes with witness keys.
        let policy = self
            .current_policy()
            .ok_or_else(|| EdgeError::Policy("no valid unexpired edge policy loaded".into()))?;
        // A policy that names dedicated response signers narrows envelope trust to those keys:
        // verify each signer's Ed25519 + optional ML-DSA-65 pin as an exact pair, while still
        // honoring node/witness-level PQ requirements (`ks.requires_pq()`).
        if !policy.document.trust.response_signers.is_empty() {
            let signer = policy
                .document
                .trust
                .response_signer_for_ed25519(&envelope.public_key_hex)
                .ok_or_else(|| {
                    EdgeError::Envelope(
                        "edge envelope signer is not in policy trust.response_signers".into(),
                    )
                })?;
            let signer_keys = [signer.public_key_hex.clone()];
            let signer_pq_pins: Vec<String> = signer.pq_pubkey_sha256.iter().cloned().collect();
            let req_pq = require_pq_edge() || ks.requires_pq() || !signer_pq_pins.is_empty();
            envelope.verify_with_pq_pins(
                body,
                route_id,
                cache_key,
                status,
                &signer_keys,
                &signer_pq_pins,
                req_pq,
                now_ms,
            )?;
            return Ok(env_epoch);
        }
        let pq_pins = self.effective_pq_pins(&ks);
        let req_pq = require_pq_edge() || ks.requires_pq() || !pq_pins.is_empty();
        envelope.verify_with_pq_pins(
            body,
            route_id,
            cache_key,
            status,
            &ks.ed25519_pubkeys,
            &pq_pins,
            req_pq,
            now_ms,
        )?;
        Ok(env_epoch)
    }

    /// Async wrapper around [`Self::verify_envelope`] that offloads large body hashing (`>= 64 KiB`)
    /// and ML-DSA-65 post-quantum verification onto Tokio's blocking pool so async worker threads
    /// stay responsive under bursty cache fills and disk-cache cold loads.
    async fn verify_envelope_async(
        self: &Arc<Self>,
        envelope: &EdgeEnvelope,
        body: &Bytes,
        route_id: &str,
        cache_key: &str,
        status: u16,
        now_ms: i64,
    ) -> Result<u64> {
        if body.len() < 64 * 1024 && envelope.pq_signature.is_none() {
            return self.verify_envelope(envelope, body, route_id, cache_key, status, now_ms);
        }
        let Ok(verify_permit) = self.envelope_verify_sem.clone().try_acquire_owned() else {
            return Err(EdgeError::Rejected(
                "edge envelope verification queue saturated".into(),
            ));
        };
        let rt = Arc::clone(self);
        let env = envelope.clone();
        let body = body.clone();
        let route_id = route_id.to_owned();
        let cache_key = cache_key.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = verify_permit;
            rt.verify_envelope(&env, &body, &route_id, &cache_key, status, now_ms)
        })
        .await
        .map_err(|e| EdgeError::Envelope(format!("envelope verification task failed: {e}")))?
    }

    fn is_grpc_route_authorized(
        &self,
        route_id: &str,
        upstream_url: &str,
        grpc_path: &str,
    ) -> bool {
        let Some(policy) = self.current_policy() else {
            return false;
        };
        if !policy
            .document
            .trust
            .node_may_serve_streams(self.node_pubkey_hex())
        {
            return false;
        }
        policy.route_for_grpc_path(grpc_path).is_some_and(|r| {
            r.route_id == route_id
                && r.kind == EdgeRouteKind::GrpcStream
                && r.upstream_url == upstream_url
                && path_matches_prefix(grpc_path, &r.path_prefix)
                && !grpc_method_bypassed(r, grpc_path)
        })
    }

    fn is_grpc_route_non_tls_allowed(&self, route_id: &str, grpc_path: &str) -> bool {
        let Some(policy) = self.current_policy() else {
            return false;
        };
        policy.route_for_grpc_path(grpc_path).is_some_and(|r| {
            r.route_id == route_id
                && r.kind == EdgeRouteKind::GrpcStream
                && r.allow_direct_non_tls
                && path_matches_prefix(grpc_path, &r.path_prefix)
                && !grpc_method_bypassed(r, grpc_path)
        })
    }

    fn node_pubkey_hex(&self) -> &str {
        &self.node_pubkey_hex
    }

    fn current_policy(&self) -> Option<Arc<SignedEdgePolicy>> {
        let now_unix = chrono::Utc::now().timestamp();
        let guard = self.policy.read().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|p| p.document.expires_at_unix > now_unix)
            .cloned()
    }

    fn set_policy(&self, policy: SignedEdgePolicy) -> Result<()> {
        let mut guard = self.policy.write().unwrap_or_else(|e| e.into_inner());
        let mut wm_guard = self
            .policy_watermark
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(wm) = *wm_guard {
            if policy.document.policy_version < wm.policy_version {
                return Err(EdgeError::Policy(format!(
                    "refusing edge policy rollback: version {} < watermark {}",
                    policy.document.policy_version, wm.policy_version
                )));
            }
            if policy.document.policy_version == wm.policy_version
                && policy.document.issued_at_unix < wm.issued_at_unix
            {
                return Err(EdgeError::Policy(format!(
                    "refusing stale edge policy replay for version {} (issued_at {} < watermark {})",
                    policy.document.policy_version,
                    policy.document.issued_at_unix,
                    wm.issued_at_unix
                )));
            }
        }
        if let Some(cur) = guard.as_ref() {
            if policy.document.policy_version < cur.document.policy_version {
                return Err(EdgeError::Policy(format!(
                    "refusing edge policy rollback: version {} < current {}",
                    policy.document.policy_version, cur.document.policy_version
                )));
            }
            if policy.document.policy_version == cur.document.policy_version
                && policy.document.issued_at_unix < cur.document.issued_at_unix
            {
                return Err(EdgeError::Policy(format!(
                    "refusing stale edge policy replay for version {} (issued_at {} < {})",
                    policy.document.policy_version,
                    policy.document.issued_at_unix,
                    cur.document.issued_at_unix
                )));
            }
        }
        let next_wm = PolicyWatermark {
            policy_version: policy.document.policy_version,
            issued_at_unix: policy.document.issued_at_unix,
        };
        let wm_changed = wm_guard.is_none_or(|wm| {
            wm.policy_version != next_wm.policy_version
                || wm.issued_at_unix != next_wm.issued_at_unix
        });
        *wm_guard = Some(next_wm);
        let now_unix = chrono::Utc::now().timestamp();
        let signers_changed = match guard.as_ref() {
            None => true,
            Some(cur) => {
                cur.document.expires_at_unix <= now_unix
                    || cur.document.trust.response_signers != policy.document.trust.response_signers
            }
        };
        let refused_routes: Vec<&str> = policy
            .document
            .origins
            .iter()
            .filter(|r| {
                crate::policy::validate_route_origin(&r.upstream_url, self.allow_loopback_origins)
                    .is_err()
            })
            .map(|r| r.route_id.as_str())
            .collect();
        // Said once per policy, not on every poll that re-applies the same one.
        let is_new_policy = guard.as_ref().is_none_or(|cur| {
            cur.document.policy_version != policy.document.policy_version
                || cur.document.issued_at_unix != policy.document.issued_at_unix
        });
        if is_new_policy && !refused_routes.is_empty() {
            eprintln!(
                "warning: edge policy routes {refused_routes:?} point outside this node's trusted origin domains ({}); they will not be served (widen with --trust-origin-domain)",
                pipe_bittorrent::origin_trust::current().describe()
            );
        }
        let policy_max_cache_fraction_pct = policy.document.max_cache_fraction_pct;
        *guard = Some(Arc::new(policy));
        if signers_changed {
            // Bump `envelope_epoch` BEFORE releasing `self.policy` write lock so no concurrent
            // request can observe the new policy paired with the previous envelope epoch (without
            // invalidating witness-authenticated gateway sessions on `ws.0`).
            let mut ws = self
                .witness_state
                .write()
                .unwrap_or_else(|e| e.into_inner());
            ws.1 = ws.1.wrapping_add(1).max(1);
        }
        drop(wm_guard);
        drop(guard);
        if self.disk_cache_override_bytes.is_none() {
            let pct = policy_max_cache_fraction_pct.clamp(1, 50);
            let policy_cap = ((self.total_storage_budget_bytes as u128 * u128::from(pct)) / 100)
                .min(MAX_DISK_CACHE_CAP_BYTES as u128) as u64;
            self.cache
                .set_disk_max_bytes(policy_cap.min(self.local_disk_cache_cap_bytes));
        }
        if wm_changed {
            let cache_dir = self.cache_dir.clone();
            let wm_arc = self.policy_watermark.clone();
            let io_lock = self.watermark_io_lock.clone();
            let persist_latest = move || {
                let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
                let latest = *wm_arc.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(wm) = latest {
                    save_policy_watermark(&cache_dir, wm);
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(persist_latest);
            } else {
                persist_latest();
            }
        }
        self.grpc_hub.revoke_unauthorized_feeds();
        Ok(())
    }

    /// Re-verify the active loaded policy after a witness key-set update; drop the policy
    /// immediately if its signing witness key was revoked or rotated out.
    fn revalidate_loaded_policy(&self) {
        let ks = self.current_trusted_witnesses();
        let pq_pins = self.effective_pq_pins(&ks);
        let req_pq = require_pq_edge() || ks.requires_pq() || !pq_pins.is_empty();
        let now_unix = chrono::Utc::now().timestamp();
        let mut dropped = false;
        {
            let mut guard = self.policy.write().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = guard.as_ref() {
                if cur
                    .verify_with_pq_pins(
                        &ks.ed25519_pubkeys,
                        &pq_pins,
                        req_pq,
                        now_unix,
                        self.allow_loopback_origins,
                    )
                    .is_err()
                {
                    *guard = None;
                    // Bump `envelope_epoch` while holding `self.policy` write lock so any
                    // response verified under the dropped policy's `response_signers` during the
                    // JWKS refresh window cannot survive in RAM cache after revocation.
                    let mut ws = self
                        .witness_state
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    ws.1 = ws.1.wrapping_add(1).max(1);
                    dropped = true;
                }
            }
        }
        if dropped {
            self.grpc_hub.revoke_unauthorized_feeds();
        }
    }

    fn advertised_port(&self) -> u16 {
        let p = self.advertised_port.load(Ordering::Relaxed);
        if p != 0 {
            p
        } else {
            self.local_addr.port()
        }
    }

    fn status(&self) -> EdgeServerStatus {
        let pol = self.current_policy();
        EdgeServerStatus {
            running: true,
            listen_addr: self.local_addr.to_string(),
            edge_port: self.advertised_port(),
            tls_enabled: self.tls_enabled,
            tls_required: self.tls_required,
            policy_loaded: pol.is_some(),
            policy_version: pol.as_ref().map(|p| p.document.policy_version),
            rollout_mode: pol.as_ref().map(|p| p.document.rollout_mode.clone()),
            routes_count: pol.as_ref().map_or(0, |p| p.document.origins.len()),
            cache: self.cache.stats(),
            grpc: self.grpc_hub.stats(),
            sbpf_v1: self.sbpf.is_some(),
        }
    }
}

/// Live running Pipe Edge CDN HTTP/1.1 + HTTP/2 (`h2c`) server handle.
pub struct EdgeServerHandle {
    runtime: Arc<EdgeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    policy_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl EdgeServerHandle {
    /// Start the Pipe Edge server on `opts.bind_addr`.
    pub async fn start(opts: EdgeServerOptions) -> Result<Self> {
        let explicit_witnesses =
            pipe_bittorrent::manifest::has_explicit_ed25519_witness_pins(&opts.witness_keys);
        let initial_ks = if explicit_witnesses {
            TrustedWitnessKeySet::explicit(&opts.witness_keys)
        } else if !opts.api_url.is_empty() {
            TrustedWitnessKeySet::load_cached(&opts.cache_dir, &opts.api_url)
        } else {
            TrustedWitnessKeySet::default()
        };
        // Keep `initial_ks` separate from `PIPE_EDGE_PQ_WITNESS_KEYS` so a dedicated edge PQ pin
        // override never breaks JWKS Ed25519 refresh continuity while `effective_pq_pins` enforces
        // explicit PQ pins unconditionally across policy and envelope verification.
        let initial_pq_pins = if explicit_pq_edge_pins_configured() {
            trusted_pq_edge_witness_sha256()
        } else {
            initial_ks.pq_pubkey_sha256.clone()
        };
        let persisted_wm = load_policy_watermark(&opts.cache_dir);
        if let Some(ref pol) = opts.initial_policy {
            let now_unix = chrono::Utc::now().timestamp();
            let req_pq =
                require_pq_edge() || initial_ks.requires_pq() || !initial_pq_pins.is_empty();
            pol.verify_with_pq_pins(
                &initial_ks.ed25519_pubkeys,
                &initial_pq_pins,
                req_pq,
                now_unix,
                opts.allow_loopback_origins,
            )?;
            if let Some(wm) = persisted_wm {
                if pol.document.policy_version < wm.policy_version
                    || (pol.document.policy_version == wm.policy_version
                        && pol.document.issued_at_unix < wm.issued_at_unix)
                {
                    return Err(EdgeError::Policy(format!(
                        "refusing initial edge policy rollback below persisted watermark v{} ({})",
                        wm.policy_version, wm.issued_at_unix
                    )));
                }
            }
        }

        let listener = TcpListener::bind(opts.bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let local_disk_cache_cap_bytes = opts.effective_disk_cache_bytes();
        let initial_disk_cache_bytes = if opts.disk_cache_override_bytes.is_none() {
            if let Some(ref p) = opts.initial_policy {
                let pct = p.document.max_cache_fraction_pct.clamp(1, 50);
                let policy_cap = ((opts.total_storage_budget_bytes as u128 * u128::from(pct)) / 100)
                    .min(MAX_DISK_CACHE_CAP_BYTES as u128) as u64;
                policy_cap.min(local_disk_cache_cap_bytes)
            } else {
                local_disk_cache_cap_bytes
            }
        } else {
            local_disk_cache_cap_bytes
        };
        let cache = EdgeCache::open(
            &opts.cache_dir,
            opts.effective_ram_cache_bytes(),
            initial_disk_cache_bytes,
        )?;
        let initial_wm = opts
            .initial_policy
            .as_ref()
            .map(|p| PolicyWatermark {
                policy_version: p.document.policy_version,
                issued_at_unix: p.document.issued_at_unix,
            })
            .or(persisted_wm);
        if let Some(wm) = initial_wm {
            save_policy_watermark(&opts.cache_dir, wm);
        }
        let grpc_hub = GrpcFanoutHub::new(opts.node_key.clone(), opts.allow_loopback_origins)?;

        pipe_pq::tls::install_default();
        let mut http_builder = reqwest::Client::builder()
            .user_agent(format!("pipe-edge/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20));
        if opts.allow_loopback_origins {
            http_builder = http_builder.dns_resolver(Arc::new(LoopbackOrPublicDnsResolver));
        } else {
            http_builder = http_builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        let origin_http = http_builder.build()?;

        let (tls_cfg, tls_required) = match opts.tls_server_config.clone() {
            Some(explicit) => (explicit, true),
            None => (
                build_auto_node_pq_tls_server_config(&opts.node_key)?,
                require_edge_tls(),
            ),
        };
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let stream_router = crate::stream_router::StreamRouterState::new(
            opts.api_url.clone(),
            opts.node_key.clone(),
            opts.allow_loopback_origins,
            shutdown_tx.subscribe(),
        );
        let sbpf_enabled = !matches!(
            std::env::var("PIPE_EDGE_ENABLE_SBPF")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("0" | "false" | "FALSE" | "no" | "NO")
        );
        let sbpf = if sbpf_enabled {
            let rt = Arc::new(
                pipe_sbpf::SbpfRuntime::new(pipe_sbpf::NodeSbpfBudget::default())
                    .map_err(|e| EdgeError::Rejected(format!("init pipe-sbpf runtime: {e}")))?,
            );
            let mut loader_opts = pipe_sbpf::LazyElfLoaderOptions::new(
                opts.api_url.clone(),
                opts.cache_dir.join("sbpf"),
                opts.node_key.clone(),
            );
            loader_opts.allow_loopback = opts.allow_loopback_origins;
            let loader = Arc::new(
                pipe_sbpf::LazyElfLoader::new(loader_opts, rt.clone())
                    .map_err(|e| EdgeError::Rejected(format!("init pipe-sbpf loader: {e}")))?,
            );
            stream_router.set_sbpf(rt.clone(), loader.clone());
            Some((rt, loader))
        } else {
            None
        };
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
        let node_pubkey_hex = hex::encode(opts.node_key.verifying_key().to_bytes());
        let privacy_enabled = !matches!(
            std::env::var("PIPE_EDGE_ENABLE_PRIVACY")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("0" | "false" | "FALSE" | "no" | "NO")
        );
        let privacy_network = std::env::var("PIPE_PRIVACY_NETWORK").ok();
        let privacy_vk = if privacy_enabled {
            crate::privacy::load_edge_verifying_key(
                std::env::var("PIPE_PRIVACY_VK_FILE").ok().as_deref(),
                privacy_network.as_deref(),
                opts.allow_loopback_origins,
            )
            .map_err(EdgeError::Rejected)?
        } else {
            None
        };
        if privacy_enabled && privacy_vk.is_none() {
            eprintln!(
                "pipe-edge: privacy ring is off: set PIPE_PRIVACY_VK_FILE to enable it \
                 (PIPE_PRIVACY_NETWORK=devnet accepts the insecure public devnet key)"
            );
        }
        let privacy_ring = if let Some(vk) = privacy_vk {
            let endpoint_url = format!("http://{local_addr}");
            let default_program_id = std::env::var("PIPE_PRIVACY_PROGRAM_ID")
                .ok()
                .and_then(|s| hex::decode(s.trim()).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or([0x50u8; 32]);
            let privacy_network = privacy_network.unwrap_or_else(|| "devnet".to_string());
            pipe_privacy_ring::ceremony::ensure_non_devnet_vk_for_mainnet(&vk, &privacy_network)
                .map_err(|e| EdgeError::Rejected(format!("privacy VK policy rejected: {e}")))?;
            match crate::privacy::PrivacyEdgeState::new(
                default_program_id,
                opts.node_key.clone(),
                endpoint_url,
                vk,
                opts.allow_loopback_origins,
            ) {
                Ok(st) => {
                    let st = Arc::new(st);
                    if !opts.allow_loopback_origins || st.l1_client().is_some() {
                        st.set_note_journal_path(
                            opts.cache_dir.join("privacy").join("notes.jsonl"),
                        )
                        .map_err(EdgeError::Rejected)?;
                    }
                    if let Some(l1_client) = st.l1_client().cloned() {
                        let l1_cfg = st.l1_config().clone();
                        // Same error at most once a minute.
                        fn throttled_reporter() -> impl FnMut(&str, String) {
                            let mut last_error: Option<(String, Instant)> = None;
                            move |what: &str, e: String| {
                                let msg = format!("privacy L1 {what}: {e}");
                                let repeat = last_error.as_ref().is_some_and(|(m, at)| {
                                    *m == msg && at.elapsed() < Duration::from_secs(60)
                                });
                                if !repeat {
                                    eprintln!("pipe-edge: {msg}");
                                    last_error = Some((msg, Instant::now()));
                                }
                            }
                        }
                        // Indexing and submitting run as separate tasks: a long catch-up round
                        // must not hold back user transactions until they expire.
                        {
                            let st_bg = st.clone();
                            let l1_client = l1_client.clone();
                            let relayer_key = l1_cfg.relayer_keypair.clone();
                            let poll = Duration::from_millis(l1_cfg.poll_interval_ms);
                            let mut l1_stop = shutdown_tx.subscribe();
                            tokio::spawn(async move {
                                let mut report = throttled_reporter();
                                loop {
                                    let mut wait = poll;
                                    match st_bg.sync_from_l1_once(&l1_client).await {
                                        Ok(r) => {
                                            let mut more = !r.caught_up;
                                            match st_bg.sync_note_board(&l1_client).await {
                                                Ok(more_notes) => more |= more_notes,
                                                Err(e) => report("note index", e),
                                            }
                                            if let Some(key) = &relayer_key {
                                                let done =
                                                    st_bg.publish_notes_to_l1(&l1_client, key);
                                                if let Err(e) = done.await {
                                                    report("note publication", e);
                                                }
                                            }
                                            let failed = r.fetch_error.is_some();
                                            if let Some(e) = r.fetch_error {
                                                report("sync", e);
                                            }
                                            if more && !failed {
                                                wait = Duration::ZERO;
                                            } else {
                                                st_bg.fetch_missing_notes_from_peers().await;
                                            }
                                        }
                                        Err(e) => report("sync", e),
                                    }
                                    tokio::select! {
                                        _ = tokio::time::sleep(wait) => {}
                                        _ = l1_stop.changed() => break,
                                    }
                                }
                            });
                        }
                        if let Some(relayer_key) = l1_cfg.relayer_keypair.clone() {
                            let st_bg = st.clone();
                            let flush = Duration::from_millis(l1_cfg.exit_flush_interval_ms);
                            let mut l1_stop = shutdown_tx.subscribe();
                            tokio::spawn(async move {
                                let mut report = throttled_reporter();
                                loop {
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_millis()
                                        as u64;
                                    if let Err(e) = st_bg
                                        .flush_exit_batch_to_l1(&l1_client, &relayer_key, now_ms)
                                        .await
                                    {
                                        report("submit", e);
                                    }
                                    tokio::select! {
                                        _ = tokio::time::sleep(flush) => {}
                                        _ = l1_stop.changed() => break,
                                    }
                                }
                            });
                        }
                    }
                    if let (Some(interval_ms), Some(peers_raw)) = (
                        std::env::var("PIPE_PRIVACY_COVER_INTERVAL_MS")
                            .ok()
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .filter(|&ms| ms >= 1_000),
                        std::env::var("PIPE_PRIVACY_COVER_PEERS")
                            .ok()
                            .filter(|s| !s.trim().is_empty()),
                    ) {
                        let peer_urls: Vec<String> = peers_raw
                            .split(',')
                            .map(|s| s.trim().trim_end_matches('/').to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if peer_urls.len() >= pipe_privacy_ring::onion::MIN_MIX_HOPS {
                            let st_cov = st.clone();
                            let allow_local = opts.allow_loopback_origins;
                            let mut cov_stop = shutdown_tx.subscribe();
                            tokio::spawn(async move {
                                let http = reqwest::Client::builder()
                                    .no_proxy()
                                    .redirect(reqwest::redirect::Policy::none())
                                    .timeout(Duration::from_secs(10))
                                    .build()
                                    .ok();
                                let Some(http) = http else { return };
                                loop {
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                                        _ = cov_stop.changed() => break,
                                    }
                                    let mut hops = Vec::new();
                                    for u in peer_urls
                                        .iter()
                                        .take(pipe_privacy_ring::onion::MAX_MIX_HOPS)
                                    {
                                        if let Ok(resp) = http
                                            .get(format!("{u}/_pipe/privacy/v1/capability"))
                                            .send()
                                            .await
                                        {
                                            if let Ok(cap) = resp.json::<serde_json::Value>().await
                                            {
                                                if let (Some(x), Some(ml), Some(dsa)) = (
                                                    cap["mix_x25519_pubkey_hex"].as_str(),
                                                    cap["mix_mlkem768_pubkey_hex"].as_str(),
                                                    cap["mix_mldsa65_pubkey_sha256"].as_str(),
                                                ) {
                                                    hops.push(
                                                        pipe_privacy_ring::onion::MixNodeDescriptor {
                                                            endpoint_url: u.clone(),
                                                            x25519_pubkey_hex: x.to_string(),
                                                            mlkem768_pubkey_hex: ml.to_string(),
                                                            mldsa65_pubkey_sha256: dsa.to_string(),
                                                            operator_id: cap["operator_id"]
                                                                .as_str()
                                                                .unwrap_or_default()
                                                                .to_string(),
                                                            vk_sha256: cap["vk_sha256"]
                                                                .as_str()
                                                                .unwrap_or_default()
                                                                .to_string(),
                                                            l1_relayer_pubkey_hex: cap
                                                                ["l1_relayer_pubkey_hex"]
                                                                .as_str()
                                                                .unwrap_or_default()
                                                                .to_string(),
                                                        },
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    if hops.len() >= pipe_privacy_ring::onion::MIN_MIX_HOPS {
                                        let pol = if allow_local
                                            && hops.iter().all(|h| {
                                                h.endpoint_url.starts_with("http://127.0.0.1")
                                                    || h.endpoint_url
                                                        .starts_with("http://localhost")
                                            }) {
                                            pipe_privacy_ring::onion::RouteDiversityPolicy::AllowLocalTest
                                        } else {
                                            pipe_privacy_ring::onion::RouteDiversityPolicy::StrictMultiOperator
                                        };
                                        let _ = st_cov.send_cover_packet(&hops, pol).await;
                                    }
                                }
                            });
                        }
                    }
                    Some(st)
                }
                Err(e) => {
                    eprintln!("pipe-edge: privacy ring disabled: {e}");
                    None
                }
            }
        } else {
            None
        };
        let runtime = Arc::new(EdgeRuntime {
            local_addr,
            advertised_port: AtomicU16::new(local_addr.port()),
            tls_enabled: true,
            tls_required,
            api_url: opts.api_url.clone(),
            cache_dir: opts.cache_dir.clone(),
            explicit_witnesses,
            witness_state: RwLock::new((1u64, 1u64, Arc::new(initial_ks))),
            node_key: opts.node_key,
            node_pubkey_hex,
            upload_limiter: opts.upload_limiter,
            allow_loopback_origins: opts.allow_loopback_origins,
            policy: RwLock::new(opts.initial_policy.map(Arc::new)),
            policy_watermark: Arc::new(Mutex::new(initial_wm)),
            watermark_io_lock: Arc::new(Mutex::new(())),
            total_storage_budget_bytes: opts.total_storage_budget_bytes,
            disk_cache_override_bytes: opts.disk_cache_override_bytes,
            local_disk_cache_cap_bytes,
            cache,
            grpc_hub: grpc_hub.clone(),
            stream_router,
            sbpf,
            privacy_ring,
            origin_http,
            ip_limiter: IpRateLimiter::new(),
            origin_fill_limiter: OriginFillLimiter::new(),
            request_bytes: ResponseByteBudget::with_limits(
                MAX_INFLIGHT_REQUEST_BYTES_GLOBAL,
                MAX_INFLIGHT_REQUEST_BYTES_ANONYMOUS,
                MAX_INFLIGHT_REQUEST_BYTES_PER_IP,
                MAX_INFLIGHT_REQUEST_BYTES_PER_GATEWAY,
            ),
            gateway_hello_bytes: ResponseByteBudget::with_limits(
                MAX_INFLIGHT_HELLO_BYTES_GLOBAL,
                MAX_INFLIGHT_HELLO_BYTES_ANONYMOUS,
                MAX_INFLIGHT_HELLO_BYTES_PER_IP,
                MAX_INFLIGHT_HELLO_BYTES_PER_GATEWAY,
            ),
            response_bytes: ResponseByteBudget::new(),
            grpc_stream_bytes: ResponseByteBudget::with_limits(
                MAX_INFLIGHT_GRPC_STREAM_BYTES_GLOBAL,
                MAX_INFLIGHT_GRPC_STREAM_BYTES_ANONYMOUS,
                MAX_INFLIGHT_GRPC_STREAM_BYTES_PER_IP,
                MAX_INFLIGHT_GRPC_STREAM_BYTES_PER_GATEWAY,
            ),
            origin_fill_bytes: ResponseByteBudget::new(),
            health_sign_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HEALTH_PQ_SIGNS)),
            gateway_hello_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_GATEWAY_HELLO_VERIFIES)),
            rpc_classify_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_RPC_CLASSIFIES)),
            envelope_verify_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_ENVELOPE_VERIFIES)),
            gateway_sessions: Mutex::new(HashMap::new()),
            gateway_ips: Mutex::new(HashMap::new()),
            last_witness_rotation: Mutex::new(None),
            gateway_auth_failures: Mutex::new(HashMap::new()),
        });
        {
            let rt_weak = Arc::downgrade(&runtime);
            grpc_hub.set_policy_checker(Arc::new(move |route_id, upstream_url, grpc_path| {
                rt_weak.upgrade().is_some_and(|rt| {
                    rt.is_grpc_route_authorized(route_id, upstream_url, grpc_path)
                })
            }));
        }

        // Background witness-signed policy + zero-ceremony HTTPS PQ-TLS JWKS refresh loop
        let rt_pol = runtime.clone();
        let mut pol_stop = shutdown_tx.subscribe();
        let verbose = opts.verbose;
        let policy_task = tokio::spawn(async move {
            let jwks_client = (!rt_pol.api_url.is_empty()
                && validate_origin_url(&rt_pol.api_url, rt_pol.allow_loopback_origins).is_ok())
            .then(|| CatalogClient::new(&rt_pol.api_url).ok())
            .flatten();
            let mut persisted_ok = false;
            loop {
                if !rt_pol.api_url.is_empty() {
                    if !rt_pol.explicit_witnesses {
                        if let Some(cat) = jwks_client.as_ref() {
                            // Fetch raw live JWKS directly (without `PIPE_BT_PQ_WITNESS_KEYS`
                            // overwriting `synced.pq_pubkey_sha256`) so explicit PQ env overrides
                            // never break Ed25519 JWKS rotation continuity while
                            // `effective_pq_pins` enforces explicit PQ pins unconditionally.
                            if let Ok(synced) = cat.fetch_trusted_witness_key_set().await {
                                let prev_ks = rt_pol.current_trusted_witnesses();
                                if let Some(accepted) = synced.accept_live_refresh(&prev_ks) {
                                    let unchanged = *prev_ks == accepted;
                                    let floor_advanced =
                                        accepted.keyset_issued_at > prev_ks.keyset_issued_at;
                                    let cache_rejected =
                                        if unchanged && !floor_advanced && persisted_ok {
                                            false
                                        } else {
                                            let accepted_io = accepted.clone();
                                            let cache_dir = rt_pol.cache_dir.clone();
                                            let api_url = rt_pol.api_url.clone();
                                            match tokio::task::spawn_blocking(move || {
                                                accepted_io.save_cached(&cache_dir, &api_url)
                                            })
                                            .await
                                            {
                                                Ok(Ok(())) => {
                                                    persisted_ok = true;
                                                    false
                                                }
                                                Ok(Err(
                                                    pipe_bittorrent::error::BtError::Witness(_),
                                                )) => true,
                                                Ok(Err(_)) | Err(_) => {
                                                    persisted_ok = false;
                                                    false
                                                }
                                            }
                                        };
                                    let rotated_from = if !cache_rejected
                                        && (!unchanged || floor_advanced)
                                    {
                                        let mut w = rt_pol
                                            .witness_state
                                            .write()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if *w.2 != accepted {
                                            let prev_epoch = w.0;
                                            w.0 = w.0.wrapping_add(1).max(1);
                                            w.1 = w.1.wrapping_add(1).max(1);
                                            w.2 = Arc::new(accepted);
                                            Some(prev_epoch)
                                        } else if accepted.keyset_issued_at > w.2.keyset_issued_at {
                                            w.2 = Arc::new(accepted);
                                            None
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(prev_epoch) = rotated_from {
                                        *rt_pol
                                            .last_witness_rotation
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) =
                                            Some((Instant::now(), prev_epoch));
                                        rt_pol.revalidate_loaded_policy();
                                    }
                                }
                            }
                        }
                    }
                    let ks = rt_pol.current_trusted_witnesses();
                    let pq_pins = rt_pol.effective_pq_pins(&ks);
                    let req_pq = require_pq_edge() || ks.requires_pq() || !pq_pins.is_empty();
                    match fetch_verified_policy_with_pq(
                        &rt_pol.api_url,
                        &ks.ed25519_pubkeys,
                        &pq_pins,
                        req_pq,
                        rt_pol.allow_loopback_origins,
                    )
                    .await
                    {
                        Ok(pol) => {
                            if let Err(err) = rt_pol.set_policy(pol) {
                                if verbose {
                                    eprintln!("pipe edge policy rollback rejected: {err}");
                                }
                            }
                        }
                        Err(err) if verbose => {
                            eprintln!("pipe edge policy sync skipped: {err}");
                        }
                        Err(_) => {}
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(POLICY_POLL_INTERVAL) => {}
                    _ = pol_stop.changed() => break,
                }
            }
        });

        let rt_acc = runtime.clone();
        let conn_sem = Arc::new(Semaphore::new(MAX_EDGE_CONNS));
        let anon_conn_sem = Arc::new(Semaphore::new(MAX_EDGE_CONNS_ANONYMOUS));
        let health_overflow_sem = Arc::new(Semaphore::new(MAX_EDGE_HEALTH_OVERFLOW_CONNS));
        let ip_conns: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let health_ip_conns: Arc<Mutex<HashMap<IpAddr, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let (mut stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let is_known_gateway = rt_acc.is_gateway_ip_for_conn_admission(peer_addr.ip());
                let max_conns = if is_known_gateway {
                    MAX_EDGE_CONNS_PER_GATEWAY_IP
                } else {
                    MAX_EDGE_CONNS_PER_IP
                };
                let Some(ip_guard) =
                    EdgeIpConnGuard::try_acquire(&ip_conns, peer_addr.ip(), max_conns)
                else {
                    drop(stream);
                    continue;
                };
                // Anonymous clients share `MAX_EDGE_CONNS_ANONYMOUS` (192 of 256) so direct
                // floods always leave 64 connection slots reserved for authenticated gateway IPs
                // (plus dedicated health-probe overflow slots for Tier-1 health checks).
                let need_anon_permit = !is_known_gateway && !peer_addr.ip().is_loopback();
                let data_permits = if need_anon_permit {
                    match anon_conn_sem.clone().try_acquire_owned() {
                        Ok(ap) => match conn_sem.clone().try_acquire_owned() {
                            Ok(cp) => Some((cp, Some(ap))),
                            Err(_) => {
                                drop(ap);
                                None
                            }
                        },
                        Err(_) => None,
                    }
                } else {
                    conn_sem
                        .clone()
                        .try_acquire_owned()
                        .ok()
                        .map(|cp| (cp, None))
                };
                let (permit, anon_permit, health_ip_guard, health_only) = match data_permits {
                    Some((cp, ap)) => (cp, ap, None, false),
                    None => {
                        // Never allow an anonymous IP that already holds active data connections
                        // to also consume `health_overflow_sem` and starve Tier-1 health probes /
                        // cold-start gateway `hello`s during a flood.
                        if !is_known_gateway && ip_guard.current_count() > 1 {
                            drop(ip_guard);
                            drop(stream);
                            continue;
                        }
                        let Some(h_ip) = EdgeIpConnGuard::try_acquire(
                            &health_ip_conns,
                            peer_addr.ip(),
                            MAX_EDGE_HEALTH_CONNS_PER_IP,
                        ) else {
                            drop(ip_guard);
                            drop(stream);
                            continue;
                        };
                        match health_overflow_sem.clone().try_acquire_owned() {
                            Ok(p) => (p, None, Some(h_ip), true),
                            Err(_) => {
                                drop(h_ip);
                                drop(ip_guard);
                                drop(stream);
                                continue;
                            }
                        }
                    }
                };
                let rt_conn = rt_acc.clone();
                let acceptor_conn = tls_acceptor.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ip_guard = ip_guard;
                    let _health_ip_guard = health_ip_guard;
                    let _anon_permit = anon_permit;
                    let _permit = permit;
                    let conn_future = async move {
                        let force_tls = rt_conn.tls_required;
                        let conn_tracker = Arc::new(ConnStreamTracker::default());
                        let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                        builder
                            .http1()
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(EDGE_HEADER_READ_TIMEOUT)
                            .max_buf_size(64 * 1024)
                            .keep_alive(!health_only);
                        builder
                            .http2()
                            .timer(hyper_util::rt::TokioTimer::new())
                            .initial_stream_window_size(4 * 1024 * 1024)
                            .initial_connection_window_size(16 * 1024 * 1024)
                            .max_frame_size(64 * 1024)
                            .max_send_buf_size(512 * 1024)
                            .max_concurrent_streams(if health_only {
                                1
                            } else {
                                MAX_EDGE_H2_CONCURRENT_STREAMS
                            })
                            .keep_alive_interval(Duration::from_secs(30))
                            .keep_alive_timeout(EDGE_H2_KEEPALIVE_TIMEOUT);

                        let (use_tls, prefixed_stream) = if force_tls {
                            (
                                true,
                                PrefixedTcpStream {
                                    prefix: [0u8; 2],
                                    pos: 0,
                                    len: 0,
                                    inner: stream,
                                },
                            )
                        } else {
                            // SECURITY: Read up to 2 bytes within a strict deadline instead of
                            // peeking, closing immediately on timeout/EOF/error so 0-byte idle
                            // sockets NEVER fall through into an unbounded HTTP/2 connection.
                            let mut head = [0u8; 2];
                            let detect_timeout = if health_only {
                                Duration::from_secs(1)
                            } else {
                                Duration::from_secs(5)
                            };
                            let read_res =
                                tokio::time::timeout(detect_timeout, stream.read_exact(&mut head))
                                    .await;
                            let Ok(Ok(_)) = read_res else {
                                return;
                            };
                            let is_tls = head[0] == 0x16 && head[1] == 0x03;
                            (
                                is_tls,
                                PrefixedTcpStream {
                                    prefix: head,
                                    pos: 0,
                                    len: 2,
                                    inner: stream,
                                },
                            )
                        };
                        let conn_is_tls = use_tls;
                        let tracker_for_svc = conn_tracker.clone();
                        let upload_rate_bps = rt_conn.upload_limiter.rate_bps();
                        let health_done = health_only.then(|| Arc::new(tokio::sync::Notify::new()));
                        let health_done_svc = health_done.clone();
                        if use_tls {
                            let tls_timeout = if health_only {
                                Duration::from_secs(2)
                            } else {
                                Duration::from_secs(10)
                            };
                            if let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                tls_timeout,
                                acceptor_conn.accept(prefixed_stream),
                            )
                            .await
                            {
                                let client_mtls_pubkey: Option<[u8; 32]> = tls_stream
                                    .get_ref()
                                    .1
                                    .peer_certificates()
                                    .and_then(|certs| certs.first())
                                    .and_then(|leaf| {
                                        pipe_pq::tls::extract_ed25519_spki_pubkey(leaf.as_ref())
                                    });
                                let service = service_fn(move |req: Request<Incoming>| {
                                    let rt = rt_conn.clone();
                                    let tracker = tracker_for_svc.clone();
                                    let done_notify = health_done_svc.clone();
                                    async move {
                                        let guard = ActiveRequestGuard::enter(&tracker);
                                        let resp = handle_edge_request(
                                            rt,
                                            peer_addr,
                                            conn_is_tls,
                                            client_mtls_pubkey,
                                            health_only,
                                            req,
                                            guard,
                                        )
                                        .await;
                                        if let Some(n) = done_notify {
                                            n.notify_one();
                                        }
                                        Ok::<_, std::convert::Infallible>(resp)
                                    }
                                });
                                let io = TokioIo::new(GuardedEdgeIo::new_with_rate(
                                    tls_stream,
                                    conn_tracker.clone(),
                                    upload_rate_bps,
                                ));
                                let conn = builder.serve_connection(io, service);
                                if let Some(done) = health_done {
                                    tokio::pin!(conn);
                                    tokio::select! {
                                        _ = conn.as_mut() => {}
                                        _ = done.notified() => {
                                            conn.as_mut().graceful_shutdown();
                                            let _ = conn.await;
                                        }
                                    }
                                } else {
                                    let _ = conn.await;
                                }
                            }
                        } else {
                            let service = service_fn(move |req: Request<Incoming>| {
                                let rt = rt_conn.clone();
                                let tracker = tracker_for_svc.clone();
                                let done_notify = health_done_svc.clone();
                                async move {
                                    let guard = ActiveRequestGuard::enter(&tracker);
                                    let resp = handle_edge_request(
                                        rt,
                                        peer_addr,
                                        conn_is_tls,
                                        None,
                                        health_only,
                                        req,
                                        guard,
                                    )
                                    .await;
                                    if let Some(n) = done_notify {
                                        n.notify_one();
                                    }
                                    Ok::<_, std::convert::Infallible>(resp)
                                }
                            });
                            let io = TokioIo::new(GuardedEdgeIo::new_with_rate(
                                prefixed_stream,
                                conn_tracker.clone(),
                                upload_rate_bps,
                            ));
                            let conn = builder.serve_connection(io, service);
                            if let Some(done) = health_done {
                                tokio::pin!(conn);
                                tokio::select! {
                                    _ = conn.as_mut() => {}
                                    _ = done.notified() => {
                                        conn.as_mut().graceful_shutdown();
                                        let _ = conn.await;
                                    }
                                }
                            } else {
                                let _ = conn.await;
                            }
                        }
                    };
                    let shutdown_fut = async move {
                        let _ = conn_shutdown.wait_for(|&stopped| stopped).await;
                    };
                    tokio::select! {
                        _ = shutdown_fut => {}
                        _ = async {
                            if health_only {
                                let _ =
                                    tokio::time::timeout(EDGE_HEALTH_CONN_TIMEOUT, conn_future)
                                        .await;
                            } else {
                                conn_future.await;
                            }
                        } => {}
                    }
                });
            }
        });

        Ok(Self {
            runtime,
            shutdown_tx,
            accept_task: Mutex::new(Some(accept_task)),
            policy_task: Mutex::new(Some(policy_task)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.runtime.local_addr
    }

    pub fn edge_port(&self) -> u16 {
        self.runtime.advertised_port()
    }

    pub fn privacy_ring_state(&self) -> Option<Arc<crate::privacy::PrivacyEdgeState>> {
        self.runtime.privacy_ring.clone()
    }

    /// Update the externally advertised TCP port (e.g. after IPv4 NAT-PMP/UPnP remapping) so
    /// `/_pipe/edge/health` signs the exact external port advertised in signed heartbeats.
    /// Passing `0` resets to the local bound TCP port.
    pub fn set_advertised_port(&self, external_port: u16) {
        let effective = if external_port != 0 {
            external_port
        } else {
            self.runtime.local_addr.port()
        };
        self.runtime
            .advertised_port
            .store(effective, Ordering::Relaxed);
    }

    pub fn status(&self) -> EdgeServerStatus {
        self.runtime.status()
    }

    /// Immediately flush any verified client-countersigned `DeliveryReceipt`s to Lattice.
    pub async fn flush_stream_receipts(&self) {
        self.runtime.stream_router.flush_pending_receipts().await;
    }

    /// Count of client-countersigned `DeliveryReceipt`s verified by this edge node.
    pub fn stream_receipts_verified(&self) -> u64 {
        self.runtime.stream_router.receipts_verified_count()
    }

    /// Count of verified `DeliveryReceipt`s successfully flushed to Lattice.
    pub fn stream_receipts_flushed(&self) -> u64 {
        self.runtime.stream_router.receipts_flushed_count()
    }

    /// Manually inject a verified policy (e.g. during tests or immediate refresh).
    pub fn update_policy(&self, policy: SignedEdgePolicy) -> Result<()> {
        let now_unix = chrono::Utc::now().timestamp();
        let ks = self.runtime.current_trusted_witnesses();
        let pq_pins = self.runtime.effective_pq_pins(&ks);
        let req_pq = require_pq_edge() || ks.requires_pq() || !pq_pins.is_empty();
        policy.verify_with_pq_pins(
            &ks.ed25519_pubkeys,
            &pq_pins,
            req_pq,
            now_unix,
            self.runtime.allow_loopback_origins,
        )?;
        self.runtime.set_policy(policy)?;
        Ok(())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.runtime.grpc_hub.shutdown();
        if let Some(t) = self
            .accept_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            t.abort();
        }
        if let Some(t) = self
            .policy_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            t.abort();
        }
    }
}

impl Drop for EdgeServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn has_private_auth_headers(headers: &HeaderMap) -> bool {
    headers.contains_key(http::header::AUTHORIZATION)
        || headers.contains_key(http::header::PROXY_AUTHORIZATION)
        || headers.contains_key(http::header::COOKIE)
        || headers.contains_key("x-api-key")
        || headers.contains_key("x-token")
}

#[derive(Debug)]
enum IncomingBodyError {
    Overloaded(String),
    Invalid(String),
}

async fn read_bounded_incoming_body_budgeted(
    headers: &HeaderMap,
    body: Incoming,
    limit: usize,
    budget: &ResponseByteBudget,
    who: ClientKey,
) -> std::result::Result<(Bytes, ResponseByteGuard), IncomingBodyError> {
    if let Some(cl) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > limit {
            return Err(IncomingBodyError::Invalid(format!(
                "request body exceeds {limit} byte limit"
            )));
        }
        if !budget.has_headroom(who, cl) {
            return Err(IncomingBodyError::Overloaded(
                "in-flight request body memory budget saturated".into(),
            ));
        }
    }
    let mut guard = budget.empty_guard(who);
    let bytes = tokio::time::timeout(EDGE_BODY_READ_TIMEOUT, async {
        let mut collected = bytes::BytesMut::new();
        let mut body = body;
        while let Some(frame) = body.frame().await {
            let frame =
                frame.map_err(|e| IncomingBodyError::Invalid(format!("body read error: {e}")))?;
            if let Some(data) = frame.data_ref() {
                if collected.len().saturating_add(data.len()) > limit {
                    return Err(IncomingBodyError::Invalid(format!(
                        "request body exceeds {limit} byte limit"
                    )));
                }
                if !guard.try_grow(data.len()) {
                    return Err(IncomingBodyError::Overloaded(
                        "in-flight request body memory budget saturated".into(),
                    ));
                }
                collected.extend_from_slice(data);
            }
        }
        Ok(collected.freeze())
    })
    .await
    .map_err(|_| IncomingBodyError::Invalid("request body read timed out".into()))??;
    Ok((bytes, guard))
}

/// Read only the first complete 5-byte length-prefixed gRPC message from a streaming gRPC
/// request body (such as bidirectional Yellowstone `/geyser.Geyser/Subscribe`) without waiting
/// for HTTP/2 `END_STREAM`. Returns `(first_frame, budget_guard, remaining_incoming_if_open)`.
async fn read_first_grpc_frame_budgeted(
    headers: &HeaderMap,
    mut body: Incoming,
    limit: usize,
    budget: &ResponseByteBudget,
    who: ClientKey,
) -> std::result::Result<(Bytes, ResponseByteGuard, Option<Incoming>), IncomingBodyError> {
    if let Some(cl) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > limit {
            return Err(IncomingBodyError::Invalid(format!(
                "request body exceeds {limit} byte limit"
            )));
        }
        if !budget.has_headroom(who, cl) {
            return Err(IncomingBodyError::Overloaded(
                "in-flight request body memory budget saturated".into(),
            ));
        }
    }
    let mut guard = budget.empty_guard(who);
    let (bytes, remaining) = tokio::time::timeout(EDGE_BODY_READ_TIMEOUT, async {
        let mut collected = bytes::BytesMut::new();
        while let Some(frame) = body.frame().await {
            let frame =
                frame.map_err(|e| IncomingBodyError::Invalid(format!("body read error: {e}")))?;
            if let Some(data) = frame.data_ref() {
                if collected.len().saturating_add(data.len()) > limit {
                    return Err(IncomingBodyError::Invalid(format!(
                        "request body exceeds {limit} byte limit"
                    )));
                }
                if !guard.try_grow(data.len()) {
                    return Err(IncomingBodyError::Overloaded(
                        "in-flight request body memory budget saturated".into(),
                    ));
                }
                collected.extend_from_slice(data);
                if collected.len() >= 5 && collected[0] <= 1 {
                    let msg_len = u32::from_be_bytes([
                        collected[1],
                        collected[2],
                        collected[3],
                        collected[4],
                    ]) as usize;
                    let Some(frame_total) = 5usize.checked_add(msg_len) else {
                        return Err(IncomingBodyError::Invalid(format!(
                            "request body exceeds {limit} byte limit"
                        )));
                    };
                    if frame_total > limit {
                        return Err(IncomingBodyError::Invalid(format!(
                            "request body exceeds {limit} byte limit"
                        )));
                    }
                    if collected.len() >= frame_total {
                        let first_frame = collected.split_to(frame_total).freeze();
                        return Ok((first_frame, Some(body)));
                    }
                }
            }
        }
        Ok((collected.freeze(), None))
    })
    .await
    .map_err(|_| IncomingBodyError::Invalid("request body read timed out".into()))??;
    Ok((bytes, guard, remaining))
}

#[cfg(test)]
async fn read_bounded_incoming_body(body: Incoming, limit: usize) -> Result<Bytes> {
    tokio::time::timeout(EDGE_BODY_READ_TIMEOUT, async move {
        let mut collected = bytes::BytesMut::new();
        let mut body = body;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| EdgeError::Rejected(format!("body read error: {e}")))?;
            if let Some(data) = frame.data_ref() {
                if collected.len().saturating_add(data.len()) > limit {
                    return Err(EdgeError::Rejected(format!(
                        "request body exceeds {limit} byte limit"
                    )));
                }
                collected.extend_from_slice(data);
            }
        }
        Ok(collected.freeze())
    })
    .await
    .map_err(|_| EdgeError::Rejected("request body read timed out".into()))?
}

async fn handle_edge_request(
    rt: Arc<EdgeRuntime>,
    peer_addr: SocketAddr,
    conn_is_tls: bool,
    client_mtls_pubkey: Option<[u8; 32]>,
    health_only: bool,
    req: Request<Incoming>,
    req_guard: ActiveRequestGuard,
) -> Response<BoxBody> {
    let skip_gateway_auth = (req.method() == Method::GET
        && req.uri().path() == "/_pipe/edge/health")
        || (req.method() == Method::POST && req.uri().path() == GATEWAY_HELLO_PATH);
    let (caller, gateway_unknown) = if skip_gateway_auth {
        (ClientKey::Ip(peer_addr.ip()), false)
    } else {
        rt.classify_caller(peer_addr.ip(), conn_is_tls, req.headers())
    };
    let mut resp = handle_edge_request_as(
        rt,
        peer_addr,
        caller,
        conn_is_tls,
        client_mtls_pubkey,
        health_only,
        req,
        req_guard,
    )
    .await;
    if gateway_unknown {
        resp.headers_mut()
            .insert(HDR_GATEWAY_AUTH_STATUS, HeaderValue::from_static("unknown"));
    }
    resp
}

/// `POST /_pipe/edge/gateway/hello`: a gateway presents its witness-signed credential.
async fn handle_gateway_hello(
    rt: &Arc<EdgeRuntime>,
    peer_ip: IpAddr,
    conn_is_tls: bool,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    if !EdgeRuntime::gateway_auth_transport_ok(peer_ip, conn_is_tls) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "gateway_tls_required", "message": "Gateway credentials are only accepted over TLS"}),
        );
    }
    // Verifying a credential costs an ML-DSA-65 verification; charge it to its own dedicated
    // per-IP bucket so in-flight gateway requests or anonymous cache misses never self-lockout
    // gateway re-authentication after a restart or witness rotation.
    if !rt.ip_limiter.allow_hello(peer_ip) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "edge_rate_limited", "message": "Too many gateway credential presentations"}),
        );
    }
    let gateway_auth_hdr = req.headers().get(HDR_GATEWAY_AUTH).cloned();
    let (parts, incoming) = req.into_parts();
    // Isolate `/gateway/hello` request-body buffering from public data-route `request_bytes`, and
    // charge known gateway IPs (including during the post-witness-rotation grace window) against a
    // gateway-tier key so anonymous floods cannot block gateway re-authentication.
    let hello_client_key = if rt.is_gateway_ip_for_conn_admission(peer_ip) {
        let digest = pipe_pq::sha256(canonical_exact_ip(peer_ip).to_string().as_bytes());
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest[..8]);
        ClientKey::Gateway(id)
    } else {
        ClientKey::Ip(peer_ip)
    };
    let (body, req_body_guard) = match read_bounded_incoming_body_budgeted(
        &parts.headers,
        incoming,
        MAX_GATEWAY_CREDENTIAL_BYTES,
        &rt.gateway_hello_bytes,
        hello_client_key,
    )
    .await
    {
        Ok(pair) => pair,
        Err(IncomingBodyError::Overloaded(msg)) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_overloaded", "message": msg}),
            );
        }
        Err(IncomingBodyError::Invalid(_)) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "gateway_credential_rejected", "message": "unreadable or oversized credential"}),
            );
        }
    };
    let Ok(cred) = serde_json::from_slice::<GatewayCredential>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "gateway_credential_rejected", "message": "malformed credential"}),
        );
    };
    drop((body, req_body_guard));
    let now_ms = chrono::Utc::now().timestamp_millis();
    // Fast-path: if this exact credential is already live under the active witness epoch, avoid
    // spending a `spawn_blocking` ML-DSA-65 verify on repeated presentations/replays.
    if let Some(expires_at_ms) = rt.cached_gateway_credential_expiry(&cred, now_ms) {
        if let Some(auth_val) = gateway_auth_hdr {
            let mut auth_headers = HeaderMap::new();
            auth_headers.insert(HDR_GATEWAY_AUTH, auth_val);
            let _ = rt.classify_caller(peer_ip, conn_is_tls, &auth_headers);
        }
        return json_response(
            StatusCode::OK,
            json!({"ok": true, "expires_at_ms": expires_at_ms}),
        );
    }
    let Ok(hello_permit) = rt.gateway_hello_sem.clone().try_acquire_owned() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "edge_busy", "message": "Too many concurrent gateway credential verifications"}),
        );
    };
    let rt_bg = Arc::clone(rt);
    // Move `hello_permit` INSIDE `spawn_blocking` so HTTP/2 `RST_STREAM` cancellations cannot
    // release the permit early and flood Tokio's blocking pool with ML-DSA-65 verifications.
    let accepted = tokio::task::spawn_blocking(move || {
        let _hello_permit = hello_permit;
        rt_bg.accept_gateway_credential(peer_ip, &cred, now_ms)
    })
    .await;
    match accepted {
        Ok(Ok(expires_at_ms)) => {
            if let Some(auth_val) = gateway_auth_hdr {
                let mut auth_headers = HeaderMap::new();
                auth_headers.insert(HDR_GATEWAY_AUTH, auth_val);
                let _ = rt.classify_caller(peer_ip, conn_is_tls, &auth_headers);
            }
            json_response(
                StatusCode::OK,
                json!({"ok": true, "expires_at_ms": expires_at_ms}),
            )
        }
        Ok(Err(err)) => json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "gateway_credential_rejected", "message": err.to_string()}),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "gateway_credential_rejected", "message": format!("credential verification task failed: {err}")}),
        ),
    }
}

struct StreamRouterGuardBody {
    inner: BoxBody,
    _guard: ActiveRequestGuard,
}

impl hyper::body::Body for StreamRouterGuardBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_edge_request_as(
    rt: Arc<EdgeRuntime>,
    peer_addr: SocketAddr,
    caller: ClientKey,
    conn_is_tls: bool,
    client_mtls_pubkey: Option<[u8; 32]>,
    health_only: bool,
    req: Request<Incoming>,
    req_guard: ActiveRequestGuard,
) -> Response<BoxBody> {
    let method = req.method().clone();
    let version = req.version();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(ToOwned::to_owned);
    let upload_bps = rt.upload_limiter.rate_bps();
    let stream_handle = req_guard.handle();

    // 1. Tier-1 Health & Ownership Probe (isolated per-IP rate limiter + overflow conn slots so
    // public data floods cannot starve Lattice health verification and demote honest nodes)
    if method == Method::GET && path == "/_pipe/edge/health" {
        let resp = if !rt.ip_limiter.allow_health(peer_addr.ip()) {
            json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "edge_health_rate_limited", "message": "Too many health probe requests"}),
            )
        } else {
            handle_health_probe(&rt, query.as_deref()).await
        };
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    // 1b. Gateway credential presentation (`POST /_pipe/edge/gateway/hello`) runs BEFORE
    // `health_only` and `ip_limiter.allow(caller)` on its own isolated `hello_buckets` quota
    // so an anonymous connection flood or in-flight request burst right after restart/witness
    // rotation cannot lock out gateway authentication or recovery.
    if method == Method::POST && path == GATEWAY_HELLO_PATH {
        let mut resp = handle_gateway_hello(&rt, peer_addr.ip(), conn_is_tls, req).await;
        if health_only {
            resp.headers_mut()
                .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }
    if health_only {
        let mut resp = json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "edge_busy", "message": "Edge connection pool saturated"}),
        );
        resp.headers_mut()
            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    if !rt.ip_limiter.allow(caller) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "edge_rate_limited", "message": "Too many requests to this edge node"}),
        )
        .map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    // SECURITY: Never handle authenticated/private traffic on edge nodes
    if has_private_auth_headers(req.headers()) {
        let mut resp = json_response(
            StatusCode::FORBIDDEN,
            json!({
                "error": "bypass_required",
                "message": "Authenticated or private requests must bypass edge cache nodes directly to Pipe origin",
            }),
        );
        resp.headers_mut()
            .insert("x-pipe-edge-bypass", HeaderValue::from_static("auth"));
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    // 1c. Gateway-only customer sBPF HTTP program execution (`/_pipe/edge/program/{id}[/{*rest}]`).
    if let Some(after) = path.strip_prefix("/_pipe/edge/program/") {
        let resp = if !matches!(caller, ClientKey::Gateway(_)) {
            json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "gateway_auth_required",
                    "message": "Edge program execution requires an authenticated Pipe gateway",
                }),
            )
        } else {
            handle_edge_program_request(&rt, after, query.as_deref(), req).await
        };
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    // 1d. Privacy Ring Edge CDN routes (`/_pipe/privacy/v1/*` and `/pipe.privacy.v1.PrivacyRingService/*`).
    // Always runs AFTER `has_private_auth_headers` (rejects Pipe credentials with 403) and
    // BEFORE `rt.current_policy()` so privacy sync/relay operates standalone without account login.
    if crate::privacy::is_privacy_route(&path) {
        let is_grpc = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/grpc"));
        let resp = match rt.privacy_ring.clone() {
            Some(priv_state) => {
                crate::privacy::handle_privacy_request(
                    priv_state,
                    method,
                    &path,
                    query.as_deref(),
                    is_grpc,
                    req,
                )
                .await
            }
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({"error": "privacy_ring_disabled"}),
            ),
        };
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    let Some(policy) = rt.current_policy() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": "edge_policy_unavailable",
                "message": "Edge node does not yet hold a verified unexpired Pipe edge policy",
            }),
        )
        .map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    };

    // 2. gRPC over HTTP/2 (`content-type: application/grpc*`)
    let is_grpc = req
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/grpc"));
    if method == Method::POST && is_grpc {
        if version != hyper::Version::HTTP_2 {
            let mut resp = json_response(
                StatusCode::UPGRADE_REQUIRED,
                json!({
                    "error": "grpc_requires_http2",
                    "message": "gRPC requests require HTTP/2 so grpc-status trailers are preserved",
                }),
            );
            resp.headers_mut()
                .insert(http::header::UPGRADE, HeaderValue::from_static("h2c"));
            return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
        }
        if path == crate::stream_router::STREAM_ROUTER_PATH {
            req_guard.clear_deadline();
            let ks = rt.current_trusted_witnesses();
            let pq_pins = rt.effective_pq_pins(&ks);
            let req_pq = require_pq_edge() || ks.requires_pq() || !pq_pins.is_empty();
            let resp = crate::stream_router::handle_stream_router_subscribe(
                policy,
                rt.grpc_hub.clone(),
                rt.stream_router.clone(),
                ks,
                pq_pins,
                req_pq,
                rt.node_pubkey_hex.clone(),
                rt.upload_limiter.clone(),
                peer_addr.ip(),
                conn_is_tls,
                client_mtls_pubkey,
                req,
            )
            .await;
            return resp.map(|inner| {
                BodyExt::boxed(StreamRouterGuardBody {
                    inner,
                    _guard: req_guard,
                })
            });
        }
        return handle_grpc_request(
            rt,
            policy,
            caller,
            peer_addr.ip(),
            conn_is_tls,
            path,
            req,
            req_guard,
        )
        .await;
    }

    // 3. Solana JSON-RPC read cache (`POST /edge/solana-rpc` or `/edge/solana-rpc/{route_id}`)
    if method == Method::POST
        && (path == "/edge/solana-rpc" || path.starts_with("/edge/solana-rpc/"))
    {
        let route_id = path
            .strip_prefix("/edge/solana-rpc/")
            .filter(|s| !s.is_empty());
        let resp = handle_solana_rpc(
            rt,
            policy,
            caller,
            conn_is_tls,
            route_id,
            req,
            stream_handle,
        )
        .await;
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    // 4. Public REST `GET`/`HEAD` API cache (`/edge/api/{route_id}/{*subpath}` or `/edge/api/{*subpath}`)
    if matches!(method, Method::GET | Method::HEAD) && path.starts_with("/edge/api/") {
        let resp = handle_rest_cache(
            rt,
            policy,
            caller,
            conn_is_tls,
            method,
            path,
            query,
            stream_handle,
        )
        .await;
        return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
    }

    json_response(
        StatusCode::NOT_FOUND,
        json!({"error": "edge_route_not_found"}),
    )
    .map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps))
}

async fn handle_health_probe(rt: &EdgeRuntime, query: Option<&str>) -> Response<BoxBody> {
    let nonce = query
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix("nonce="))
        .unwrap_or("ping");
    if nonce.is_empty()
        || nonce.len() > 128
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return json_response(StatusCode::BAD_REQUEST, json!({"error": "invalid_nonce"}));
    }
    let Ok(sign_permit) = rt.health_sign_sem.clone().try_acquire_owned() else {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "edge_health_busy", "message": "Too many concurrent health probe signings"}),
        );
    };
    let ts_unix = chrono::Utc::now().timestamp();
    let port = rt.advertised_port();
    let (node_pubkey, signature_hex) = sign_health_challenge(&rt.node_key, nonce, port, ts_unix);
    let key_bg = rt.node_key.clone();
    let nonce_bg = nonce.to_owned();
    // Move `sign_permit` INSIDE `spawn_blocking` so HTTP/2 `RST_STREAM` / client cancels cannot
    // release the permit early and saturate Tokio's blocking pool with ML-DSA-65 signing jobs.
    let pq = tokio::task::spawn_blocking(move || {
        let _sign_permit = sign_permit;
        sign_health_challenge_pq(&key_bg, &nonce_bg, port, ts_unix)
    })
    .await
    .ok()
    .flatten();
    let st = rt.status();
    let mut doc = json!({
        "ok": true,
        "node_pubkey": node_pubkey,
        "edge_port": port,
        "tls_enabled": st.tls_enabled,
        "tls_required": st.tls_required,
        "nonce": nonce,
        "ts_unix": ts_unix,
        "signature_hex": signature_hex,
        "policy_loaded": st.policy_loaded,
        "policy_version": st.policy_version,
        "rollout_mode": st.rollout_mode,
        "cache": st.cache,
        "grpc": st.grpc,
        "sbpf_v1": st.sbpf_v1,
    });
    if let Some((pq_pk, pq_sig)) = pq {
        doc["pq_algorithm"] = json!(pipe_pq::mldsa::ML_DSA_65_ALG);
        doc["pq_pubkey_hex"] = json!(pq_pk);
        doc["pq_signature_hex"] = json!(pq_sig);
    }
    json_response(StatusCode::OK, doc)
}

async fn handle_edge_program_request(
    rt: &EdgeRuntime,
    after_prefix: &str,
    query: Option<&str>,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let Some((sbpf_rt, sbpf_loader)) = rt.sbpf.clone() else {
        return json_response(
            StatusCode::NOT_IMPLEMENTED,
            json!({"error": "sbpf_disabled", "message": "sBPF runtime is disabled on this node"}),
        );
    };
    let (program_id, rest_path) = match after_prefix.split_once('/') {
        Some((pid, rest)) => (pid.to_owned(), format!("/{rest}")),
        None => (after_prefix.to_owned(), "/".to_owned()),
    };
    if program_id.is_empty()
        || program_id.len() > 128
        || !program_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_program_id"}),
        );
    }

    let hdr_str = |name: &str| {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .map(ToOwned::to_owned)
    };
    let Some(sha256) = hdr_str("x-pipe-program-sha256")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_program_sha256"}),
        );
    };
    let Some(owner_scope) =
        hdr_str("x-pipe-program-owner-scope").filter(|s| !s.is_empty() && s.len() <= 128)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "missing_program_owner_scope"}),
        );
    };
    let max_cu = hdr_str("x-pipe-program-max-cu")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1_000_000)
        .clamp(1, pipe_sbpf::MAX_HTTP_CU);
    let max_map_bytes = hdr_str("x-pipe-program-max-map-bytes")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0)
        .min(pipe_sbpf::MAX_PROGRAM_MAP_BYTES);
    let debug_logs = hdr_str("x-pipe-debug").as_deref() == Some("1");
    let config_bytes = match hdr_str("x-pipe-program-config-b64") {
        Some(raw) if !raw.is_empty() => {
            use base64::Engine as _;
            match base64::engine::general_purpose::STANDARD.decode(&raw) {
                Ok(b) if b.len() <= pipe_sbpf::MAX_CONFIG_BYTES => b,
                _ => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({"error": "invalid_program_config"}),
                    )
                }
            }
        }
        _ => Vec::new(),
    };

    let method = req.method().as_str().to_owned();
    let req_headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            let kn = k.as_str().to_ascii_lowercase();
            if kn == "authorization"
                || kn == "x-token"
                || kn == "cookie"
                || kn.starts_with("x-pipe-")
            {
                return None;
            }
            v.to_str().ok().map(|vs| (kn, vs.to_owned()))
        })
        .collect();

    let (_, incoming) = req.into_parts();
    let body_bytes = match tokio::time::timeout(
        EDGE_BODY_READ_TIMEOUT,
        http_body_util::Limited::new(incoming, pipe_sbpf::MAX_HTTP_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes().to_vec(),
        Ok(Err(_)) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "body_too_large", "message": "Request body exceeds 1 MiB limit"}),
            )
        }
        Err(_) => {
            return json_response(
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "body_read_timeout"}),
            )
        }
    };

    if let Err(e) = sbpf_loader.ensure_loaded(&sha256).await {
        return json_response(
            StatusCode::BAD_GATEWAY,
            json!({"error": "program_load_failed", "message": e.to_string()}),
        );
    }

    let scope_key = format!("{owner_scope}:{program_id}");
    let limits = pipe_sbpf::SbpfLimits::for_http(max_cu, max_map_bytes, debug_logs);
    match sbpf_rt
        .execute_http(
            sha256,
            scope_key,
            config_bytes,
            method,
            rest_path,
            query.unwrap_or("").to_owned(),
            req_headers,
            body_bytes,
            limits,
        )
        .await
    {
        Ok(exec) => {
            let status = StatusCode::from_u16(exec.output.status).unwrap_or(StatusCode::OK);
            let prog_status = if exec.return_code == 0 { "ok" } else { "error" };
            let mut builder = Response::builder()
                .status(status)
                .header("x-pipe-program-cu", exec.cu_used.to_string())
                .header("x-pipe-program-status", prog_status);
            for (k, v) in pipe_sbpf::sanitize_response_headers(exec.output.headers) {
                builder = builder.header(k, v);
            }
            if debug_logs && !exec.logs.is_empty() {
                use base64::Engine as _;
                if let Ok(logs_json) = serde_json::to_vec(&exec.logs) {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(logs_json);
                    builder = builder.header("x-pipe-program-logs", b64);
                }
            }
            builder
                .body(full_body(exec.output.body))
                .unwrap_or_else(|_| {
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"error": "build_response_failed"}),
                    )
                })
        }
        Err(err) => {
            let (st, label) = match err {
                pipe_sbpf::SbpfError::CuLimitExceeded { .. } => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "cu_exhausted")
                }
                pipe_sbpf::SbpfError::Timeout { .. } => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
                pipe_sbpf::SbpfError::Overloaded { .. } => {
                    (StatusCode::TOO_MANY_REQUESTS, "overloaded")
                }
                _ => (StatusCode::INTERNAL_SERVER_ERROR, "error"),
            };
            let mut resp = json_response(st, json!({"error": label, "message": err.to_string()}));
            resp.headers_mut()
                .insert("x-pipe-program-status", HeaderValue::from_static(label));
            resp
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_rest_cache(
    rt: Arc<EdgeRuntime>,
    policy: Arc<SignedEdgePolicy>,
    peer_ip: ClientKey,
    conn_is_tls: bool,
    method: Method,
    path: String,
    query: Option<String>,
    stream_handle: (Arc<ConnStreamTracker>, u64),
) -> Response<BoxBody> {
    let Some(rest_suffix) = path.strip_prefix("/edge/api/") else {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "edge_route_not_found"}),
        );
    };
    let (route, upstream_path): (&EdgeOriginRoute, String) =
        if let Some((first, tail)) = rest_suffix.split_once('/') {
            if let Some(r) = policy
                .route_by_id(first)
                .filter(|r| r.kind == EdgeRouteKind::RestGet)
            {
                (r, format!("/{tail}"))
            } else if let Some(r) = policy.route_for_kind(EdgeRouteKind::RestGet) {
                (r, format!("/{rest_suffix}"))
            } else {
                return json_response(
                    StatusCode::NOT_FOUND,
                    json!({"error": "rest_route_not_configured"}),
                );
            }
        } else if let Some(r) = policy.route_for_kind(EdgeRouteKind::RestGet) {
            (r, format!("/{rest_suffix}"))
        } else {
            return json_response(
                StatusCode::NOT_FOUND,
                json!({"error": "rest_route_not_configured"}),
            );
        };

    if !conn_is_tls && !route.allow_direct_non_tls {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "direct_non_tls_disabled", "message": "Direct non-TLS REST reads are disabled by policy"}),
        );
    }

    if !path_matches_prefix(&upstream_path, &route.path_prefix) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "path_outside_policy_prefix"}),
        );
    }

    let canonical_query = canonicalize_rest_query(query.as_deref());
    let cache_key = match rest_cache_key(
        &route.route_id,
        "GET",
        &upstream_path,
        Some(&canonical_query),
    ) {
        Ok(k) => k,
        Err(e) => {
            return json_response(StatusCode::BAD_REQUEST, json!({"error": e.to_string()}));
        }
    };

    let now_ms = chrono::Utc::now().timestamp_millis();
    match rt
        .lookup_cached_hit(peer_ip, &route.route_id, &cache_key, now_ms)
        .await
    {
        Ok(Some((hit, pre_guard))) => {
            return emit_cached_http_response(
                &rt,
                peer_ip,
                &hit,
                method == Method::HEAD,
                "HIT",
                stream_handle,
                pre_guard,
            )
            .await;
        }
        Ok(None) => {}
        Err(EdgeError::Rejected(msg)) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_overloaded", "message": msg}),
            );
        }
        Err(_) => {}
    }

    let route_owned = route.clone();
    let max_bytes = route.max_entry_bytes.min(policy.document.max_entry_bytes) as usize;
    let leader_headroom_bytes = max_bytes.min(peer_ip.limit(
        MAX_INFLIGHT_RESPONSE_BYTES_PER_IP / 2,
        MAX_INFLIGHT_RESPONSE_BYTES_PER_GATEWAY / 2,
    ));
    let mut entry_res = Err(EdgeError::Rejected(
        "edge node singleflight queue saturated".into(),
    ));
    for attempt in 0..2 {
        let sf_slot = rt.cache.enter_singleflight_with(&cache_key, || {
            if !rt.ip_limiter.allow_miss(peer_ip) {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "edge_origin_miss_rate_limited",
                    "Too many cache misses from this client",
                ));
            }
            if !rt
                .origin_fill_bytes
                .has_headroom(peer_ip, leader_headroom_bytes)
            {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "edge_overloaded",
                    "edge node origin fill memory budget saturated",
                ));
            }
            let Some(fill_permit) = rt
                .origin_fill_limiter
                .try_acquire(peer_ip, &route_owned.route_id)
            else {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "edge_overloaded",
                    "edge node concurrent origin fills saturated",
                ));
            };
            rt.cache.record_miss();
            Ok(fill_permit)
        });
        let sf_slot = match sf_slot {
            Ok(slot) => slot,
            Err((status, err_code, message)) => {
                return json_response(status, json!({"error": err_code, "message": message}));
            }
        };
        match sf_slot {
            SingleflightSlotWith::Overloaded => {
                entry_res = Err(EdgeError::Rejected(
                    "edge node singleflight queue saturated".into(),
                ));
                break;
            }
            SingleflightSlotWith::Follower(mut rx) => {
                match tokio::time::timeout(EDGE_SINGLEFLIGHT_FOLLOWER_TIMEOUT, rx.recv()).await {
                    Ok(Ok(Ok(entry))) => {
                        entry_res = Ok(entry);
                        break;
                    }
                    Ok(Ok(Err(InFlightError::LeaderBudgetSaturated(_))))
                        if peer_ip.is_gateway() && attempt == 0 =>
                    {
                        continue;
                    }
                    Ok(Ok(Err(err))) => {
                        entry_res = Err(inflight_error_to_edge(err));
                        break;
                    }
                    _ => {
                        entry_res = Err(EdgeError::Upstream(
                            "singleflight upstream leader timed out".into(),
                        ));
                        break;
                    }
                }
            }
            SingleflightSlotWith::Leader(leader, fill_permit) => {
                // Detach origin fill into its own bounded task so an adversarial leader
                // disconnecting early cannot cancel/poison coalesced honest followers.
                let rt_bg = rt.clone();
                let route_bg = route_owned.clone();
                let upstream_path_bg = upstream_path.clone();
                let canonical_query_bg = canonical_query.clone();
                let cache_key_bg = cache_key.clone();
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let _fill_permit = fill_permit;
                    let mut leader_budget_saturated = false;
                    let fetched = match tokio::time::timeout(
                        EDGE_SINGLEFLIGHT_FILL_TIMEOUT,
                        fetch_signed_rest_from_origin(
                            &rt_bg,
                            peer_ip,
                            &route_bg,
                            &upstream_path_bg,
                            (!canonical_query_bg.is_empty()).then_some(canonical_query_bg.as_str()),
                            &cache_key_bg,
                            max_bytes,
                            &mut leader_budget_saturated,
                        ),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(EdgeError::Upstream(
                            "origin REST singleflight fill timed out".into(),
                        )),
                    };
                    match fetched {
                        Ok(entry) => {
                            rt_bg.cache.put_async(&cache_key_bg, entry.clone());
                            leader.finish(Ok(entry.clone()));
                            let _ = done_tx.send(Ok(entry));
                        }
                        Err(e) => {
                            let inflight_err = if leader_budget_saturated {
                                InFlightError::LeaderBudgetSaturated(e.to_string())
                            } else {
                                edge_error_to_inflight(&e)
                            };
                            leader.finish(Err(inflight_err));
                            let _ = done_tx.send(Err(e));
                        }
                    }
                });
                entry_res = match done_rx.await {
                    Ok(res) => res,
                    Err(_) => Err(EdgeError::Upstream(
                        "origin REST singleflight task terminated".into(),
                    )),
                };
                break;
            }
        }
    }

    match entry_res {
        Ok(entry) => {
            emit_cached_http_response(
                &rt,
                peer_ip,
                &entry,
                method == Method::HEAD,
                "MISS",
                stream_handle,
                None,
            )
            .await
        }
        Err(EdgeError::Bypass(msg)) => {
            let mut resp = json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "edge_bypass", "message": msg}),
            );
            resp.headers_mut()
                .insert("x-pipe-edge-bypass", HeaderValue::from_static("origin"));
            resp
        }
        Err(EdgeError::Rejected(msg)) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "edge_overloaded", "message": msg}),
        ),
        Err(EdgeError::Envelope(msg)) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({"error": "origin_envelope_invalid", "message": msg}),
        ),
        Err(e) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({"error": "upstream_failed", "message": e.to_string()}),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_signed_rest_from_origin(
    rt: &Arc<EdgeRuntime>,
    peer_ip: ClientKey,
    route: &EdgeOriginRoute,
    upstream_path: &str,
    query: Option<&str>,
    cache_key: &str,
    max_bytes: usize,
    leader_budget_saturated: &mut bool,
) -> Result<CachedResponse> {
    crate::policy::validate_route_origin(&route.upstream_url, rt.allow_loopback_origins)?;
    let base = route.upstream_url.trim_end_matches('/');
    let mut url = format!("{base}{upstream_path}");
    if let Some(q) = query.filter(|s| !s.is_empty()) {
        url.push('?');
        url.push_str(q);
    }
    let ts_unix = chrono::Utc::now().timestamp();
    let (node_pk, node_ts, node_sig) =
        sign_node_origin_request(&rt.node_key, ts_unix, &route.route_id, cache_key);
    let key_pq = rt.node_key.clone();
    let route_id_pq = route.route_id.clone();
    let cache_key_pq = cache_key.to_owned();
    let pq_sig = tokio::task::spawn_blocking(move || {
        sign_node_origin_request_pq(&key_pq, ts_unix, &route_id_pq, &cache_key_pq)
    })
    .await
    .ok()
    .flatten();
    let mut rb = rt
        .origin_http
        .get(&url)
        .header(HDR_NODE_PUBKEY, node_pk)
        .header(HDR_NODE_TS, node_ts)
        .header(HDR_NODE_SIG, node_sig);
    if let Some((pq_pk, pq_sig)) = pq_sig {
        rb = rb
            .header(HDR_NODE_PQ_PUBKEY, pq_pk)
            .header(HDR_NODE_PQ_SIG, pq_sig);
    }
    let mut resp = rb.send().await?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    if status == StatusCode::UNPROCESSABLE_ENTITY.as_u16() {
        // Drain small plain-text 422 body so Hyper reuses the HTTP/1.1 keep-alive connection.
        let mut drained = 0usize;
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            while let Ok(Some(chunk)) = resp.chunk().await {
                drained = drained.saturating_add(chunk.len());
                if drained > 4096 {
                    break;
                }
            }
        })
        .await;
        return Err(EdgeError::Bypass(
            "origin-signer marked REST response uncacheable".into(),
        ));
    }
    let is_immutable = validate_cacheable_origin_headers(&headers)?;
    let raw_ct = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let content_type = sanitize_cached_rest_content_type(raw_ct);
    let mut fill_byte_guard = rt.origin_fill_bytes.empty_guard(peer_ip);
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(EdgeError::Bypass(
                "origin REST Content-Length exceeds max_entry_bytes".into(),
            ));
        }
        if let Ok(cl_usize) = usize::try_from(cl) {
            if !fill_byte_guard.check_headroom_for_total(cl_usize) {
                *leader_budget_saturated = fill_byte_guard.client_scope_rejected();
                return Err(EdgeError::Rejected(
                    "origin fill memory budget saturated".into(),
                ));
            }
        }
    }
    let init_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes).min(256 * 1024))
        .unwrap_or(0);
    let mut body = bytes::BytesMut::with_capacity(init_cap);
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EdgeError::Bypass(
                "origin REST body exceeds max_entry_bytes".into(),
            ));
        }
        if !fill_byte_guard.try_grow(chunk.len()) {
            *leader_budget_saturated = fill_byte_guard.client_scope_rejected();
            return Err(EdgeError::Rejected(
                "origin fill memory budget saturated".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let body_bytes = body.freeze();
    let envelope = EdgeEnvelope::from_headers(&headers, status)?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let verified_epoch = rt
        .verify_envelope_async(
            &envelope,
            &body_bytes,
            &route.route_id,
            cache_key,
            status,
            now_ms,
        )
        .await?;
    let immutable = is_immutable;

    Ok(CachedResponse {
        status,
        content_type,
        body: body_bytes,
        envelope,
        immutable,
        verified_epoch,
        jsonrpc_id_span: None,
    })
}

/// Fail-closed RFC 9111 cacheability guard for origin responses (`Set-Cookie`, `Cache-Control`,
/// `Pragma`, `Vary`), returning `Ok(is_immutable)` or `Err(EdgeError::Bypass)` on any
/// private/unshared or non-UTF-8 caching directive.
fn validate_cacheable_origin_headers(headers: &HeaderMap) -> Result<bool> {
    if headers.contains_key(http::header::SET_COOKIE) {
        return Err(EdgeError::Bypass(
            "origin response contained Set-Cookie".into(),
        ));
    }
    for pragma_val in headers.get_all(http::header::PRAGMA) {
        let Ok(p) = pragma_val.to_str() else {
            return Err(EdgeError::Bypass(
                "origin response contained non-UTF-8 Pragma".into(),
            ));
        };
        if p.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("no-cache"))
        {
            return Err(EdgeError::Bypass(
                "origin response contained Pragma: no-cache".into(),
            ));
        }
    }
    let mut is_immutable = false;
    for cc_val in headers.get_all(http::header::CACHE_CONTROL) {
        let Ok(cc) = cc_val.to_str() else {
            return Err(EdgeError::Bypass(
                "origin response contained non-UTF-8 Cache-Control".into(),
            ));
        };
        for directive in cc.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            if directive == "private"
                || directive.starts_with("private=")
                || directive == "no-store"
                || directive == "no-cache"
                || directive.starts_with("no-cache=")
            {
                return Err(EdgeError::Bypass(
                    "origin marked response private/no-store/no-cache".into(),
                ));
            }
            if let Some(val) = directive
                .strip_prefix("max-age=")
                .or_else(|| directive.strip_prefix("s-maxage="))
            {
                let unquoted = val.trim().trim_matches('"');
                match unquoted.parse::<u64>() {
                    Ok(0) | Err(_) => {
                        return Err(EdgeError::Bypass(
                            "origin marked response max-age/s-maxage=0 or invalid".into(),
                        ));
                    }
                    Ok(_) => {}
                }
            }
            if directive == "immutable" {
                is_immutable = true;
            }
        }
    }
    for vary_val in headers.get_all(http::header::VARY) {
        let Ok(vary) = vary_val.to_str() else {
            return Err(EdgeError::Bypass(
                "origin response contained non-UTF-8 Vary".into(),
            ));
        };
        for tok in vary.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            if tok == "*"
                || matches!(
                    tok.as_str(),
                    "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "x-api-key"
                        | "x-token"
                        | "origin"
                )
            {
                return Err(EdgeError::Bypass(format!(
                    "origin response Vary '{tok}' is not safely cacheable"
                )));
            }
        }
    }
    Ok(is_immutable)
}

/// Neutralize cached REST `Content-Type` to safe non-active data MIME types, reconstructing the
/// output strictly from the matched canonical essence plus optional safe `; charset=<token>`
/// (blocking WHATWG Fetch comma-separated MIME smuggling like `application/json; a=b, text/html`).
fn sanitize_cached_rest_content_type(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains(',')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "application/octet-stream".to_owned();
    }
    let mut parts = trimmed.split(';');
    let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let canonical = match essence.as_str() {
        "application/json" => "application/json",
        "application/problem+json" => "application/problem+json",
        "application/x-ndjson" => "application/x-ndjson",
        "application/octet-stream" => "application/octet-stream",
        "application/cbor" => "application/cbor",
        "application/protobuf" => "application/protobuf",
        "application/msgpack" => "application/msgpack",
        "application/x-bittorrent" => "application/x-bittorrent",
        "text/plain" => "text/plain",
        _ => return "application/octet-stream".to_owned(),
    };
    let mut safe_charset: Option<String> = None;
    for param in parts {
        let p = param.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim().eq_ignore_ascii_case("charset") {
                let cs = v.trim().trim_matches('"');
                if !cs.is_empty()
                    && cs.len() <= 32
                    && cs
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    safe_charset = Some(cs.to_ascii_lowercase());
                }
            }
        }
    }
    match safe_charset {
        Some(cs) => format!("{canonical}; charset={cs}"),
        None => canonical.to_owned(),
    }
}

async fn handle_solana_rpc(
    rt: Arc<EdgeRuntime>,
    policy: Arc<SignedEdgePolicy>,
    peer_ip: ClientKey,
    conn_is_tls: bool,
    route_id: Option<&str>,
    req: Request<Incoming>,
    stream_handle: (Arc<ConnStreamTracker>, u64),
) -> Response<BoxBody> {
    let route = match route_id {
        Some(id) => policy
            .route_by_id(id)
            .filter(|r| r.kind == EdgeRouteKind::SolanaJsonRpc),
        None => policy.route_for_kind(EdgeRouteKind::SolanaJsonRpc),
    };
    let Some(route) = route else {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "solana_rpc_route_not_configured"}),
        );
    };
    let want_raw_signed = req
        .headers()
        .get(HDR_EDGE_RAW)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
    // SECURITY (#23): Enforce `allow_direct_non_tls` strictly on actual transport TLS state
    // rather than trusting the client-spoofable `X-Pipe-Edge-Raw` header.
    if !conn_is_tls
        && (!policy.document.allow_direct_public_solana_reads || !route.allow_direct_non_tls)
    {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "direct_non_tls_disabled", "message": "Direct non-TLS Solana reads are disabled by policy"}),
        );
    }

    let (parts, incoming) = req.into_parts();
    let (req_body, req_body_guard) = match read_bounded_incoming_body_budgeted(
        &parts.headers,
        incoming,
        512 * 1024,
        &rt.request_bytes,
        peer_ip,
    )
    .await
    {
        Ok(pair) => pair,
        Err(IncomingBodyError::Overloaded(msg)) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_overloaded", "message": msg}),
            );
        }
        Err(IncomingBodyError::Invalid(msg)) => {
            return json_response(StatusCode::BAD_REQUEST, json!({"error": msg}));
        }
    };
    // Re-validate against the LIVE policy after `read_bounded_incoming_body` (up to 10s) so an
    // expired policy or revoked route/non-TLS flag cannot be served via a stale pre-body snapshot.
    let Some(policy) = rt.current_policy() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": "edge_policy_unavailable",
                "message": "Edge node does not hold a verified unexpired Pipe edge policy",
            }),
        );
    };
    let route = match route_id {
        Some(id) => policy
            .route_by_id(id)
            .filter(|r| r.kind == EdgeRouteKind::SolanaJsonRpc),
        None => policy.route_for_kind(EdgeRouteKind::SolanaJsonRpc),
    };
    let Some(route) = route else {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "solana_rpc_route_not_configured"}),
        );
    };
    if !conn_is_tls
        && (!policy.document.allow_direct_public_solana_reads || !route.allow_direct_non_tls)
    {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "direct_non_tls_disabled", "message": "Direct non-TLS Solana reads are disabled by policy"}),
        );
    }

    let classification = if req_body.len() >= 16 * 1024 {
        let Ok(classify_permit) = rt.rpc_classify_sem.clone().try_acquire_owned() else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_overloaded", "message": "Too many concurrent large Solana RPC classifications"}),
            );
        };
        let route_bg = route.clone();
        let body_bg = req_body.clone();
        match tokio::task::spawn_blocking(move || {
            let _permit = classify_permit;
            classify_and_key_solana_rpc(&route_bg, &body_bg)
        })
        .await
        {
            Ok(c) => c,
            Err(_) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "rpc_classification_failed"}),
                );
            }
        }
    } else {
        classify_and_key_solana_rpc(route, &req_body)
    };
    // Release the raw request body and its `request_bytes` reservation immediately after
    // classification so cache lookups and singleflight waits do not pin per-IP request budget.
    drop((req_body, req_body_guard));
    let (cache_key, immutable, caller_id, canonical_upstream_body) = match classification {
        SolanaRpcClassification::Bypass { reason } => {
            let mut resp = json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "rpc_bypass_required", "message": reason}),
            );
            resp.headers_mut()
                .insert("x-pipe-edge-bypass", HeaderValue::from_static("method"));
            return resp;
        }
        SolanaRpcClassification::Cacheable {
            cache_key,
            immutable,
            caller_id,
            canonical_upstream_body,
            ..
        } => (cache_key, immutable, caller_id, canonical_upstream_body),
    };

    let now_ms = chrono::Utc::now().timestamp_millis();
    match rt
        .lookup_cached_hit(peer_ip, &route.route_id, &cache_key, now_ms)
        .await
    {
        Ok(Some((hit, pre_guard))) => {
            return emit_solana_rpc_response(
                &rt,
                peer_ip,
                &hit,
                want_raw_signed,
                &caller_id,
                "HIT",
                stream_handle,
                pre_guard,
            )
            .await;
        }
        Ok(None) => {}
        Err(EdgeError::Rejected(msg)) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_overloaded", "message": msg}),
            );
        }
        Err(_) => {}
    }

    let route_owned = route.clone();
    let max_bytes = route.max_entry_bytes.min(policy.document.max_entry_bytes) as usize;
    let leader_headroom_bytes = max_bytes.min(peer_ip.limit(
        MAX_INFLIGHT_RESPONSE_BYTES_PER_IP / 2,
        MAX_INFLIGHT_RESPONSE_BYTES_PER_GATEWAY / 2,
    ));
    let mut entry_res = Err(EdgeError::Rejected(
        "edge node singleflight queue saturated".into(),
    ));
    for attempt in 0..2 {
        let sf_slot = rt.cache.enter_singleflight_with(&cache_key, || {
            if !rt.ip_limiter.allow_miss(peer_ip) {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "edge_origin_miss_rate_limited",
                    "Too many cache misses from this client",
                ));
            }
            if !rt
                .origin_fill_bytes
                .has_headroom(peer_ip, leader_headroom_bytes)
            {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "edge_overloaded",
                    "edge node origin fill memory budget saturated",
                ));
            }
            let Some(fill_permit) = rt
                .origin_fill_limiter
                .try_acquire(peer_ip, &route_owned.route_id)
            else {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "edge_overloaded",
                    "edge node concurrent origin fills saturated",
                ));
            };
            rt.cache.record_miss();
            Ok(fill_permit)
        });
        let sf_slot = match sf_slot {
            Ok(slot) => slot,
            Err((status, err_code, message)) => {
                return json_response(status, json!({"error": err_code, "message": message}));
            }
        };
        match sf_slot {
            SingleflightSlotWith::Overloaded => {
                entry_res = Err(EdgeError::Rejected(
                    "edge node singleflight queue saturated".into(),
                ));
                break;
            }
            SingleflightSlotWith::Follower(mut rx) => {
                match tokio::time::timeout(EDGE_SINGLEFLIGHT_FOLLOWER_TIMEOUT, rx.recv()).await {
                    Ok(Ok(Ok(entry))) => {
                        entry_res = Ok(entry);
                        break;
                    }
                    Ok(Ok(Err(InFlightError::LeaderBudgetSaturated(_))))
                        if peer_ip.is_gateway() && attempt == 0 =>
                    {
                        continue;
                    }
                    Ok(Ok(Err(err))) => {
                        entry_res = Err(inflight_error_to_edge(err));
                        break;
                    }
                    _ => {
                        entry_res = Err(EdgeError::Upstream(
                            "singleflight Solana RPC leader timed out".into(),
                        ));
                        break;
                    }
                }
            }
            SingleflightSlotWith::Leader(leader, fill_permit) => {
                // Detach origin fill into its own bounded task so leader client abort cannot
                // poison coalesced honest followers.
                let rt_bg = rt.clone();
                let route_bg = route_owned.clone();
                let cache_key_bg = cache_key.clone();
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let _fill_permit = fill_permit;
                    let mut leader_budget_saturated = false;
                    let fetched = match tokio::time::timeout(
                        EDGE_SINGLEFLIGHT_FILL_TIMEOUT,
                        fetch_signed_solana_rpc_from_origin(
                            &rt_bg,
                            peer_ip,
                            &route_bg,
                            &cache_key_bg,
                            immutable,
                            canonical_upstream_body,
                            max_bytes,
                            &mut leader_budget_saturated,
                        ),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(EdgeError::Upstream(
                            "origin Solana RPC singleflight fill timed out".into(),
                        )),
                    };
                    match fetched {
                        Ok(entry) => {
                            rt_bg.cache.put_async(&cache_key_bg, entry.clone());
                            leader.finish(Ok(entry.clone()));
                            let _ = done_tx.send(Ok(entry));
                        }
                        Err(e) => {
                            let inflight_err = if leader_budget_saturated {
                                InFlightError::LeaderBudgetSaturated(e.to_string())
                            } else {
                                edge_error_to_inflight(&e)
                            };
                            leader.finish(Err(inflight_err));
                            let _ = done_tx.send(Err(e));
                        }
                    }
                });
                entry_res = match done_rx.await {
                    Ok(res) => res,
                    Err(_) => Err(EdgeError::Upstream(
                        "origin Solana RPC singleflight task terminated".into(),
                    )),
                };
                break;
            }
        }
    }

    match entry_res {
        Ok(entry) => {
            emit_solana_rpc_response(
                &rt,
                peer_ip,
                &entry,
                want_raw_signed,
                &caller_id,
                "MISS",
                stream_handle,
                None,
            )
            .await
        }
        Err(EdgeError::Bypass(msg)) => {
            let mut resp = json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "edge_bypass", "message": msg}),
            );
            resp.headers_mut()
                .insert("x-pipe-edge-bypass", HeaderValue::from_static("origin"));
            resp
        }
        Err(EdgeError::Rejected(msg)) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "edge_overloaded", "message": msg}),
        ),
        Err(EdgeError::Envelope(msg)) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({"error": "origin_envelope_invalid", "message": msg}),
        ),
        Err(e) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({"error": "upstream_failed", "message": e.to_string()}),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_signed_solana_rpc_from_origin(
    rt: &Arc<EdgeRuntime>,
    peer_ip: ClientKey,
    route: &EdgeOriginRoute,
    cache_key: &str,
    immutable: bool,
    canonical_body: Vec<u8>,
    max_bytes: usize,
    leader_budget_saturated: &mut bool,
) -> Result<CachedResponse> {
    crate::policy::validate_route_origin(&route.upstream_url, rt.allow_loopback_origins)?;
    let ts_unix = chrono::Utc::now().timestamp();
    let (node_pk, node_ts, node_sig) =
        sign_node_origin_request(&rt.node_key, ts_unix, &route.route_id, cache_key);
    let key_pq = rt.node_key.clone();
    let route_id_pq = route.route_id.clone();
    let cache_key_pq = cache_key.to_owned();
    let pq_sig = tokio::task::spawn_blocking(move || {
        sign_node_origin_request_pq(&key_pq, ts_unix, &route_id_pq, &cache_key_pq)
    })
    .await
    .ok()
    .flatten();
    let mut rb = rt
        .origin_http
        .post(&route.upstream_url)
        .header("content-type", "application/json")
        .header(HDR_NODE_PUBKEY, node_pk)
        .header(HDR_NODE_TS, node_ts)
        .header(HDR_NODE_SIG, node_sig);
    if let Some((pq_pk, pq_sig)) = pq_sig {
        rb = rb
            .header(HDR_NODE_PQ_PUBKEY, pq_pk)
            .header(HDR_NODE_PQ_SIG, pq_sig);
    }
    let mut resp = rb.body(canonical_body).send().await?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    if status == StatusCode::UNPROCESSABLE_ENTITY.as_u16() {
        // Drain small plain-text 422 body so Hyper reuses the HTTP/1.1 keep-alive connection.
        let mut drained = 0usize;
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            while let Ok(Some(chunk)) = resp.chunk().await {
                drained = drained.saturating_add(chunk.len());
                if drained > 4096 {
                    break;
                }
            }
        })
        .await;
        return Err(EdgeError::Bypass(
            "origin-signer marked Solana RPC response uncacheable".into(),
        ));
    }
    let _ = validate_cacheable_origin_headers(&headers)?;
    let mut fill_byte_guard = rt.origin_fill_bytes.empty_guard(peer_ip);
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(EdgeError::Bypass(
                "origin Solana RPC Content-Length exceeds max_entry_bytes".into(),
            ));
        }
        if let Ok(cl_usize) = usize::try_from(cl) {
            if !fill_byte_guard.check_headroom_for_total(cl_usize) {
                *leader_budget_saturated = fill_byte_guard.client_scope_rejected();
                return Err(EdgeError::Rejected(
                    "origin fill memory budget saturated".into(),
                ));
            }
        }
    }
    let init_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes).min(256 * 1024))
        .unwrap_or(0);
    let mut body = bytes::BytesMut::with_capacity(init_cap);
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EdgeError::Bypass(
                "origin Solana RPC response exceeds max_entry_bytes".into(),
            ));
        }
        if !fill_byte_guard.try_grow(chunk.len()) {
            *leader_budget_saturated = fill_byte_guard.client_scope_rejected();
            return Err(EdgeError::Rejected(
                "origin fill memory budget saturated".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let body_bytes = body.freeze();
    let envelope = EdgeEnvelope::from_headers(&headers, status)?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let verified_epoch = rt
        .verify_envelope_async(
            &envelope,
            &body_bytes,
            &route.route_id,
            cache_key,
            status,
            now_ms,
        )
        .await?;
    // Precompute the top-level JSON-RPC `"id"` byte span ONCE off-thread (when >= 16 KiB) so
    // every future RAM cache hit rewrites `"id"` in O(1) without scanning multi-MiB payloads.
    let jsonrpc_id_span = if body_bytes.len() >= 16 * 1024 {
        let body_scan = body_bytes.clone();
        tokio::task::spawn_blocking(move || find_top_level_json_id_value_span(&body_scan))
            .await
            .ok()
    } else {
        Some(find_top_level_json_id_value_span(&body_bytes))
    };

    let disk_immutable =
        immutable && envelope.expires_ms.saturating_sub(envelope.issued_ms) >= 60_000;
    Ok(CachedResponse {
        status,
        content_type: "application/json".into(),
        body: body_bytes,
        envelope,
        immutable: disk_immutable,
        verified_epoch,
        jsonrpc_id_span,
    })
}

fn grpc_method_bypassed(route: &EdgeOriginRoute, grpc_path: &str) -> bool {
    if matches!(
        route.method_rules.get(grpc_path),
        Some(MethodCacheRule::Bypass)
    ) {
        return true;
    }
    grpc_path.rsplit('/').next().is_some_and(|method| {
        matches!(
            route.method_rules.get(method),
            Some(MethodCacheRule::Bypass)
        )
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_grpc_request(
    rt: Arc<EdgeRuntime>,
    policy: Arc<SignedEdgePolicy>,
    peer_ip: ClientKey,
    peer_addr_ip: IpAddr,
    conn_is_tls: bool,
    grpc_path: String,
    req: Request<Incoming>,
    req_guard: ActiveRequestGuard,
) -> Response<BoxBody> {
    let upload_bps = rt.upload_limiter.rate_bps();
    let stream_handle = req_guard.handle();
    let wrap_err = |code: u8, msg: &str, guard: ActiveRequestGuard| {
        grpc_error_response(code, msg)
            .map(|body| GuardedResponseBody::wrap(body, guard, upload_bps))
    };
    let Some(route) = policy.route_for_grpc_path(&grpc_path) else {
        return wrap_err(
            5,
            "gRPC route not permitted by signed Pipe edge policy",
            req_guard,
        );
    };
    if grpc_method_bypassed(route, &grpc_path) {
        return wrap_err(
            7,
            "gRPC method is marked Bypass by signed Pipe edge policy",
            req_guard,
        );
    }
    if route.kind == EdgeRouteKind::GrpcStream
        && !policy
            .document
            .trust
            .node_may_serve_streams(rt.node_pubkey_hex())
    {
        return wrap_err(
            7,
            "gRPC streams are served only by nodes named in the signed Pipe edge policy",
            req_guard,
        );
    }
    if !conn_is_tls && !route.allow_direct_non_tls {
        return wrap_err(
            7,
            "direct non-TLS gRPC is disabled by signed Pipe edge policy",
            req_guard,
        );
    }
    if !headers_have_only_identity_grpc_encoding(req.headers()) {
        return wrap_err(
            12,
            "compressed gRPC requests are unsupported (identity encoding required)",
            req_guard,
        );
    }
    let initial_is_stream = route.kind == EdgeRouteKind::GrpcStream;
    let (parts, incoming) = req.into_parts();
    let (req_body, _req_body_guard, remaining_client_body) = if initial_is_stream {
        match read_first_grpc_frame_budgeted(
            &parts.headers,
            incoming,
            MAX_REQUEST_BODY_BYTES,
            &rt.request_bytes,
            peer_ip,
        )
        .await
        {
            Ok(triple) => triple,
            Err(IncomingBodyError::Overloaded(msg)) => return wrap_err(8, &msg, req_guard),
            Err(IncomingBodyError::Invalid(msg)) => return wrap_err(3, &msg, req_guard),
        }
    } else {
        match read_bounded_incoming_body_budgeted(
            &parts.headers,
            incoming,
            MAX_REQUEST_BODY_BYTES,
            &rt.request_bytes,
            peer_ip,
        )
        .await
        {
            Ok((b, g)) => (b, g, None),
            Err(IncomingBodyError::Overloaded(msg)) => return wrap_err(8, &msg, req_guard),
            Err(IncomingBodyError::Invalid(msg)) => return wrap_err(3, &msg, req_guard),
        }
    };
    // Re-validate against the LIVE policy after `read_bounded_incoming_body` (up to 10s) so an
    // expired policy or revoked route/method/non-TLS/stream allowlist cannot slip through.
    let Some(policy) = rt.current_policy() else {
        return wrap_err(
            14,
            "edge node does not hold a verified unexpired Pipe edge policy",
            req_guard,
        );
    };
    let Some(route) = policy.route_for_grpc_path(&grpc_path) else {
        return wrap_err(
            5,
            "gRPC route not permitted by signed Pipe edge policy",
            req_guard,
        );
    };
    if grpc_method_bypassed(route, &grpc_path) {
        return wrap_err(
            7,
            "gRPC method is marked Bypass by signed Pipe edge policy",
            req_guard,
        );
    }
    if route.kind == EdgeRouteKind::GrpcStream
        && !policy
            .document
            .trust
            .node_may_serve_streams(rt.node_pubkey_hex())
    {
        return wrap_err(
            7,
            "gRPC streams are served only by nodes named in the signed Pipe edge policy",
            req_guard,
        );
    }
    if !conn_is_tls && !route.allow_direct_non_tls {
        return wrap_err(
            7,
            "direct non-TLS gRPC is disabled by signed Pipe edge policy",
            req_guard,
        );
    }

    match route.kind {
        EdgeRouteKind::GrpcUnary => {
            let cache_key = grpc_unary_cache_key(&route.route_id, &grpc_path, &req_body);
            let now_ms = chrono::Utc::now().timestamp_millis();
            match rt
                .lookup_cached_hit(peer_ip, &route.route_id, &cache_key, now_ms)
                .await
            {
                Ok(Some((hit, pre_guard))) => {
                    let resp = emit_grpc_unary_response(
                        &rt,
                        peer_ip,
                        &hit,
                        "HIT",
                        stream_handle,
                        pre_guard,
                    )
                    .await;
                    return resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps));
                }
                Ok(None) => {}
                Err(EdgeError::Rejected(msg)) => return wrap_err(8, &msg, req_guard),
                Err(_) => {}
            }
            let route_owned = route.clone();
            let max_bytes = route.max_entry_bytes.min(policy.document.max_entry_bytes) as usize;
            let leader_headroom_bytes = max_bytes.min(peer_ip.limit(
                MAX_INFLIGHT_RESPONSE_BYTES_PER_IP / 2,
                MAX_INFLIGHT_RESPONSE_BYTES_PER_GATEWAY / 2,
            ));
            let mut entry_res = Err(EdgeError::Rejected(
                "edge node singleflight queue saturated".into(),
            ));
            for attempt in 0..2 {
                let sf_slot = rt.cache.enter_singleflight_with(&cache_key, || {
                    if !rt.ip_limiter.allow_miss(peer_ip) {
                        return Err((8u8, "too many gRPC cache misses from this client"));
                    }
                    if !rt
                        .origin_fill_bytes
                        .has_headroom(peer_ip, leader_headroom_bytes)
                    {
                        return Err((8u8, "edge node origin fill memory budget saturated"));
                    }
                    let Some(fill_permit) = rt
                        .origin_fill_limiter
                        .try_acquire(peer_ip, &route_owned.route_id)
                    else {
                        return Err((8u8, "edge node concurrent origin fills saturated"));
                    };
                    rt.cache.record_miss();
                    Ok(fill_permit)
                });
                let sf_slot = match sf_slot {
                    Ok(slot) => slot,
                    Err((code, msg)) => return wrap_err(code, msg, req_guard),
                };
                match sf_slot {
                    SingleflightSlotWith::Overloaded => {
                        entry_res = Err(EdgeError::Rejected(
                            "edge node singleflight queue saturated".into(),
                        ));
                        break;
                    }
                    SingleflightSlotWith::Follower(mut rx) => {
                        match tokio::time::timeout(EDGE_SINGLEFLIGHT_FOLLOWER_TIMEOUT, rx.recv())
                            .await
                        {
                            Ok(Ok(Ok(entry))) => {
                                entry_res = Ok(entry);
                                break;
                            }
                            Ok(Ok(Err(InFlightError::LeaderBudgetSaturated(_))))
                                if peer_ip.is_gateway() && attempt == 0 =>
                            {
                                continue;
                            }
                            Ok(Ok(Err(err))) => {
                                entry_res = Err(inflight_error_to_edge(err));
                                break;
                            }
                            _ => {
                                entry_res = Err(EdgeError::Upstream(
                                    "singleflight unary gRPC leader timed out".into(),
                                ));
                                break;
                            }
                        }
                    }
                    SingleflightSlotWith::Leader(leader, fill_permit) => {
                        let rt_bg = rt.clone();
                        let route_bg = route_owned.clone();
                        let grpc_path_bg = grpc_path.clone();
                        let cache_key_bg = cache_key.clone();
                        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                        tokio::spawn(async move {
                            let _fill_permit = fill_permit;
                            let mut fill_byte_guard = rt_bg.origin_fill_bytes.empty_guard(peer_ip);
                            let fetched = match tokio::time::timeout(
                                EDGE_SINGLEFLIGHT_FILL_TIMEOUT,
                                async {
                                    let (status, headers, body_bytes) = rt_bg
                                        .grpc_hub
                                        .call_unary(
                                            &route_bg,
                                            &grpc_path_bg,
                                            req_body,
                                            &cache_key_bg,
                                            max_bytes,
                                            |n, is_precheck| {
                                                if is_precheck {
                                                    fill_byte_guard.check_headroom_for_total(n)
                                                } else {
                                                    fill_byte_guard.try_grow(n)
                                                }
                                            },
                                        )
                                        .await?;
                                    if status == StatusCode::UNPROCESSABLE_ENTITY.as_u16() {
                                        return Err(EdgeError::Bypass(
                                            "origin-signer marked unary gRPC response uncacheable"
                                                .into(),
                                        ));
                                    }
                                    if status != StatusCode::OK.as_u16() {
                                        return Err(EdgeError::Upstream(format!(
                                            "origin-signer returned HTTP {status} for unary gRPC"
                                        )));
                                    }
                                    let _ = validate_cacheable_origin_headers(&headers)?;
                                    if !headers_have_only_identity_grpc_encoding(&headers) {
                                        return Err(EdgeError::Bypass(
                                            "upstream unary gRPC used unsupported grpc-encoding"
                                                .into(),
                                        ));
                                    }
                                    validate_uncompressed_grpc_unary_body(&body_bytes)?;
                                    // SECURITY: Refuse caching any HTTP 200 gRPC unary response
                                    // unless at least one `grpc-status` header/trailer exists and
                                    // EVERY present `grpc-status` value strictly equals `"0"`.
                                    let mut saw_status = false;
                                    for val in headers.get_all("grpc-status") {
                                        saw_status = true;
                                        let gs = val.to_str().ok().map(str::trim);
                                        if gs != Some("0") {
                                            return Err(EdgeError::Bypass(format!(
                                                "upstream unary gRPC returned non-OK grpc-status ({})",
                                                gs.unwrap_or("non-utf8")
                                            )));
                                        }
                                    }
                                    if !saw_status {
                                        return Err(EdgeError::Bypass(
                                            "upstream unary gRPC missing grpc-status".into(),
                                        ));
                                    }
                                    let envelope = EdgeEnvelope::from_headers(&headers, status)?;
                                    let now_ms = chrono::Utc::now().timestamp_millis();
                                    let verified_epoch = rt_bg
                                        .verify_envelope_async(
                                            &envelope,
                                            &body_bytes,
                                            &route_bg.route_id,
                                            &cache_key_bg,
                                            status,
                                            now_ms,
                                        )
                                        .await?;
                                    Ok::<CachedResponse, EdgeError>(CachedResponse {
                                        status,
                                        content_type: "application/grpc".into(),
                                        body: body_bytes,
                                        envelope,
                                        immutable: false,
                                        verified_epoch,
                                        jsonrpc_id_span: None,
                                    })
                                },
                            )
                            .await
                            {
                                Ok(res) => res,
                                Err(_) => Err(EdgeError::Upstream(
                                    "origin unary gRPC singleflight fill timed out".into(),
                                )),
                            };
                            let leader_budget_saturated = fill_byte_guard.client_scope_rejected();
                            drop(fill_byte_guard);
                            match fetched {
                                Ok(entry) => {
                                    rt_bg.cache.put_async(&cache_key_bg, entry.clone());
                                    leader.finish(Ok(entry.clone()));
                                    let _ = done_tx.send(Ok(entry));
                                }
                                Err(e) => {
                                    let inflight_err = if leader_budget_saturated {
                                        InFlightError::LeaderBudgetSaturated(e.to_string())
                                    } else {
                                        edge_error_to_inflight(&e)
                                    };
                                    leader.finish(Err(inflight_err));
                                    let _ = done_tx.send(Err(e));
                                }
                            }
                        });
                        entry_res = match done_rx.await {
                            Ok(res) => res,
                            Err(_) => Err(EdgeError::Upstream(
                                "origin unary gRPC singleflight task terminated".into(),
                            )),
                        };
                        break;
                    }
                }
            }
            match entry_res {
                Ok(entry) => {
                    let resp =
                        emit_grpc_unary_response(&rt, peer_ip, &entry, "MISS", stream_handle, None)
                            .await;
                    resp.map(|body| GuardedResponseBody::wrap(body, req_guard, upload_bps))
                }
                Err(EdgeError::Bypass(msg)) => wrap_err(9, &msg, req_guard),
                Err(EdgeError::Rejected(msg)) => wrap_err(8, &msg, req_guard),
                Err(e) => wrap_err(14, &e.to_string(), req_guard),
            }
        }
        EdgeRouteKind::GrpcStream => {
            let feed_key = grpc_stream_feed_key(&route.route_id, &grpc_path, &req_body);
            if !rt.grpc_hub.has_active_feed(&feed_key) && !rt.ip_limiter.allow_miss(peer_ip) {
                return wrap_err(
                    8,
                    "Too many new gRPC stream feeds from this client",
                    req_guard,
                );
            }
            let route_id_stream = route.route_id.clone();
            let grpc_path_stream = grpc_path.clone();
            let route_id_down = route_id_stream.clone();
            let grpc_path_down = grpc_path_stream.clone();
            let mut sub = match rt.grpc_hub.subscribe_with_limits(
                feed_key.clone(),
                route.clone(),
                grpc_path,
                req_body,
                peer_addr_ip,
                if peer_ip.is_gateway() {
                    SubscriberLimits::GATEWAY
                } else {
                    SubscriberLimits::default()
                },
            ) {
                Ok(s) => s,
                Err(e) => return wrap_err(8, &e.to_string(), req_guard),
            };
            // Detach per-IP subscriber quota guard AND bind both it and `req_guard` to the
            // downstream HTTP/2 stream lifetime (not the producer task) so unread buffered frames
            // keep occupying the attacker's per-IP slot until drained or dropped.
            let ip_guard = sub.take_ip_guard();
            req_guard.clear_deadline();
            let stream_tracker = req_guard.tracker.clone();
            let stream_id = req_guard.stream_id;

            // Stream length-prefixed gRPC frames with BOTH frame-count (32 data slots + 1
            // strictly reserved terminal slot = capacity 33) and 16 MiB byte-bounded non-blocking
            // backpressure so terminal errors/trailers are NEVER dropped into a full channel.
            // `upload_limiter` pacing and `record_bytes_served` run strictly per <= 64 KiB slice
            // inside `build_grpc_downstream_body`, and `unread_frames` + `in_flight_chunk` live
            // atomically under `ConnStreamTracker::deadlines` so `SETTINGS_INITIAL_WINDOW_SIZE = 1`
            // clients cannot pin RAM/upload budget or clear progress deadlines while a chunk sits
            // in `h2::pending_send`.
            let (tx, rx) = mpsc::channel::<GrpcQueuedFrame>(33);
            let fast_abort = GrpcFastAbort::new();
            let fast_abort_prod = fast_abort.clone();
            let sub_byte_budget = Arc::new(Semaphore::new(MAX_SUBSCRIBER_QUEUE_BYTES));
            let rt_stream = rt.clone();
            tokio::spawn(async move {
                const MAX_CLIENT_FOLLOWUP_BYTES: usize = 64 * 1024;
                // Actively poll the client's open bidirectional request half-stream so `h2`
                // releases shared connection/stream flow-control capacity (`WINDOW_UPDATE`) on
                // every DATA frame and cannot deadlock multiplexed HTTP/2 connections or pin
                // unaccounted RAM, while rejecting excess follow-up DATA on read-only fanout.
                let mut client_req_body = remaining_client_body;
                let mut client_followup_bytes = 0usize;
                let arm_error_drain_deadline = || {
                    if !tx.is_closed() {
                        stream_tracker.set_deadline(
                            stream_id,
                            tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                        );
                    }
                };
                let trigger_fast_abort = |abort: GrpcTerminalAbort| {
                    fast_abort_prod.trigger(abort);
                    arm_error_drain_deadline();
                };
                let arm_clean_drain_deadline = || {
                    if !tx.is_closed() {
                        let now = tokio::time::Instant::now();
                        let total_dur = compute_transfer_deadline(
                            MAX_SUBSCRIBER_QUEUE_BYTES as u64,
                            rt_stream.upload_limiter.rate_bps(),
                            EDGE_WRITE_STALL_TIMEOUT,
                        );
                        stream_tracker.set_clean_drain_deadlines(
                            stream_id,
                            now + total_dur,
                            now + EDGE_WRITE_STALL_TIMEOUT,
                        );
                    }
                };
                let mut non_tls_tick = tokio::time::interval(Duration::from_secs(5));
                non_tls_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                non_tls_tick.tick().await;
                loop {
                    let recv_res = tokio::select! {
                        _ = tx.closed() => break,
                        client_frame = async {
                            match client_req_body.as_mut() {
                                Some(body) => body.frame().await,
                                None => std::future::pending().await,
                            }
                        }, if client_req_body.is_some() => {
                            match client_frame {
                                Some(Ok(frame)) => {
                                    if let Some(d) = frame.data_ref() {
                                        client_followup_bytes =
                                            client_followup_bytes.saturating_add(d.len());
                                        if client_followup_bytes > MAX_CLIENT_FOLLOWUP_BYTES {
                                            trigger_fast_abort(GrpcTerminalAbort::Trailers(
                                                grpc_status_trailers(
                                                    3,
                                                    "client follow-up data exceeded streaming fanout limit",
                                                ),
                                            ));
                                            break;
                                        }
                                    }
                                }
                                Some(Err(_)) | None => {
                                    client_req_body = None;
                                }
                            }
                            continue;
                        }
                        _ = non_tls_tick.tick(), if !conn_is_tls => {
                            if !rt_stream.is_grpc_route_non_tls_allowed(
                                &route_id_stream,
                                &grpc_path_stream,
                            ) {
                                trigger_fast_abort(GrpcTerminalAbort::Trailers(
                                    grpc_status_trailers(
                                        7,
                                        "direct non-TLS gRPC disabled by updated Pipe edge policy",
                                    ),
                                ));
                                break;
                            }
                            continue;
                        }
                        r = sub.rx.recv() => r,
                    };
                    match recv_res {
                        Ok(GrpcFeedEvent::Frame(shared_frame)) => {
                            let frame_bytes = shared_frame.raw.clone();
                            if !conn_is_tls
                                && !rt_stream.is_grpc_route_non_tls_allowed(
                                    &route_id_stream,
                                    &grpc_path_stream,
                                )
                            {
                                trigger_fast_abort(GrpcTerminalAbort::Trailers(
                                    grpc_status_trailers(
                                        7,
                                        "direct non-TLS gRPC disabled by updated Pipe edge policy",
                                    ),
                                ));
                                break;
                            }
                            // Reserve slot 33 exclusively for terminal trailers / RST_STREAM errors
                            // BEFORE charging `sub_byte_budget`.
                            if tx.capacity() <= 1 {
                                trigger_fast_abort(GrpcTerminalAbort::Error(std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "gRPC subscriber backpressured",
                                )));
                                break;
                            }
                            let len = frame_bytes.len();
                            let cost = len.clamp(1, MAX_SUBSCRIBER_QUEUE_BYTES) as u32;
                            let Ok(byte_permit) =
                                sub_byte_budget.clone().try_acquire_many_owned(cost)
                            else {
                                trigger_fast_abort(GrpcTerminalAbort::Error(std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "gRPC subscriber byte buffer saturated",
                                )));
                                break;
                            };
                            let Some(resp_byte_guard) = rt_stream
                                .grpc_stream_bytes
                                .try_reserve(peer_ip, cost as usize)
                            else {
                                drop(byte_permit);
                                trigger_fast_abort(GrpcTerminalAbort::Error(std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "edge gRPC stream byte budget saturated",
                                )));
                                break;
                            };
                            if tx.is_closed() {
                                break;
                            }
                            stream_tracker.on_grpc_frame_queued(
                                stream_id,
                                tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                            );
                            match tx.try_send(GrpcQueuedFrame::Data(
                                frame_bytes,
                                byte_permit,
                                Some(resp_byte_guard),
                            )) {
                                Ok(()) => {}
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    stream_tracker.on_grpc_frame_queue_aborted(stream_id);
                                    trigger_fast_abort(GrpcTerminalAbort::Error(
                                        std::io::Error::new(
                                            std::io::ErrorKind::BrokenPipe,
                                            "gRPC subscriber backpressured",
                                        ),
                                    ));
                                    break;
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                    stream_tracker.on_grpc_frame_queue_aborted(stream_id);
                                    break;
                                }
                            }
                        }
                        Ok(GrpcFeedEvent::Closed {
                            grpc_status,
                            message,
                        }) => {
                            if grpc_status == 0 {
                                arm_clean_drain_deadline();
                                let _ = tx.try_send(GrpcQueuedFrame::Trailers(
                                    grpc_status_trailers(grpc_status, &message),
                                ));
                            } else {
                                trigger_fast_abort(GrpcTerminalAbort::Trailers(
                                    grpc_status_trailers(grpc_status, &message),
                                ));
                            }
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            // Drop lagging subscriber immediately with RESOURCE_EXHAUSTED (8)
                            // without draining stale backlog behind `upload_limiter`.
                            trigger_fast_abort(GrpcTerminalAbort::Trailers(grpc_status_trailers(
                                8,
                                "subscriber lagged behind gRPC fan-out hub",
                            )));
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            trigger_fast_abort(GrpcTerminalAbort::Trailers(grpc_status_trailers(
                                14,
                                "upstream gRPC fan-out feed closed unexpectedly",
                            )));
                            break;
                        }
                    }
                }
            });

            let non_tls_check = (!conn_is_tls).then(|| (rt.clone(), route_id_down, grpc_path_down));
            let body = build_grpc_downstream_body(
                rx,
                ip_guard,
                req_guard,
                rt.upload_limiter.clone(),
                rt.cache.clone(),
                non_tls_check,
                Some(fast_abort),
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .header(HDR_EDGE_CACHE, "FANOUT")
                .header("x-pipe-edge-feed", feed_key)
                .body(body)
                .unwrap()
        }
        _ => wrap_err(12, "route is not a gRPC route", req_guard),
    }
}

enum GrpcTerminalAbort {
    Trailers(HeaderMap),
    Error(std::io::Error),
}

/// Out-of-band fast-abort slot shared between the gRPC fan-out producer and downstream body so
/// backpressured/lagged/errored streams immediately drop queued frames & RAM and terminate only
/// that HTTP/2 stream without draining up to 16 MiB behind `upload_limiter` and tripping the
/// connection-wide 15s deadline across sibling gateway streams.
#[derive(Clone)]
struct GrpcFastAbort {
    slot: Arc<Mutex<Option<GrpcTerminalAbort>>>,
    notify: Arc<tokio::sync::Notify>,
}

impl GrpcFastAbort {
    fn new() -> Self {
        Self {
            slot: Arc::new(Mutex::new(None)),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn trigger(&self, abort: GrpcTerminalAbort) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some(abort);
        }
        drop(g);
        self.notify.notify_waiters();
    }

    fn take(&self) -> Option<GrpcTerminalAbort> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    fn is_triggered(&self) -> bool {
        self.slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
}

enum GrpcQueuedFrame {
    Data(
        Bytes,
        tokio::sync::OwnedSemaphorePermit,
        Option<ResponseByteGuard>,
    ),
    Trailers(HeaderMap),
    #[allow(dead_code)]
    Error(std::io::Error),
}

struct GrpcStreamState<G> {
    rx: mpsc::Receiver<GrpcQueuedFrame>,
    _ip_guard: G,
    req_guard: ActiveRequestGuard,
    pending_data: Option<Bytes>,
    pending_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pending_byte_guard: Option<ResponseByteGuard>,
    fast_abort: Option<GrpcFastAbort>,
    has_in_flight_chunk: bool,
    terminated: bool,
}

fn grpc_stream_chunk_bytes(rate_bps: u64) -> usize {
    if rate_bps > 0 {
        usize::try_from(rate_bps / 8)
            .unwrap_or(EDGE_RESPONSE_CHUNK_BYTES)
            .clamp(4096, EDGE_RESPONSE_CHUNK_BYTES)
    } else {
        EDGE_RESPONSE_CHUNK_BYTES
    }
}

fn build_grpc_downstream_body<G: Send + Sync + 'static>(
    rx: mpsc::Receiver<GrpcQueuedFrame>,
    ip_guard: G,
    req_guard: ActiveRequestGuard,
    upload_limiter: Arc<RateLimiter>,
    cache: Arc<EdgeCache>,
    non_tls_check: Option<(Arc<EdgeRuntime>, String, String)>,
    fast_abort: Option<GrpcFastAbort>,
) -> BoxBody {
    let stream = futures_util::stream::unfold(
        GrpcStreamState {
            rx,
            _ip_guard: ip_guard,
            req_guard,
            pending_data: None,
            pending_permit: None,
            pending_byte_guard: None,
            fast_abort,
            has_in_flight_chunk: false,
            terminated: false,
        },
        move |mut state| {
            let upload_limiter = upload_limiter.clone();
            let cache = cache.clone();
            let non_tls_check = non_tls_check.clone();
            async move {
                if state.terminated {
                    return None;
                }
                // Returning to the top of `unfold` after yielding a chunk proves Hyper drained
                // that chunk from `h2::pending_send`.
                if state.has_in_flight_chunk {
                    state.has_in_flight_chunk = false;
                    let has_more_in_frame =
                        state.pending_data.as_ref().is_some_and(|b| !b.is_empty());
                    state.req_guard.on_grpc_chunk_drained(
                        has_more_in_frame,
                        tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                    );
                    if !has_more_in_frame {
                        // Drop the frame's byte-budget permits only after its final slice has
                        // exited `h2::pending_send`, keeping peak RAM bounded per stream & globally.
                        state.pending_permit = None;
                        state.pending_byte_guard = None;
                        state.pending_data = None;
                    }
                }

                loop {
                    if let Some(abort) = state.fast_abort.as_ref().and_then(GrpcFastAbort::take) {
                        state.pending_data = None;
                        state.pending_permit = None;
                        state.pending_byte_guard = None;
                        while let Ok(queued) = state.rx.try_recv() {
                            drop(queued);
                        }
                        state.terminated = true;
                        return match abort {
                            GrpcTerminalAbort::Trailers(trailers) => {
                                state.req_guard.set_progress_deadline(
                                    tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                                );
                                Some((Ok(Frame::trailers(trailers)), state))
                            }
                            GrpcTerminalAbort::Error(err) => Some((Err(err), state)),
                        };
                    }
                    if let Some(mut rem) = state.pending_data.take() {
                        if rem.is_empty() {
                            state.pending_permit = None;
                            state.pending_byte_guard = None;
                            state.req_guard.on_grpc_chunk_drained(
                                false,
                                tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                            );
                            continue;
                        }
                        if let Some((ref rt_down, ref route_id_down, ref grpc_path_down)) =
                            non_tls_check
                        {
                            if !rt_down.is_grpc_route_non_tls_allowed(route_id_down, grpc_path_down)
                            {
                                state.pending_permit = None;
                                state.pending_byte_guard = None;
                                state.terminated = true;
                                state.req_guard.set_deadline(
                                    tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                                );
                                return Some((
                                    Ok(Frame::trailers(grpc_status_trailers(
                                        7,
                                        "direct non-TLS gRPC disabled by updated Pipe edge policy",
                                    ))),
                                    state,
                                ));
                            }
                        }
                        let rate_bps = upload_limiter.rate_bps();
                        let chunk_bytes = grpc_stream_chunk_bytes(rate_bps);
                        let slice = if rem.len() > chunk_bytes {
                            let head = rem.split_to(chunk_bytes);
                            state.pending_data = Some(rem);
                            head
                        } else {
                            rem
                        };
                        let len = slice.len();
                        if rate_bps > 0 {
                            state.req_guard.set_rate_limited(true);
                            let aborted_while_waiting = if let Some(ref fa) = state.fast_abort {
                                let notified = fa.notify.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if fa.is_triggered() {
                                    true
                                } else {
                                    tokio::select! {
                                        biased;
                                        _ = &mut notified => true,
                                        _ = upload_limiter.acquire(len) => false,
                                    }
                                }
                            } else {
                                upload_limiter.acquire(len).await;
                                false
                            };
                            state.req_guard.set_rate_limited(false);
                            if aborted_while_waiting {
                                continue;
                            }
                        }
                        cache.record_bytes_served(len as u64);
                        state.has_in_flight_chunk = true;
                        return Some((Ok(Frame::data(slice)), state));
                    }

                    let next = match state.rx.recv().await {
                        Some(item) => item,
                        None => {
                            if let Some(abort) =
                                state.fast_abort.as_ref().and_then(GrpcFastAbort::take)
                            {
                                state.terminated = true;
                                return match abort {
                                    GrpcTerminalAbort::Trailers(trailers) => {
                                        state.req_guard.set_progress_deadline(
                                            tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                                        );
                                        Some((Ok(Frame::trailers(trailers)), state))
                                    }
                                    GrpcTerminalAbort::Error(err) => Some((Err(err), state)),
                                };
                            }
                            return None;
                        }
                    };
                    match next {
                        GrpcQueuedFrame::Data(frame_bytes, byte_permit, byte_guard) => {
                            state.req_guard.on_grpc_frame_dequeued(
                                tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                            );
                            if frame_bytes.is_empty() {
                                drop(byte_permit);
                                drop(byte_guard);
                                state.req_guard.on_grpc_chunk_drained(
                                    false,
                                    tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                                );
                                continue;
                            }
                            state.pending_data = Some(frame_bytes);
                            state.pending_permit = Some(byte_permit);
                            state.pending_byte_guard = byte_guard;
                        }
                        GrpcQueuedFrame::Trailers(trailers) => {
                            state.req_guard.set_progress_deadline(
                                tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
                            );
                            state.terminated = true;
                            return Some((Ok(Frame::trailers(trailers)), state));
                        }
                        GrpcQueuedFrame::Error(err) => {
                            state.terminated = true;
                            return Some((Err(err), state));
                        }
                    }
                }
            }
        },
    );
    BodyExt::boxed(StreamBody::new(stream))
}

/// Validate that a cached unary gRPC response body consists of exactly ONE complete uncompressed
/// 5-byte length-prefixed gRPC frame (`compressed == 0`, exact trailing length).
fn validate_uncompressed_grpc_unary_body(body: &[u8]) -> Result<()> {
    let mut off = 0usize;
    let mut frame_count = 0usize;
    while off < body.len() {
        if body.len() - off < 5 {
            return Err(EdgeError::Bypass(
                "upstream unary gRPC body contains truncated frame header".into(),
            ));
        }
        if body[off] != 0 {
            return Err(EdgeError::Bypass(
                "upstream unary gRPC body contains compressed frame (identity required)".into(),
            ));
        }
        let frame_len =
            u32::from_be_bytes([body[off + 1], body[off + 2], body[off + 3], body[off + 4]])
                as usize;
        let next = off
            .checked_add(5)
            .and_then(|v| v.checked_add(frame_len))
            .ok_or_else(|| EdgeError::Bypass("upstream unary gRPC frame length overflow".into()))?;
        if next > body.len() {
            return Err(EdgeError::Bypass(
                "upstream unary gRPC body contains truncated frame payload".into(),
            ));
        }
        off = next;
        frame_count += 1;
        if frame_count > 1 {
            return Err(EdgeError::Bypass(
                "upstream unary gRPC body contains multiple frames".into(),
            ));
        }
    }
    if frame_count != 1 {
        return Err(EdgeError::Bypass(
            "upstream unary gRPC body must contain exactly one frame".into(),
        ));
    }
    Ok(())
}

fn acquire_or_resize_response_guard(
    rt: &EdgeRuntime,
    peer_ip: ClientKey,
    pre_reserved: Option<ResponseByteGuard>,
    target_bytes: usize,
) -> Option<ResponseByteGuard> {
    if let Some(mut guard) = pre_reserved {
        if guard.resize(target_bytes) {
            Some(guard)
        } else {
            None
        }
    } else {
        rt.response_bytes.try_reserve(peer_ip, target_bytes)
    }
}

async fn emit_cached_http_response(
    rt: &EdgeRuntime,
    peer_ip: ClientKey,
    entry: &CachedResponse,
    is_head: bool,
    cache_state: &'static str,
    stream_handle: (Arc<ConnStreamTracker>, u64),
    pre_reserved: Option<ResponseByteGuard>,
) -> Response<BoxBody> {
    let body = if is_head {
        drop(pre_reserved);
        full_body(Bytes::new())
    } else {
        let Some(byte_guard) =
            acquire_or_resize_response_guard(rt, peer_ip, pre_reserved, entry.body.len())
        else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_response_memory_saturated", "message": "In-flight edge response memory budget saturated"}),
            );
        };
        ChunkedRateLimitedBody::from_slices(
            [entry.body.clone()],
            None,
            rt.upload_limiter.clone(),
            rt.cache.clone(),
            Some(stream_handle),
            Some(byte_guard),
        )
    };
    let sanitized_ct = sanitize_cached_rest_content_type(&entry.content_type);
    let ct_val = HeaderValue::from_str(&sanitized_ct)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(entry.status).unwrap_or(StatusCode::OK))
        .header(http::header::CONTENT_TYPE, ct_val)
        .header("x-content-type-options", "nosniff")
        .header("content-security-policy", "default-src 'none'; sandbox")
        .header(HDR_EDGE_CACHE, cache_state);
    if is_head {
        builder = builder.header(http::header::CONTENT_LENGTH, entry.body.len().to_string());
    }
    let mut resp = builder.body(body).unwrap();
    entry.envelope.write_headers(resp.headers_mut());
    resp
}

#[allow(clippy::too_many_arguments)]
async fn emit_solana_rpc_response(
    rt: &EdgeRuntime,
    peer_ip: ClientKey,
    entry: &CachedResponse,
    want_raw_signed: bool,
    caller_id: &serde_json::Value,
    cache_state: &'static str,
    stream_handle: (Arc<ConnStreamTracker>, u64),
    pre_reserved: Option<ResponseByteGuard>,
) -> Response<BoxBody> {
    let body = if want_raw_signed || caller_id.as_i64() == Some(0) {
        let Some(byte_guard) =
            acquire_or_resize_response_guard(rt, peer_ip, pre_reserved, entry.body.len())
        else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "edge_response_memory_saturated", "message": "In-flight edge response memory budget saturated"}),
            );
        };
        ChunkedRateLimitedBody::from_slices(
            [entry.body.clone()],
            None,
            rt.upload_limiter.clone(),
            rt.cache.clone(),
            Some(stream_handle),
            Some(byte_guard),
        )
    } else {
        // Zero-copy 3-slice chunked streaming rewrite using precomputed `jsonrpc_id_span` (O(1)
        // zero-scan on cache hits); offload rare DOM fallback for large payloads without an `"id"`
        // span to `spawn_blocking` behind `rpc_classify_sem` and pre-reserved `response_bytes`.
        let (slices, total_len, byte_guard) = if entry.jsonrpc_id_span == Some(None)
            && entry.body.len() >= 16 * 1024
        {
            let Some(guard) =
                acquire_or_resize_response_guard(rt, peer_ip, pre_reserved, entry.body.len())
            else {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "edge_response_memory_saturated", "message": "In-flight edge response memory budget saturated"}),
                );
            };
            let Ok(rewrite_permit) = rt.rpc_classify_sem.clone().try_acquire_owned() else {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "edge_overloaded", "message": "Too many concurrent large Solana RPC rewrites"}),
                );
            };
            let body_bg = entry.body.clone();
            let id_bg = caller_id.clone();
            let rewritten = tokio::task::spawn_blocking(move || {
                let _permit = rewrite_permit;
                Bytes::from(rewrite_jsonrpc_id(&body_bg, &id_bg))
            })
            .await
            .unwrap_or_else(|_| Bytes::from(rewrite_jsonrpc_id(&entry.body, caller_id)));
            let len = rewritten.len();
            let Some(guard) = acquire_or_resize_response_guard(rt, peer_ip, Some(guard), len)
            else {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "edge_response_memory_saturated", "message": "In-flight edge response memory budget saturated"}),
                );
            };
            (vec![rewritten], len, guard)
        } else {
            let (slices, total_len) =
                rewrite_jsonrpc_id_slices_with_span(&entry.body, caller_id, entry.jsonrpc_id_span);
            let Some(guard) =
                acquire_or_resize_response_guard(rt, peer_ip, pre_reserved, total_len)
            else {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "edge_response_memory_saturated", "message": "In-flight edge response memory budget saturated"}),
                );
            };
            (slices, total_len, guard)
        };
        let _ = total_len;
        ChunkedRateLimitedBody::from_slices(
            slices,
            None,
            rt.upload_limiter.clone(),
            rt.cache.clone(),
            Some(stream_handle),
            Some(byte_guard),
        )
    };
    let mut resp = Response::builder()
        .status(StatusCode::from_u16(entry.status).unwrap_or(StatusCode::OK))
        .header("content-type", "application/json")
        .header(HDR_EDGE_CACHE, cache_state)
        .body(body)
        .unwrap();
    entry.envelope.write_headers(resp.headers_mut());
    resp
}

async fn emit_grpc_unary_response(
    rt: &EdgeRuntime,
    peer_ip: ClientKey,
    entry: &CachedResponse,
    cache_state: &'static str,
    stream_handle: (Arc<ConnStreamTracker>, u64),
    pre_reserved: Option<ResponseByteGuard>,
) -> Response<BoxBody> {
    let Some(byte_guard) =
        acquire_or_resize_response_guard(rt, peer_ip, pre_reserved, entry.body.len())
    else {
        return grpc_error_response(8, "In-flight edge response memory budget saturated");
    };
    let body = ChunkedRateLimitedBody::from_slices(
        [entry.body.clone()],
        Some(grpc_ok_trailers()),
        rt.upload_limiter.clone(),
        rt.cache.clone(),
        Some(stream_handle),
        Some(byte_guard),
    );
    let mut resp = Response::builder()
        .status(StatusCode::from_u16(entry.status).unwrap_or(StatusCode::OK))
        .header("content-type", "application/grpc")
        .header(HDR_EDGE_CACHE, cache_state)
        .body(body)
        .unwrap();
    entry.envelope.write_headers(resp.headers_mut());
    resp
}

fn grpc_error_response(grpc_status: u8, message: &str) -> Response<BoxBody> {
    let safe_msg: String = message
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(200)
        .collect();
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", grpc_status.to_string())
        .body(full_body(Bytes::new()))
        .unwrap();
    if let Ok(hv) = HeaderValue::from_str(&safe_msg) {
        resp.headers_mut().insert("grpc-message", hv);
    }
    // RESOURCE_EXHAUSTED is only ever a local rate/concurrency limit here.
    if grpc_status == 8 {
        resp.headers_mut()
            .insert(HDR_EDGE_OVERLOAD, HeaderValue::from_static("1"));
    }
    resp
}

/// Helper to read all response data frames from a raw HTTP/2 (`h2c`) request (used by tests & gateway).
#[allow(dead_code)]
pub async fn collect_stream_frames<S>(mut stream: S) -> Vec<Bytes>
where
    S: futures_util::Stream<Item = Bytes> + Unpin,
{
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        out.push(item);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{
        verify_health_challenge, verify_health_challenge_pq, verify_node_origin_request,
        verify_node_origin_request_pq,
    };
    use crate::grpc_fanout::{drain_grpc_frames, encode_grpc_frame};
    use crate::policy::EdgePolicyDocument;
    use bytes::BytesMut;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpStream;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, ResponseTemplate};

    #[tokio::test]
    async fn edge_server_caches_rest_and_solana_rpc_coalesces_misses_and_bypasses_writes() {
        let witness_key = SigningKey::from_bytes(&[42u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[77u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());

        // Mock signed Pipe Origin serving REST GET and Solana JSON-RPC
        let origin = MockServer::start().await;
        let rest_hits = Arc::new(AtomicUsize::new(0));
        let rest_hits_c = rest_hits.clone();
        let wk_rest = witness_key.clone();
        Mock::given(method("GET"))
            .and(path("/v1/public/tokens"))
            .respond_with(move |req: &WireRequest| {
                // Verify Pipe node signed the origin-fill request
                let pk = req.headers.get(HDR_NODE_PUBKEY).unwrap().to_str().unwrap();
                let ts: i64 = req
                    .headers
                    .get(HDR_NODE_TS)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let sig = req.headers.get(HDR_NODE_SIG).unwrap().to_str().unwrap();
                let key = rest_cache_key("pipe-api", "GET", "/v1/public/tokens", None).unwrap();
                verify_node_origin_request(
                    pk,
                    ts,
                    sig,
                    "pipe-api",
                    &key,
                    chrono::Utc::now().timestamp(),
                )
                .unwrap();
                let pq_pk = req
                    .headers
                    .get(HDR_NODE_PQ_PUBKEY)
                    .unwrap()
                    .to_str()
                    .unwrap();
                let pq_sig = req.headers.get(HDR_NODE_PQ_SIG).unwrap().to_str().unwrap();
                verify_node_origin_request_pq(
                    pk,
                    pq_pk,
                    pq_sig,
                    ts,
                    "pipe-api",
                    &key,
                    chrono::Utc::now().timestamp(),
                )
                .unwrap();

                rest_hits_c.fetch_add(1, Ordering::SeqCst);
                let body = br#"{"tokens":["SOL","PIPE","USDC"]}"#;
                let now_ms = chrono::Utc::now().timestamp_millis();
                let env = EdgeEnvelope::sign(
                    "pipe-api",
                    &key,
                    200,
                    1,
                    now_ms,
                    now_ms + 60_000,
                    body,
                    "w1",
                    &wk_rest,
                );
                let mut h = HeaderMap::new();
                env.write_headers(&mut h);
                let mut tpl =
                    ResponseTemplate::new(200).set_body_raw(body.to_vec(), "application/json");
                for (k, v) in h {
                    if let Some(name) = k {
                        tpl = tpl.insert_header(name.as_str(), v.to_str().unwrap());
                    }
                }
                tpl
            })
            .mount(&origin)
            .await;

        let rpc_hits = Arc::new(AtomicUsize::new(0));
        let rpc_hits_c = rpc_hits.clone();
        let wk_rpc = witness_key.clone();
        let sol_route = EdgeOriginRoute {
            route_id: "solana-rpc".into(),
            kind: EdgeRouteKind::SolanaJsonRpc,
            upstream_url: format!("{}/rpc", origin.uri()),
            path_prefix: String::new(),
            default_ttl_ms: 1000,
            max_entry_bytes: 1024 * 1024,
            allow_direct_non_tls: true,
            method_rules: BTreeMap::new(),
        };
        let sol_route_c = sol_route.clone();
        Mock::given(method("POST"))
            .and(path("/rpc"))
            .respond_with(move |req: &WireRequest| {
                rpc_hits_c.fetch_add(1, Ordering::SeqCst);
                let key = match classify_and_key_solana_rpc(&sol_route_c, &req.body) {
                    SolanaRpcClassification::Cacheable { cache_key, .. } => cache_key,
                    _ => panic!("origin should only receive cacheable RPC"),
                };
                let body = br#"{"jsonrpc":"2.0","result":{"blockhash":"abc","slot":999},"id":0}"#;
                let now_ms = chrono::Utc::now().timestamp_millis();
                let env = EdgeEnvelope::sign(
                    "solana-rpc",
                    &key,
                    200,
                    999,
                    now_ms,
                    now_ms + 60_000,
                    body,
                    "w1",
                    &wk_rpc,
                );
                let mut h = HeaderMap::new();
                env.write_headers(&mut h);
                let mut tpl =
                    ResponseTemplate::new(200).set_body_raw(body.to_vec(), "application/json");
                for (k, v) in h {
                    if let Some(name) = k {
                        tpl = tpl.insert_header(name.as_str(), v.to_str().unwrap());
                    }
                }
                tpl
            })
            .mount(&origin)
            .await;

        let now_unix = chrono::Utc::now().timestamp();
        let policy = SignedEdgePolicy::sign(
            EdgePolicyDocument {
                schema_version: 1,
                policy_version: 3,
                issued_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
                rollout_mode: "allowlist".into(),
                allow_direct_public_solana_reads: true,
                max_cache_fraction_pct: 20,
                max_entry_bytes: 4 * 1024 * 1024,
                origins: vec![
                    EdgeOriginRoute {
                        route_id: "pipe-api".into(),
                        kind: EdgeRouteKind::RestGet,
                        upstream_url: origin.uri(),
                        path_prefix: "/v1/public/".into(),
                        default_ttl_ms: 60_000,
                        max_entry_bytes: 1024 * 1024,
                        allow_direct_non_tls: true,
                        method_rules: BTreeMap::new(),
                    },
                    sol_route,
                ],
                trust: Default::default(),
            },
            "w1",
            &witness_key,
        )
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk.clone()],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();

        // 1. Signed Tier-1 health probe
        let hresp: serde_json::Value = client
            .get(format!("{base}/_pipe/edge/health?nonce=probe-123"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hresp["node_pubkey"], node_pk);
        verify_health_challenge(
            hresp["node_pubkey"].as_str().unwrap(),
            "probe-123",
            hresp["edge_port"].as_u64().unwrap() as u16,
            hresp["ts_unix"].as_i64().unwrap(),
            hresp["signature_hex"].as_str().unwrap(),
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        verify_health_challenge_pq(
            hresp["node_pubkey"].as_str().unwrap(),
            hresp["pq_pubkey_hex"].as_str().unwrap(),
            hresp["pq_signature_hex"].as_str().unwrap(),
            "probe-123",
            hresp["edge_port"].as_u64().unwrap() as u16,
            hresp["ts_unix"].as_i64().unwrap(),
            chrono::Utc::now().timestamp(),
        )
        .unwrap();

        // 2. REST GET singleflight coalescing: 8 concurrent requests -> 1 upstream origin call!
        let mut futs = Vec::new();
        for _ in 0..8 {
            let c = client.clone();
            let u = format!("{base}/edge/api/pipe-api/v1/public/tokens");
            futs.push(tokio::spawn(async move { c.get(u).send().await.unwrap() }));
        }
        for f in futs {
            let r = f.await.unwrap();
            assert_eq!(r.status(), 200);
        }
        assert_eq!(rest_hits.load(Ordering::SeqCst), 1);

        // Subsequent REST call is a verified HIT
        let hit_r = client
            .get(format!("{base}/edge/api/pipe-api/v1/public/tokens"))
            .send()
            .await
            .unwrap();
        assert_eq!(hit_r.headers().get(HDR_EDGE_CACHE).unwrap(), "HIT");
        assert_eq!(rest_hits.load(Ordering::SeqCst), 1);

        // Authenticated request MUST be rejected (never cached)
        let auth_r = client
            .get(format!("{base}/edge/api/pipe-api/v1/public/tokens"))
            .header("authorization", "Bearer secret")
            .send()
            .await
            .unwrap();
        assert_eq!(auth_r.status(), 403);

        // 3. Solana JSON-RPC: two callers with different IDs share 1 origin hit, ID rewritten for direct caller,
        //    and X-Pipe-Edge-Raw: 1 returns exact verifiable signed bytes!
        let r1 = client
            .post(format!("{base}/edge/solana-rpc"))
            .body(r#"{"jsonrpc":"2.0","id":10,"method":"getBlock","params":[999,{"commitment":"finalized"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        let j1: serde_json::Value = r1.json().await.unwrap();
        assert_eq!(j1["id"], 10);

        let r2 = client
            .post(format!("{base}/edge/solana-rpc"))
            .body(r#"{"jsonrpc":"2.0","id":"wallet-abc","method":"getBlock","params":[999,{"commitment":"finalized"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.headers().get(HDR_EDGE_CACHE).unwrap(), "HIT");
        let j2: serde_json::Value = r2.json().await.unwrap();
        assert_eq!(j2["id"], "wallet-abc");
        assert_eq!(rpc_hits.load(Ordering::SeqCst), 1);

        // Gateway raw mode returns exact verifiable Ed25519 envelope
        let raw_r = client
            .post(format!("{base}/edge/solana-rpc"))
            .header(HDR_EDGE_RAW, "1")
            .body(r#"{"jsonrpc":"2.0","id":55,"method":"getBlock","params":[999,{"commitment":"finalized"}]}"#)
            .send()
            .await
            .unwrap();
        let raw_hdrs = raw_r.headers().clone();
        let raw_body = raw_r.bytes().await.unwrap();
        let env = EdgeEnvelope::from_headers(&raw_hdrs, 200).unwrap();
        env.verify(
            &raw_body,
            "solana-rpc",
            &env.cache_key,
            200,
            &[witness_pk],
            chrono::Utc::now().timestamp_millis(),
        )
        .unwrap();

        // sendTransaction write MUST be bypassed (never hits origin via edge node)
        let write_r = client
            .post(format!("{base}/edge/solana-rpc"))
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AQ=="]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(write_r.status(), 422);
        assert_eq!(rpc_hits.load(Ordering::SeqCst), 1);

        handle.shutdown();
    }

    #[tokio::test]
    async fn edge_server_fans_out_one_upstream_h2c_grpc_stream_to_multiple_subscribers() {
        let witness_key = SigningKey::from_bytes(&[55u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[88u8; 32]));

        // Spin up a mock upstream HTTP/2 (`h2c`) gRPC streaming server (simulating Yellowstone/Geyser)
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_subs = Arc::new(AtomicUsize::new(0));
        let upstream_subs_c = upstream_subs.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = upstream_listener.accept().await else {
                    break;
                };
                let subs_cnt = upstream_subs_c.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let c = subs_cnt.clone();
                        async move {
                            c.fetch_add(1, Ordering::SeqCst);
                            let (tx, rx) = mpsc::channel::<std::io::Result<Frame<Bytes>>>(16);
                            tokio::spawn(async move {
                                // Small delay so multiple downstream subscribers attach to the same feed
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                for slot in 100u64..104 {
                                    let frame =
                                        encode_grpc_frame(format!("slot-{slot}").as_bytes());
                                    if tx.send(Ok(Frame::data(frame))).await.is_err() {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(15)).await;
                                }
                                let _ = tx.send(Ok(Frame::trailers(grpc_ok_trailers()))).await;
                            });
                            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|item| (item, rx))
                            });
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/grpc")
                                    .body(StreamBody::new(stream))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let now_unix = chrono::Utc::now().timestamp();
        let policy = SignedEdgePolicy::sign(
            EdgePolicyDocument {
                schema_version: 1,
                policy_version: 1,
                issued_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
                rollout_mode: "allowlist".into(),
                allow_direct_public_solana_reads: true,
                max_cache_fraction_pct: 20,
                max_entry_bytes: 4 * 1024 * 1024,
                origins: vec![EdgeOriginRoute {
                    route_id: "solana-geyser".into(),
                    kind: EdgeRouteKind::GrpcStream,
                    upstream_url: format!("http://{upstream_addr}"),
                    path_prefix: "/geyser.Geyser/Subscribe".into(),
                    default_ttl_ms: 0,
                    max_entry_bytes: 4 * 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                }],
                trust: Default::default(),
            },
            "w1",
            &witness_key,
        )
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let edge_addr = handle.local_addr();

        // Connect 4 concurrent HTTP/2 (`h2c`) subscribers requesting the exact same gRPC stream
        let mut sub_tasks = Vec::new();
        for _ in 0..4 {
            sub_tasks.push(tokio::spawn(async move {
                let tcp = TcpStream::connect(edge_addr).await.unwrap();
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                        .await
                        .unwrap();
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req = Request::builder()
                    .method("POST")
                    .uri(format!("http://{edge_addr}/geyser.Geyser/Subscribe"))
                    .header("content-type", "application/grpc")
                    .body(Full::new(encode_grpc_frame(b"slots:confirmed")))
                    .unwrap();
                let mut resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(resp.headers().get(HDR_EDGE_CACHE).unwrap(), "FANOUT");
                let mut buf = BytesMut::new();
                let mut received = Vec::new();
                while let Some(frame) = resp.body_mut().frame().await {
                    let frame = frame.unwrap();
                    if let Some(data) = frame.data_ref() {
                        buf.extend_from_slice(data);
                        received.extend(drain_grpc_frames(&mut buf).unwrap());
                    }
                }
                received
            }));
        }

        for t in sub_tasks {
            let frames = tokio::time::timeout(Duration::from_secs(5), t)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                frames.len(),
                4,
                "each subscriber must receive all 4 streamed slot frames"
            );
            assert_eq!(frames[0], encode_grpc_frame(b"slot-100"));
            assert_eq!(frames[3], encode_grpc_frame(b"slot-103"));
        }

        // CRITICAL: All 4 downstream subscribers must have shared ONLY 1 upstream gRPC stream!
        assert_eq!(
            upstream_subs.load(Ordering::SeqCst),
            1,
            "4 concurrent gRPC subscribers must fan out from exactly 1 upstream stream"
        );

        upstream_task.abort();
        handle.shutdown();
    }

    #[tokio::test]
    async fn edge_server_caches_unary_h2c_grpc_reads() {
        let witness_key = SigningKey::from_bytes(&[61u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[91u8; 32]));

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let upstream_calls_c = upstream_calls.clone();
        let wk = witness_key.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = upstream_listener.accept().await else {
                    break;
                };
                let calls = upstream_calls_c.clone();
                let wk_i = wk.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let c = calls.clone();
                        let wk_r = wk_i.clone();
                        async move {
                            c.fetch_add(1, Ordering::SeqCst);
                            let grpc_path = req.uri().path().to_owned();
                            let body = read_bounded_incoming_body(req.into_body(), 1024 * 1024)
                                .await
                                .unwrap();
                            let key = grpc_unary_cache_key("pipe-grpc-unary", &grpc_path, &body);
                            let reply = encode_grpc_frame(b"version:2.2.0");
                            let now_ms = chrono::Utc::now().timestamp_millis();
                            let env = EdgeEnvelope::sign(
                                "pipe-grpc-unary",
                                &key,
                                200,
                                500,
                                now_ms,
                                now_ms + 30_000,
                                &reply,
                                "w1",
                                &wk_r,
                            );
                            let mut resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .body(Full::new(reply))
                                .unwrap();
                            env.write_headers(resp.headers_mut());
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let now_unix = chrono::Utc::now().timestamp();
        let policy = SignedEdgePolicy::sign(
            EdgePolicyDocument {
                schema_version: 1,
                policy_version: 1,
                issued_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
                rollout_mode: "allowlist".into(),
                allow_direct_public_solana_reads: true,
                max_cache_fraction_pct: 20,
                max_entry_bytes: 4 * 1024 * 1024,
                origins: vec![EdgeOriginRoute {
                    route_id: "pipe-grpc-unary".into(),
                    kind: EdgeRouteKind::GrpcUnary,
                    upstream_url: format!("http://{upstream_addr}"),
                    path_prefix: "/geyser.Geyser/GetVersion".into(),
                    default_ttl_ms: 30_000,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                }],
                trust: Default::default(),
            },
            "w1",
            &witness_key,
        )
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let edge_addr = handle.local_addr();

        for expected_state in ["MISS", "HIT"] {
            let tcp = TcpStream::connect(edge_addr).await.unwrap();
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method("POST")
                .uri(format!("http://{edge_addr}/geyser.Geyser/GetVersion"))
                .header("content-type", "application/grpc")
                .body(Full::new(encode_grpc_frame(b"")))
                .unwrap();
            let mut resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers().get(HDR_EDGE_CACHE).unwrap(), expected_state);
            let mut buf = BytesMut::new();
            while let Some(frame) = resp.body_mut().frame().await {
                if let Some(d) = frame.unwrap().data_ref() {
                    buf.extend_from_slice(d);
                }
            }
            assert_eq!(buf.freeze(), encode_grpc_frame(b"version:2.2.0"));
        }
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

        upstream_task.abort();
        handle.shutdown();
    }

    #[tokio::test]
    async fn edge_server_over_pq_tls_serves_signed_solana_rpc_with_x25519mlkem768() {
        use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, EDGE_RESP_MLDSA_DOMAIN};
        use rustls::pki_types::ServerName;
        use rustls::{CipherSuite, ClientConfig, NamedGroup, ProtocolVersion};

        let witness_key = SigningKey::from_bytes(&[73u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let witness_pq_pin = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            EDGE_RESP_MLDSA_DOMAIN,
            &witness_key.to_bytes(),
        ))
        .unwrap();
        let node_key = Arc::new(SigningKey::from_bytes(&[74u8; 32]));

        // Ephemeral PEM cert chain + PKCS#8 private key loaded through load_pq_tls_server_config
        let bundle = pipe_pq::tls::test_certs::generate_test_tls_bundle();
        let tmp = tempfile::tempdir().unwrap();
        let cert_path = tmp.path().join("edge-cert.pem");
        let key_path = tmp.path().join("edge-key.pem");
        std::fs::write(&cert_path, bundle.server_chain_pem()).unwrap();
        std::fs::write(&key_path, bundle.server_key_pem()).unwrap();
        let tls_cfg = load_pq_tls_server_config(&cert_path, &key_path).unwrap();

        // Mock signed Solana JSON-RPC origin
        let origin_server = MockServer::start().await;
        let rpc_route = EdgeOriginRoute {
            route_id: "solana-rpc".into(),
            kind: EdgeRouteKind::SolanaJsonRpc,
            upstream_url: origin_server.uri(),
            path_prefix: String::new(),
            default_ttl_ms: 5_000,
            max_entry_bytes: 2 * 1024 * 1024,
            allow_direct_non_tls: true,
            method_rules: BTreeMap::new(),
        };
        let rpc_route_for_mock = rpc_route.clone();
        let wk_rpc = witness_key.clone();
        Mock::given(method("POST"))
            .respond_with(move |_req: &wiremock::Request| {
                let body = br#"{"jsonrpc":"2.0","result":{"blockHeight":424242},"id":0}"#;
                let req_body = br#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[424242,{"commitment":"finalized"}]}"#;
                let cache_key = match classify_and_key_solana_rpc(&rpc_route_for_mock, req_body) {
                    SolanaRpcClassification::Cacheable { cache_key, .. } => cache_key,
                    _ => unreachable!(),
                };
                let now_ms = chrono::Utc::now().timestamp_millis();
                let env = EdgeEnvelope::sign(
                    "solana-rpc",
                    &cache_key,
                    200,
                    424242,
                    now_ms,
                    now_ms + 60_000,
                    body,
                    "w-pq",
                    &wk_rpc,
                );
                let mut h = HeaderMap::new();
                env.write_headers(&mut h);
                let mut tmpl =
                    ResponseTemplate::new(200).set_body_raw(body.to_vec(), "application/json");
                for (k, v) in h {
                    if let Some(name) = k {
                        tmpl = tmpl.insert_header(name.as_str(), v.to_str().unwrap());
                    }
                }
                tmpl
            })
            .mount(&origin_server)
            .await;

        let now_unix = chrono::Utc::now().timestamp();
        let policy = SignedEdgePolicy::sign(
            EdgePolicyDocument {
                schema_version: 1,
                policy_version: 1,
                issued_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
                rollout_mode: "tier1_verified".into(),
                allow_direct_public_solana_reads: true,
                max_cache_fraction_pct: 20,
                max_entry_bytes: 4 * 1024 * 1024,
                origins: vec![rpc_route],
                trust: Default::default(),
            },
            "w-pq",
            &witness_key,
        )
        .unwrap();

        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk.clone()],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy),
            allow_loopback_origins: true,
            tls_server_config: Some(tls_cfg),
            verbose: false,
        })
        .await
        .unwrap();
        assert!(handle.status().tls_enabled);

        // Connect over TLS 1.3 using Pipe's PQ provider + h2 ALPN and assert X25519MLKEM768 + AES-256-GCM
        let mut client_tls_cfg = ClientConfig::builder_with_provider(pipe_pq::tls::arc_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(bundle.root_cert_store())
            .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_cfg));

        let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
        let tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        {
            let (_, conn) = tls_stream.get_ref();
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                conn.negotiated_key_exchange_group()
                    .expect("negotiated PQ KEM group")
                    .name(),
                NamedGroup::X25519MLKEM768
            );
            assert_eq!(
                conn.negotiated_cipher_suite()
                    .expect("negotiated 256-bit suite")
                    .suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384
            );
            assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        }

        // Send HTTP/2 requests over the live PQ TLS stream
        let (mut sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // 1. Health endpoint reports tls_enabled: true and valid Ed25519 + ML-DSA-65 proof
        let health_req = Request::builder()
            .method("GET")
            .uri("https://localhost/_pipe/edge/health?nonce=pq-tls-probe")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let health_resp = sender.send_request(health_req).await.unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);
        let health_bytes = health_resp.into_body().collect().await.unwrap().to_bytes();
        let hjson: serde_json::Value = serde_json::from_slice(&health_bytes).unwrap();
        assert_eq!(hjson["tls_enabled"], true);
        verify_health_challenge_pq(
            hjson["node_pubkey"].as_str().unwrap(),
            hjson["pq_pubkey_hex"].as_str().unwrap(),
            hjson["pq_signature_hex"].as_str().unwrap(),
            "pq-tls-probe",
            hjson["edge_port"].as_u64().unwrap() as u16,
            hjson["ts_unix"].as_i64().unwrap(),
            chrono::Utc::now().timestamp(),
        )
        .unwrap();

        // 2. Signed Solana RPC raw envelope verified against pinned ML-DSA-65 witness SHA-256
        let rpc_req = Request::builder()
            .method("POST")
            .uri("https://localhost/edge/solana-rpc")
            .header("content-type", "application/json")
            .header(HDR_EDGE_RAW, "1")
            .body(Full::new(Bytes::from_static(
                br#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[424242,{"commitment":"finalized"}]}"#,
            )))
            .unwrap();
        let rpc_resp = sender.send_request(rpc_req).await.unwrap();
        assert_eq!(rpc_resp.status(), StatusCode::OK);
        let rpc_hdrs = rpc_resp.headers().clone();
        let rpc_body = rpc_resp.into_body().collect().await.unwrap().to_bytes();
        let env = EdgeEnvelope::from_headers(&rpc_hdrs, 200).unwrap();
        env.verify_with_pq_pins(
            &rpc_body,
            "solana-rpc",
            &env.cache_key,
            200,
            &[witness_pk],
            &[witness_pq_pin],
            true,
            chrono::Utc::now().timestamp_millis(),
        )
        .unwrap();

        handle.shutdown();
    }

    #[tokio::test]
    async fn zero_config_edge_server_auto_serves_node_bound_pq_tls_and_h2c() {
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{
            CipherSuite, ClientConfig, DigitallySignedStruct, NamedGroup, ProtocolVersion,
        };

        #[derive(Debug)]
        struct PinnedNodeSpkiVerifier {
            expected_ed25519_pk: [u8; 32],
            algs: rustls::crypto::WebPkiSupportedAlgorithms,
        }
        impl ServerCertVerifier for PinnedNodeSpkiVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                let Some(pk) = pipe_pq::tls::extract_ed25519_spki_pubkey(end_entity.as_ref())
                else {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::BadEncoding,
                    ));
                };
                if pk != self.expected_ed25519_pk {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::NotValidForName,
                    ));
                }
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.algs.supported_schemes()
            }
        }

        let node_key = Arc::new(SigningKey::from_bytes(&[81u8; 32]));
        let expected_pk = node_key.verifying_key().to_bytes();
        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: Vec::new(),
            node_key: node_key.clone(),
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: None,
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        assert!(handle.status().tls_enabled);
        assert!(!handle.status().tls_required);

        // 1. Connect over strict PQ TLS 1.3 verifying the auto-generated leaf binds exact node_pubkey
        let provider = pipe_pq::tls::arc_strict_pq_provider();
        let mut client_cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedNodeSpkiVerifier {
                expected_ed25519_pk: expected_pk,
                algs: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
        let tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        {
            let (_, conn) = tls_stream.get_ref();
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                conn.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::X25519MLKEM768
            );
            assert_eq!(
                conn.negotiated_cipher_suite().unwrap().suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384
            );
            assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        }
        let (mut sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("https://localhost/_pipe/edge/health?nonce=auto-pq-tls")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let hjson: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(hjson["node_pubkey"], hex::encode(expected_pk));
        assert_eq!(hjson["tls_enabled"], true);

        // 2. Cleartext HTTP/1.1 continues working on the same zero-config port
        let plain = reqwest::Client::new()
            .get(format!(
                "http://{}/_pipe/edge/health?nonce=plain-h2c",
                handle.local_addr()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(plain.status(), 200);

        handle.shutdown();
    }

    #[tokio::test]
    async fn zero_config_edge_server_auto_syncs_jwks_policy_and_verifies_pq_envelopes() {
        use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, PIPE_WITNESS_MLDSA_DOMAIN};

        let witness_key = SigningKey::from_bytes(&[97u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let witness_pq_sha = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            PIPE_WITNESS_MLDSA_DOMAIN,
            &witness_key.to_bytes(),
        ))
        .unwrap();
        let node_key = Arc::new(SigningKey::from_bytes(&[98u8; 32]));

        let api_and_origin = MockServer::start().await;
        let now_unix = chrono::Utc::now().timestamp();
        let policy = SignedEdgePolicy::sign(
            EdgePolicyDocument {
                schema_version: 1,
                policy_version: 9,
                issued_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
                rollout_mode: "tier1_verified".into(),
                allow_direct_public_solana_reads: true,
                max_cache_fraction_pct: 20,
                max_entry_bytes: 2 * 1024 * 1024,
                origins: vec![EdgeOriginRoute {
                    route_id: "pipe-api".into(),
                    kind: EdgeRouteKind::RestGet,
                    upstream_url: api_and_origin.uri(),
                    path_prefix: "/v1/public/".into(),
                    default_ttl_ms: 60_000,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                }],
                trust: Default::default(),
            },
            "auto-control-plane",
            &witness_key,
        )
        .unwrap();

        Mock::given(method("GET"))
            .and(path("/v1/models/swarm/witness-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "witnesses": [{
                    "witness_id": "auto-control-plane",
                    "public_key_hex": witness_pk,
                    "pq_algorithm": "ML-DSA-65",
                    "pq_pubkey_sha256": witness_pq_sha,
                }]
            })))
            .mount(&api_and_origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/edge/policy"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&policy))
            .mount(&api_and_origin)
            .await;

        let wk_rest = witness_key.clone();
        Mock::given(method("GET"))
            .and(path("/v1/public/ping"))
            .respond_with(move |_req: &WireRequest| {
                let key = rest_cache_key("pipe-api", "GET", "/v1/public/ping", None).unwrap();
                let body = br#"{"pong":true}"#;
                let now_ms = chrono::Utc::now().timestamp_millis();
                let env = EdgeEnvelope::sign(
                    "pipe-api",
                    &key,
                    200,
                    7,
                    now_ms,
                    now_ms + 60_000,
                    body,
                    "auto-control-plane",
                    &wk_rest,
                );
                let mut h = HeaderMap::new();
                env.write_headers(&mut h);
                let mut tpl =
                    ResponseTemplate::new(200).set_body_raw(body.to_vec(), "application/json");
                for (k, v) in h {
                    if let Some(name) = k {
                        tpl = tpl.insert_header(name.as_str(), v.to_str().unwrap());
                    }
                }
                tpl
            })
            .mount(&api_and_origin)
            .await;

        // Start EdgeServerHandle with ZERO hardcoded or CLI witness keys and NO initial_policy!
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("edge-cache");
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: cache_dir.clone(),
            api_url: api_and_origin.uri(),
            witness_keys: Vec::new(),
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: None,
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();

        // Wait for background JWKS + policy sync to complete
        let deadline = Instant::now() + Duration::from_secs(5);
        while !handle.status().policy_loaded && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            handle.status().policy_loaded,
            "zero-config edge server should auto-sync JWKS + verify policy"
        );
        assert_eq!(handle.status().policy_version, Some(9));
        assert!(
            TrustedWitnessKeySet::cache_path(&cache_dir).is_file(),
            "JWKS cache file must be written to edge cache dir"
        );

        let client = reqwest::Client::new();
        let resp = client
            .get(format!(
                "http://{}/edge/api/pipe-api/v1/public/ping",
                handle.local_addr()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let j: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(j["pong"], true);

        handle.shutdown();
    }

    #[test]
    fn authenticated_gateway_gets_its_own_budgets_and_anonymous_fills_cannot_starve_it() {
        let anon: IpAddr = "198.51.100.7".parse().unwrap();
        let gateway = ClientKey::Gateway([7u8; 8]);
        let other_gateway = ClientKey::Gateway([8u8; 8]);

        // Cache-miss budget: an anonymous address is cut off at 60/min, a gateway is not.
        let lim = IpRateLimiter::new();
        for _ in 0..MAX_MISS_RPM_PER_IP {
            assert!(lim.allow_miss(anon));
        }
        assert!(!lim.allow_miss(anon));
        for _ in 0..(MAX_MISS_RPM_PER_IP * 10) {
            assert!(lim.allow_miss(gateway));
        }
        // ...and gateways do not share a bucket with each other.
        for _ in 0..(MAX_MISS_RPM_PER_GATEWAY - MAX_MISS_RPM_PER_IP * 10) {
            assert!(lim.allow_miss(gateway));
        }
        assert!(!lim.allow_miss(gateway));
        assert!(lim.allow_miss(other_gateway));

        // Concurrent origin fills: 4 per anonymous address, far more for a gateway.
        let fills = OriginFillLimiter::new();
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_ORIGIN_FILLS_PER_IP {
            held.push(fills.try_acquire(anon, "r1").unwrap());
        }
        assert!(fills.try_acquire(anon, "r1").is_none());
        for _ in 0..40 {
            held.push(fills.try_acquire(gateway, "r1").unwrap());
        }
        drop(held);

        // A crowd of anonymous addresses stops at the anonymous share of the global pool, so a
        // gateway still gets fills while they hold every slot they can.
        let mut held = Vec::new();
        let mut anonymous_granted = 0usize;
        for i in 0..200u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                203,
                0,
                (i / 250) as u8,
                (i % 250) as u8,
            ));
            // Spread over routes so the per-route cap is not what stops them.
            if let Some(p) = fills.try_acquire(ip, &format!("r{}", i % 4)) {
                anonymous_granted += 1;
                held.push(p);
            }
        }
        assert_eq!(anonymous_granted, MAX_CONCURRENT_ORIGIN_FILLS_ANONYMOUS);
        let gateway_permit = fills.try_acquire(gateway, "r-gateway");
        assert!(gateway_permit.is_some());
        drop(held);
        drop(gateway_permit);
        // Everything is released: the anonymous share is available again.
        assert!(fills.try_acquire(anon, "r1").is_some());

        // In-flight response bytes.
        let bytes = ResponseByteBudget::new();
        let _a = bytes
            .try_reserve(anon, MAX_INFLIGHT_RESPONSE_BYTES_PER_IP)
            .unwrap();
        assert!(bytes.try_reserve(anon, 1).is_none());
        let _g = bytes
            .try_reserve(gateway, MAX_INFLIGHT_RESPONSE_BYTES_PER_IP + 1)
            .unwrap();
    }

    #[tokio::test]
    async fn policy_response_signers_replace_witness_keys_for_envelopes() {
        use crate::policy::EdgeResponseSigner;
        use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, EDGE_RESP_MLDSA_DOMAIN};

        let witness_key = SigningKey::from_bytes(&[81u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let signer_key = SigningKey::from_bytes(&[82u8; 32]);
        let signer = EdgeResponseSigner {
            public_key_hex: hex::encode(signer_key.verifying_key().to_bytes()),
            pq_pubkey_sha256: Some(
                mldsa65_pubkey_sha256(&derive_mldsa_seed(
                    EDGE_RESP_MLDSA_DOMAIN,
                    &signer_key.to_bytes(),
                ))
                .unwrap(),
            ),
        };
        let node_key = Arc::new(SigningKey::from_bytes(&[83u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let now_unix = chrono::Utc::now().timestamp();
        let policy_with = |version: u64, trust: crate::policy::EdgePolicyTrust| {
            SignedEdgePolicy::sign(
                EdgePolicyDocument {
                    schema_version: 1,
                    policy_version: version,
                    issued_at_unix: now_unix,
                    expires_at_unix: now_unix + 3600,
                    rollout_mode: "tier1_verified".into(),
                    allow_direct_public_solana_reads: true,
                    max_cache_fraction_pct: 20,
                    max_entry_bytes: 4 * 1024 * 1024,
                    origins: Vec::new(),
                    trust,
                },
                "w",
                &witness_key,
            )
            .unwrap()
        };
        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy_with(1, Default::default())),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let rt = handle.runtime.clone();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let body = b"{}";
        let by_witness = EdgeEnvelope::sign(
            "r",
            "k",
            200,
            1,
            now_ms,
            now_ms + 60_000,
            body,
            "w",
            &witness_key,
        );
        let by_signer = EdgeEnvelope::sign(
            "r",
            "k",
            200,
            1,
            now_ms,
            now_ms + 60_000,
            body,
            "s",
            &signer_key,
        );

        // No restriction: the witness key signs responses, a stranger's key does not.
        let epoch_before = rt
            .verify_envelope(&by_witness, body, "r", "k", 200, now_ms)
            .unwrap();
        assert!(rt
            .verify_envelope(&by_signer, body, "r", "k", 200, now_ms)
            .is_err());

        // The policy names a dedicated response signer: only that key is accepted now, and the
        // epoch moved so entries cached under the old rule are verified again.
        handle
            .update_policy(policy_with(
                2,
                crate::policy::EdgePolicyTrust {
                    response_signers: vec![signer.clone()],
                    stream_node_pubkeys: vec!["ee".repeat(32)],
                },
            ))
            .unwrap();
        let epoch_after = rt
            .verify_envelope(&by_signer, body, "r", "k", 200, now_ms)
            .unwrap();
        assert!(epoch_after > epoch_before);
        assert!(rt
            .verify_envelope(&by_witness, body, "r", "k", 200, now_ms)
            .is_err());
        // The signer's ML-DSA-65 pin is enforced too.
        let mut no_pq = by_signer.clone();
        no_pq.pq_signature = None;
        assert!(rt
            .verify_envelope(&no_pq, body, "r", "k", 200, now_ms)
            .is_err());

        // This node is not among the stream nodes the policy names.
        let policy = rt.current_policy().unwrap();
        assert!(!policy.document.trust.node_may_serve_streams(&node_pk));
        handle
            .update_policy(policy_with(
                3,
                crate::policy::EdgePolicyTrust {
                    response_signers: vec![signer],
                    stream_node_pubkeys: vec![node_pk.clone()],
                },
            ))
            .unwrap();
        assert!(rt
            .current_policy()
            .unwrap()
            .document
            .trust
            .node_may_serve_streams(&node_pk));
        // Unchanged signer set: no needless cache re-verification.
        assert_eq!(
            rt.verify_envelope(&by_signer, body, "r", "k", 200, now_ms)
                .unwrap(),
            epoch_after
        );

        handle.shutdown();
    }

    #[test]
    fn local_limit_rejections_are_marked_as_overload() {
        let limited = json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "edge_origin_miss_rate_limited"}),
        );
        assert_eq!(limited.headers().get(HDR_EDGE_OVERLOAD).unwrap(), "1");
        let saturated = json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "edge_overloaded"}),
        );
        assert!(saturated.headers().contains_key(HDR_EDGE_OVERLOAD));
        // Failures are not overload: an upstream error must still count against the node.
        for code in [
            "upstream_failed",
            "origin_envelope_invalid",
            "edge_policy_unavailable",
        ] {
            let resp = json_response(StatusCode::BAD_GATEWAY, json!({ "error": code }));
            assert!(!resp.headers().contains_key(HDR_EDGE_OVERLOAD), "{code}");
        }
        assert!(grpc_error_response(8, "busy")
            .headers()
            .contains_key(HDR_EDGE_OVERLOAD));
        assert!(!grpc_error_response(14, "down")
            .headers()
            .contains_key(HDR_EDGE_OVERLOAD));
    }

    #[tokio::test]
    async fn gateway_credential_opens_a_session_bound_to_this_node() {
        use crate::gateway_auth::sign_gateway_request;

        let witness_key = SigningKey::from_bytes(&[91u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[92u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: None,
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let rt = handle.runtime.clone();
        let gateway_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let session = SigningKey::from_bytes(&[93u8; 32]);
        let session_pk = session.verifying_key().to_bytes();
        let headers_for = |value: &str| {
            let mut h = HeaderMap::new();
            h.insert(HDR_GATEWAY_AUTH, value.parse().unwrap());
            h
        };
        let auth = sign_gateway_request(&session, &node_pk, now_ms);

        // Before the credential is presented the session is unknown and the caller anonymous.
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&auth)),
            (ClientKey::Ip(gateway_ip), true)
        );
        assert_eq!(rt.max_conns_for(gateway_ip), MAX_EDGE_CONNS_PER_IP);

        // A credential signed by anyone but a trusted witness opens nothing.
        let rogue = GatewayCredential::sign(
            &session_pk,
            now_ms,
            now_ms + 600_000,
            "rogue",
            &SigningKey::from_bytes(&[99u8; 32]),
        )
        .unwrap();
        assert!(rt
            .accept_gateway_credential(gateway_ip, &rogue, now_ms)
            .is_err());
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&auth)).0,
            ClientKey::Ip(gateway_ip)
        );

        let cred =
            GatewayCredential::sign(&session_pk, now_ms, now_ms + 600_000, "w", &witness_key)
                .unwrap();
        rt.accept_gateway_credential(gateway_ip, &cred, now_ms)
            .unwrap();
        // Presenting a credential alone MUST NOT elevate `peer_ip` before PoP (`HDR_GATEWAY_AUTH`).
        assert_eq!(rt.max_conns_for(gateway_ip), MAX_EDGE_CONNS_PER_IP);
        let mut key8 = [0u8; 8];
        key8.copy_from_slice(&session_pk[..8]);
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&auth)),
            (ClientKey::Gateway(key8), false)
        );
        // Second use of the same header value takes the cached path.
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&auth)).0,
            ClientKey::Gateway(key8)
        );
        assert_eq!(rt.max_conns_for(gateway_ip), MAX_EDGE_CONNS_PER_GATEWAY_IP);

        // Never over plaintext from a remote address.
        assert_eq!(
            rt.classify_caller(gateway_ip, false, &headers_for(&auth)),
            (ClientKey::Ip(gateway_ip), false)
        );
        // A header signed for another node (what a rogue node could replay) is anonymous.
        let for_other_node = sign_gateway_request(&session, &"ab".repeat(32), now_ms);
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&for_other_node)),
            (ClientKey::Ip(gateway_ip), false)
        );
        // So is one signed by a key that merely claims the session's public key.
        let forged = auth.replace(&auth[auth.len() - 128..], &"0".repeat(128));
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&forged))
                .0,
            ClientKey::Ip(gateway_ip)
        );
        // A stale timestamp is refused even for a live session.
        let stale = sign_gateway_request(&session, &node_pk, now_ms - 10 * 60 * 1000);
        assert_eq!(
            rt.classify_caller(gateway_ip, true, &headers_for(&stale)).0,
            ClientKey::Ip(gateway_ip)
        );

        // Over the wire (loopback): hello with a bad credential is rejected, a good one is
        // accepted, and an unknown session is reported back so the gateway can re-present.
        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{base}{GATEWAY_HELLO_PATH}"))
            .body(serde_json::to_vec(&rogue).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let session2 = SigningKey::from_bytes(&[94u8; 32]);
        let auth2 = sign_gateway_request(&session2, &node_pk, now_ms);
        let resp = client
            .get(format!("{base}/edge/api/pipe-api/v1/x"))
            .header(HDR_GATEWAY_AUTH, &auth2)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.headers().get(HDR_GATEWAY_AUTH_STATUS).unwrap(),
            "unknown"
        );
        let cred2 = GatewayCredential::sign(
            &session2.verifying_key().to_bytes(),
            now_ms,
            now_ms + 600_000,
            "w",
            &witness_key,
        )
        .unwrap();
        let resp = client
            .post(format!("{base}{GATEWAY_HELLO_PATH}"))
            .body(serde_json::to_vec(&cred2).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let resp = client
            .get(format!("{base}/edge/api/pipe-api/v1/x"))
            .header(HDR_GATEWAY_AUTH, &auth2)
            .send()
            .await
            .unwrap();
        assert!(!resp.headers().contains_key(HDR_GATEWAY_AUTH_STATUS));

        handle.shutdown();
    }

    #[test]
    fn edge_per_ip_conn_cap_and_origin_miss_rate_limit_protect_honest_nodes() {
        let counts: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let attacker_v4: IpAddr = "198.51.100.20".parse().unwrap();
        let other_v4: IpAddr = "203.0.113.9".parse().unwrap();
        let mut guards = Vec::new();
        for _ in 0..MAX_EDGE_CONNS_PER_IP {
            guards.push(
                EdgeIpConnGuard::try_acquire(&counts, attacker_v4, MAX_EDGE_CONNS_PER_IP)
                    .expect("within per-IP cap"),
            );
        }
        // Single attacker IP cannot monopolize global edge connection slots
        assert!(
            EdgeIpConnGuard::try_acquire(&counts, attacker_v4, MAX_EDGE_CONNS_PER_IP).is_none()
        );
        // Honest peer IP is completely unaffected
        assert!(EdgeIpConnGuard::try_acquire(&counts, other_v4, MAX_EDGE_CONNS_PER_IP).is_some());
        guards.pop();
        assert!(
            EdgeIpConnGuard::try_acquire(&counts, attacker_v4, MAX_EDGE_CONNS_PER_IP).is_some()
        );

        // IPv6 /48 grouping blocks address-rotation bypasses
        let v6_a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:9999::2".parse().unwrap();
        let mut v6_guards = Vec::new();
        for _ in 0..MAX_EDGE_CONNS_PER_IP {
            v6_guards
                .push(EdgeIpConnGuard::try_acquire(&counts, v6_a, MAX_EDGE_CONNS_PER_IP).unwrap());
        }
        assert!(EdgeIpConnGuard::try_acquire(&counts, v6_b, MAX_EDGE_CONNS_PER_IP).is_none());

        // Cache-busting miss rate limit caps misses at 60/min while allowing hits up to 600/min
        let lim = IpRateLimiter::new();
        for _ in 0..MAX_MISS_RPM_PER_IP {
            assert!(lim.allow_miss(attacker_v4));
        }
        assert!(!lim.allow_miss(attacker_v4));
        assert!(lim.allow(attacker_v4));

        // Botnet IP flood (> MAX_RPM_BUCKETS unique IPs) evicts oldest buckets instead of locking
        // out honest clients or Lattice Tier-1 health probes.
        for i in 0..(MAX_RPM_BUCKETS + 32) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                198,
                51,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            let _ = lim.allow(ip);
        }
        assert!(
            lim.allow(other_v4),
            "honest IP must not be globally locked out when rate-limiter table is full"
        );
        assert!(
            lim.allow_health(other_v4),
            "isolated health limiter must continue admitting Tier-1 probes under data flood"
        );
    }

    #[tokio::test]
    async fn edge_policy_update_rejects_version_and_timestamp_rollback() {
        let witness_key = SigningKey::from_bytes(&[83u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[84u8; 32]));
        let tmp = tempfile::tempdir().unwrap();
        let now_unix = chrono::Utc::now().timestamp();

        let mk_pol = |ver: u64, issued: i64| {
            SignedEdgePolicy::sign(
                EdgePolicyDocument {
                    schema_version: 1,
                    policy_version: ver,
                    issued_at_unix: issued,
                    expires_at_unix: now_unix + 3600,
                    rollout_mode: "tier1_verified".into(),
                    allow_direct_public_solana_reads: true,
                    max_cache_fraction_pct: 20,
                    max_entry_bytes: 1024 * 1024,
                    origins: vec![],
                    trust: Default::default(),
                },
                "w-rb",
                &witness_key,
            )
            .unwrap()
        };

        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 10 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 2 * 1024 * 1024,
            initial_policy: Some(mk_pol(5, now_unix)),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();

        // Lower policy_version MUST fail
        assert!(handle.update_policy(mk_pol(4, now_unix + 10)).is_err());
        assert_eq!(handle.status().policy_version, Some(5));

        // Same policy_version with older issued_at_unix MUST fail
        assert!(handle.update_policy(mk_pol(5, now_unix - 10)).is_err());
        assert_eq!(handle.status().policy_version, Some(5));

        // Newer policy_version MUST succeed
        handle.update_policy(mk_pol(6, now_unix + 1)).unwrap();
        assert_eq!(handle.status().policy_version, Some(6));

        // Private auth header check MUST reject `x-token` as non-cacheable auth
        let mut h = HeaderMap::new();
        h.insert("x-token", "secret-grpc-key".parse().unwrap());
        assert!(has_private_auth_headers(&h));

        // MIME sanitizer MUST reject comma-smuggled multi-type headers and reconstruct clean essence
        assert_eq!(
            sanitize_cached_rest_content_type("application/json; charset=utf-8, text/html"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_cached_rest_content_type("Application/JSON; foo=bar; charset=\"UTF-8\""),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            sanitize_cached_rest_content_type("text/html; charset=utf-8"),
            "application/octet-stream"
        );

        handle.shutdown();
    }

    #[tokio::test]
    async fn edge_chunked_body_external_h2_deadline_and_grpc_encoding_validation() {
        // 1. Multi-header `grpc-encoding` smuggling MUST be rejected
        let mut h = HeaderMap::new();
        h.append("grpc-encoding", "identity".parse().unwrap());
        assert!(headers_have_only_identity_grpc_encoding(&h));
        h.append("grpc-encoding", "gzip".parse().unwrap());
        assert!(!headers_have_only_identity_grpc_encoding(&h));

        // 2. Unary gRPC body validation rejects empty, multi-frame, compressed & truncated frames
        let good = encode_grpc_frame(b"hello-unary");
        assert!(validate_uncompressed_grpc_unary_body(&good).is_ok());
        assert!(validate_uncompressed_grpc_unary_body(&[]).is_err());
        let mut two_frames = good.to_vec();
        two_frames.extend_from_slice(&good);
        assert!(validate_uncompressed_grpc_unary_body(&two_frames).is_err());
        let mut compressed = good.to_vec();
        compressed[0] = 1;
        assert!(validate_uncompressed_grpc_unary_body(&compressed).is_err());
        assert!(validate_uncompressed_grpc_unary_body(&good[..good.len() - 1]).is_err());

        // 3. ChunkedRateLimitedBody yields <= 64 KiB slices with exact size_hint() and NEVER
        //    reports is_end_stream() == true right after yielding a single <= 64 KiB slice.
        let tmp = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(tmp.path(), 1024 * 1024, 2 * 1024 * 1024).unwrap();
        let small = Bytes::from(vec![0x33u8; 8 * 1024]);
        let mut small_body = ChunkedRateLimitedBody::from_slices(
            [small.clone()],
            None,
            Arc::new(RateLimiter::new(0)),
            cache.clone(),
            None,
            None,
        );
        let first = small_body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), small);
        assert!(
            !hyper::body::Body::is_end_stream(&small_body),
            "ChunkedRateLimitedBody must stay non-end-stream after yielding <= 64 KiB slice"
        );
        assert!(small_body.frame().await.is_none());

        let big = Bytes::from(vec![0x5Au8; 150 * 1024]);
        let mut body = ChunkedRateLimitedBody::from_slices(
            [big.clone()],
            Some(grpc_ok_trailers()),
            Arc::new(RateLimiter::new(0)),
            cache,
            None,
            None,
        );
        assert_eq!(
            hyper::body::Body::size_hint(&body).exact(),
            Some(150 * 1024)
        );
        let mut chunks = 0usize;
        let mut reassembled = Vec::new();
        let mut saw_trailers = false;
        while let Some(frame) = body.frame().await {
            let f = frame.unwrap();
            if let Some(d) = f.data_ref() {
                assert!(d.len() <= EDGE_RESPONSE_CHUNK_BYTES);
                reassembled.extend_from_slice(d);
                chunks += 1;
            } else if f.trailers_ref().is_some() {
                saw_trailers = true;
            }
        }
        assert_eq!(chunks, 3);
        assert_eq!(reassembled, big.as_ref());
        assert!(saw_trailers);

        // 4. External ConnStreamTracker deadline fires inside GuardedEdgeIo::poll_read even when
        //    downstream never polls the response body (H2 SETTINGS_INITIAL_WINDOW_SIZE = 0).
        let (client_io, _server_peer) = tokio::io::duplex(64);
        let tracker = Arc::new(ConnStreamTracker::default());
        let mut guarded = GuardedEdgeIo::new(client_io, tracker.clone());
        let guard = ActiveRequestGuard::enter(&tracker);
        let dropped_stream_id = guard.stream_id;
        guard.set_deadline(tokio::time::Instant::now() + Duration::from_millis(60));
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(2), guarded.read(&mut buf))
            .await
            .expect("GuardedEdgeIo::poll_read must wake and fail on external stream deadline")
            .expect_err("expired stream deadline must return TimedOut");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(guard);

        // 5. Late set_deadline / set_progress_deadline after ActiveRequestGuard drop MUST be a
        //    safe no-op (preventing P0-5 leaked stream_id killing healthy H2 connections).
        tracker.set_deadline(
            dropped_stream_id,
            tokio::time::Instant::now() + Duration::from_millis(10),
        );
        tracker.set_progress_deadline(
            dropped_stream_id,
            tokio::time::Instant::now() + Duration::from_millis(10),
        );
        assert!(tracker.earliest_deadline().is_none());

        // 6. Rate-limited stream pauses its progress deadline while unthrottled stream enforces it.
        let g2 = ActiveRequestGuard::enter(&tracker);
        g2.clear_deadline();
        g2.set_progress_deadline(tokio::time::Instant::now() + Duration::from_millis(50));
        assert!(tracker.earliest_deadline().is_some());
        g2.set_rate_limited(true);
        assert!(tracker.earliest_deadline().is_none());
        g2.set_rate_limited(false);
        assert!(tracker.earliest_deadline().is_some());
        drop(g2);
        assert_eq!(tracker.rate_limit_waiters.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn grpc_stream_deadlines_state_machine_and_chunked_pacing_under_window_1() {
        use futures_util::FutureExt;

        // 1. Atomic StreamDeadlines state machine (P1-5 + P0-3):
        //    unread_frames and in_flight_chunk transitions stay serialized under deadlines mutex.
        let tracker = Arc::new(ConnStreamTracker::default());
        let guard = ActiveRequestGuard::enter(&tracker);
        let sid = guard.stream_id;
        guard.clear_deadline();
        assert!(tracker.earliest_deadline().is_none());

        let base = tokio::time::Instant::now();
        let t1 = base + Duration::from_secs(10);
        let t2 = base + Duration::from_secs(20);
        let t3 = base + Duration::from_secs(30);
        let t4 = base + Duration::from_secs(40);
        let t5 = base + Duration::from_secs(50);
        let t6 = base + Duration::from_secs(60);
        let t7 = base + Duration::from_secs(70);

        // Queue frame 1 -> arms progress deadline at t1.
        tracker.on_grpc_frame_queued(sid, t1);
        assert_eq!(tracker.earliest_deadline(), Some(t1));
        // Queue frame 2 -> unread_frames becomes 2, must NOT overwrite existing progress deadline.
        tracker.on_grpc_frame_queued(sid, t2);
        assert_eq!(tracker.earliest_deadline(), Some(t1));

        // Dequeue frame 1 -> unread_frames = 1, in_flight_chunk = true, arms t3.
        guard.on_grpc_frame_dequeued(t3);
        assert_eq!(tracker.earliest_deadline(), Some(t3));

        // Mid-frame chunk drained (has_more_in_frame = true) -> stays in_flight, refreshes to t4.
        guard.on_grpc_chunk_drained(true, t4);
        assert_eq!(tracker.earliest_deadline(), Some(t4));

        // Final slice of frame 1 drained while frame 2 is still unread -> keeps progress armed at t5.
        guard.on_grpc_chunk_drained(false, t5);
        assert_eq!(tracker.earliest_deadline(), Some(t5));

        // Dequeue frame 2 -> unread_frames = 0, in_flight_chunk = true -> MUST stay armed at t6!
        guard.on_grpc_frame_dequeued(t6);
        assert_eq!(tracker.earliest_deadline(), Some(t6));

        // Final slice of frame 2 drained with unread_frames == 0 -> clears progress deadline!
        guard.on_grpc_chunk_drained(false, t7);
        assert!(tracker.earliest_deadline().is_none());

        // Aborted queue rolls back unread_frames and clears progress when nothing is in-flight.
        tracker.on_grpc_frame_queued(sid, t1);
        assert_eq!(tracker.earliest_deadline(), Some(t1));
        tracker.on_grpc_frame_queue_aborted(sid);
        assert!(tracker.earliest_deadline().is_none());

        // Clean close (grpc_status == 0) scales total drain deadline by upload rate AND arms
        // progress deadline (which pauses during rate_limited while total stays bounded).
        let clean_total_dur = compute_transfer_deadline(
            MAX_SUBSCRIBER_QUEUE_BYTES as u64,
            64 * 1024,
            EDGE_WRITE_STALL_TIMEOUT,
        );
        assert!(
            clean_total_dur >= Duration::from_secs(600),
            "clean close drain total deadline must scale with queue/upload_rate, got {clean_total_dur:?}"
        );
        let clean_total = base + clean_total_dur;
        let clean_prog = base + EDGE_WRITE_STALL_TIMEOUT;
        tracker.set_clean_drain_deadlines(sid, clean_total, clean_prog);
        assert_eq!(tracker.earliest_deadline(), Some(clean_prog));
        guard.set_rate_limited(true);
        assert_eq!(
            tracker.earliest_deadline(),
            Some(clean_total),
            "rate_limited must pause progress deadline and fall back to scaled total drain deadline"
        );
        guard.set_rate_limited(false);
        assert!(tracker.earliest_deadline().unwrap() < clean_total);
        drop(guard);

        // 2. Chunked pacing + permit retention + anti-16MiB:1B upload-limiter burn:
        let tmp = tempfile::tempdir().unwrap();
        let cache = EdgeCache::open(tmp.path(), 1024 * 1024, 2 * 1024 * 1024).unwrap();
        let limiter_64k = Arc::new(RateLimiter::new(64 * 1024));
        assert_eq!(grpc_stream_chunk_bytes(limiter_64k.rate_bps()), 8192);

        let tracker_chunk = Arc::new(ConnStreamTracker::default());
        let g_chunk = ActiveRequestGuard::enter(&tracker_chunk);
        let sid_chunk = g_chunk.stream_id;
        g_chunk.clear_deadline();
        let (tx, rx) = mpsc::channel::<GrpcQueuedFrame>(4);
        let budget = Arc::new(Semaphore::new(MAX_SUBSCRIBER_QUEUE_BYTES));
        let payload_len = 200 * 1024usize;
        let permit = budget
            .clone()
            .try_acquire_many_owned(payload_len as u32)
            .unwrap();
        tracker_chunk.on_grpc_frame_queued(
            sid_chunk,
            tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
        );
        tx.try_send(GrpcQueuedFrame::Data(
            Bytes::from(vec![0xABu8; payload_len]),
            permit,
            None,
        ))
        .unwrap();

        let mut body =
            build_grpc_downstream_body(rx, (), g_chunk, limiter_64k, cache.clone(), None, None);
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.len(), 8192);
        assert_eq!(
            cache.stats().bytes_served,
            8192,
            "only one <= chunk_bytes slice may be charged to upload_limiter / bytes_served at a time"
        );
        assert_eq!(
            budget.available_permits(),
            MAX_SUBSCRIBER_QUEUE_BYTES - payload_len,
            "byte-budget permit must remain held until the final slice is drained"
        );
        assert!(
            tracker_chunk.earliest_deadline().is_some(),
            "progress deadline must remain armed while chunk 1 is in-flight"
        );
        drop(body);
        drop(tx);
        assert_eq!(budget.available_permits(), MAX_SUBSCRIBER_QUEUE_BYTES);

        // 3. Full frame drain releases byte-budget permit and clears progress ONLY on the
        //    post-final-slice poll (after Hyper drains the final chunk from h2::pending_send).
        let cache_fast = EdgeCache::open(tmp.path(), 1024 * 1024, 2 * 1024 * 1024).unwrap();
        let tracker_fast = Arc::new(ConnStreamTracker::default());
        let g_fast = ActiveRequestGuard::enter(&tracker_fast);
        let sid_fast = g_fast.stream_id;
        g_fast.clear_deadline();
        let (tx_fast, rx_fast) = mpsc::channel::<GrpcQueuedFrame>(4);
        let permit_fast = budget
            .clone()
            .try_acquire_many_owned(payload_len as u32)
            .unwrap();
        tracker_fast.on_grpc_frame_queued(
            sid_fast,
            tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
        );
        let orig = Bytes::from(vec![0x55u8; payload_len]);
        tx_fast
            .try_send(GrpcQueuedFrame::Data(orig.clone(), permit_fast, None))
            .unwrap();
        let mut body_fast = build_grpc_downstream_body(
            rx_fast,
            (),
            g_fast,
            Arc::new(RateLimiter::new(0)),
            cache_fast.clone(),
            None,
            None,
        );
        let mut reassembled = Vec::with_capacity(payload_len);
        let mut slice_lens = Vec::new();
        for _ in 0..4 {
            let chunk = body_fast
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            assert!(chunk.len() <= EDGE_RESPONSE_CHUNK_BYTES);
            slice_lens.push(chunk.len());
            reassembled.extend_from_slice(&chunk);
            assert!(
                tracker_fast.earliest_deadline().is_some(),
                "progress deadline must stay armed after yielding each slice including the final slice"
            );
            assert_eq!(
                budget.available_permits(),
                MAX_SUBSCRIBER_QUEUE_BYTES - payload_len
            );
        }
        assert_eq!(slice_lens, vec![65536, 65536, 65536, 8192]);
        assert_eq!(reassembled, orig.as_ref());
        assert_eq!(cache_fast.stats().bytes_served, payload_len as u64);

        // Next poll (while rx_fast is still open & empty) simulates Hyper returning after draining
        // the final slice -> releases permit and clears progress deadline immediately.
        assert!(body_fast.frame().now_or_never().is_none());
        assert_eq!(budget.available_permits(), MAX_SUBSCRIBER_QUEUE_BYTES);
        assert!(
            tracker_fast.earliest_deadline().is_none(),
            "idle open gRPC stream must clear progress deadline once final slice has drained"
        );
        drop(body_fast);
        drop(tx_fast);

        // 4. Real HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE = 1 stall defense:
        //    only 1 chunk (8 KiB) is paced into h2::pending_send (never 200 KiB), progress stays
        //    armed while stalled, and GuardedEdgeIo tears down the connection on progress expiry.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let h2_tracker = Arc::new(ConnStreamTracker::default());
        let h2_cache = EdgeCache::open(tmp.path(), 1024 * 1024, 2 * 1024 * 1024).unwrap();
        let h2_limiter = Arc::new(RateLimiter::new(64 * 1024));
        let (tx_h2, rx_h2) = mpsc::channel::<GrpcQueuedFrame>(4);
        let rx_slot = Arc::new(Mutex::new(Some(rx_h2)));
        let sid_slot = Arc::new(AtomicU64::new(0));

        let srv_tracker = h2_tracker.clone();
        let srv_cache = h2_cache.clone();
        let srv_limiter = h2_limiter.clone();
        let srv_rx_slot = rx_slot.clone();
        let srv_sid_slot = sid_slot.clone();
        let srv_task = tokio::spawn(async move {
            let guarded = GuardedEdgeIo::new(server_io, srv_tracker.clone());
            let svc = service_fn(move |_req: Request<Incoming>| {
                let tracker = srv_tracker.clone();
                let cache = srv_cache.clone();
                let limiter = srv_limiter.clone();
                let rx = srv_rx_slot.lock().unwrap().take().unwrap();
                let sid_out = srv_sid_slot.clone();
                async move {
                    let g = ActiveRequestGuard::enter(&tracker);
                    g.clear_deadline();
                    sid_out.store(g.stream_id, Ordering::Release);
                    let body = build_grpc_downstream_body(rx, (), g, limiter, cache, None, None);
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(body)
                            .unwrap(),
                    )
                }
            });
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(guarded), svc)
                .await
        });

        let (mut sender, client_conn) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(1)
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        let client_conn_task = tokio::spawn(async move {
            let _ = client_conn.await;
        });

        let req = Request::builder()
            .method("POST")
            .uri("http://localhost/test.Stream/Subscribe")
            .header("content-type", "application/grpc")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let _stalled_resp = sender.send_request(req).await.unwrap();
        let h2_sid = sid_slot.load(Ordering::Acquire);
        assert!(h2_sid > 0);

        let permit_h2 = budget
            .clone()
            .try_acquire_many_owned(payload_len as u32)
            .unwrap();
        h2_tracker.on_grpc_frame_queued(
            h2_sid,
            tokio::time::Instant::now() + EDGE_WRITE_STALL_TIMEOUT,
        );
        tx_h2
            .try_send(GrpcQueuedFrame::Data(
                Bytes::from(vec![0xCDu8; payload_len]),
                permit_h2,
                None,
            ))
            .unwrap();

        // Give h2 enough time to pull chunk 1 (8 KiB) into pending_send and stall on window=1.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            h2_cache.stats().bytes_served,
            8192,
            "SETTINGS_INITIAL_WINDOW_SIZE=1 client must NOT burn more than one chunk_bytes slice"
        );
        assert!(
            h2_tracker.earliest_deadline().is_some(),
            "progress deadline must remain armed while 8 KiB chunk is parked in h2::pending_send"
        );

        // Shorten the armed progress deadline to simulate 15s stall expiration without sleeping 15s.
        h2_tracker.set_progress_deadline(
            h2_sid,
            tokio::time::Instant::now() + Duration::from_millis(40),
        );
        let srv_res = tokio::time::timeout(Duration::from_secs(2), srv_task)
            .await
            .expect("GuardedEdgeIo must terminate stalled SETTINGS_INITIAL_WINDOW_SIZE=1 H2 conn")
            .unwrap();
        assert!(
            srv_res.is_err(),
            "stalled H2 server connection must exit with TimedOut error"
        );
        drop(_stalled_resp);
        drop(tx_h2);
        let _ = client_conn_task.await;
    }

    #[tokio::test]
    async fn guarded_edge_io_resets_stale_throughput_timer_across_rate_limit_and_keepalive_reuse() {
        use tokio::io::AsyncWriteExt;

        // 1. Stale throughput_timer MUST reset across rate_limit_waiters pause/unpause.
        let (client_io, mut peer_io) = tokio::io::duplex(16 * 1024);
        let tracker = Arc::new(ConnStreamTracker::default());
        let mut guarded = GuardedEdgeIo::with_write_stall_timeout(
            client_io,
            tracker.clone(),
            Duration::from_millis(60),
        );
        let mut guard = ActiveRequestGuard::enter(&tracker);
        guard.clear_deadline();
        guard.mark_large_transfer();

        // Small write (< 4 KiB) arms throughput_timer (60ms).
        assert_eq!(guarded.write(&[b'a'; 100]).await.unwrap(), 100);
        // Server pauses stream on upload_limiter for 100ms (> 60ms timer!).
        guard.set_rate_limited(true);
        tokio::time::sleep(Duration::from_millis(100)).await;
        guard.set_rate_limited(false);

        // Both poll_read (poll_stream_deadlines) and subsequent write MUST NOT fire stale timer!
        peer_io.write_all(b"x").await.unwrap();
        let mut rbuf = [0u8; 4];
        assert_eq!(guarded.read(&mut rbuf).await.unwrap(), 1);
        assert_eq!(guarded.write(&[b'b'; 100]).await.unwrap(), 100);

        // Staying unthrottled without reaching 4 KiB within 60ms MUST still trigger TimedOut.
        tokio::time::sleep(Duration::from_millis(90)).await;
        let err = guarded
            .read(&mut rbuf)
            .await
            .expect_err("unthrottled sub-4KiB trickle must still fail throughput floor");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(guard);

        // 2. Stale throughput_timer MUST reset across idle keep-alive reuse between Req 1 & Req 2.
        let (client_io2, mut peer_io2) = tokio::io::duplex(16 * 1024);
        let tracker2 = Arc::new(ConnStreamTracker::default());
        let mut guarded2 = GuardedEdgeIo::with_write_stall_timeout(
            client_io2,
            tracker2.clone(),
            Duration::from_millis(60),
        );

        let mut req1 = ActiveRequestGuard::enter(&tracker2);
        req1.clear_deadline();
        req1.mark_large_transfer();
        // Final 100B tail write of Req 1 arms throughput_timer (60ms).
        assert_eq!(guarded2.write(&[b'1'; 100]).await.unwrap(), 100);
        // Req 1 completes; connection sits idle > 60ms without guarded2 being polled.
        drop(req1);
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Req 2 starts on the same keep-alive connection.
        let mut req2 = ActiveRequestGuard::enter(&tracker2);
        req2.clear_deadline();
        req2.mark_large_transfer();
        peer_io2.write_all(b"y").await.unwrap();
        assert_eq!(guarded2.read(&mut rbuf).await.unwrap(), 1);
        assert_eq!(guarded2.write(&[b'2'; 100]).await.unwrap(), 100);

        // Now if Req 2 itself stalls below 4 KiB for > 60ms, its fresh throughput_timer fires.
        tokio::time::sleep(Duration::from_millis(90)).await;
        let err2 = guarded2
            .read(&mut rbuf)
            .await
            .expect_err("Req 2 stalling below 4 KiB must fire its own fresh throughput_timer");
        assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);
        drop(req2);

        // 3. write_stall_timer for Poll::Pending MUST fire even while rate_limit_waiters > 0.
        struct AlwaysPendingWriteIo;
        impl AsyncWrite for AlwaysPendingWriteIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        let tracker3 = Arc::new(ConnStreamTracker::default());
        let mut g3 = ActiveRequestGuard::enter(&tracker3);
        g3.clear_deadline();
        g3.mark_large_transfer();
        g3.set_rate_limited(true);
        let mut pending_io = GuardedEdgeIo::with_write_stall_timeout(
            AlwaysPendingWriteIo,
            tracker3.clone(),
            Duration::from_millis(60),
        );
        let stall_err = tokio::time::timeout(Duration::from_secs(2), pending_io.write(b"hello"))
            .await
            .expect("write_stall_timer must wake Pending write")
            .expect_err("Pending write must time out even when rate_limit_waiters > 0");
        assert_eq!(stall_err.kind(), std::io::ErrorKind::TimedOut);
        drop(g3);

        // 4. GuardedResponseBody MUST drop `guard` BEFORE `inner` so active_large_transfers is
        //    decremented before ChunkedRateLimitedBody::drop clears rate_limit_waiters.
        struct DropOrderProbeBody {
            tracker: Arc<ConnStreamTracker>,
            seen_large_on_drop: Arc<AtomicUsize>,
        }
        impl Drop for DropOrderProbeBody {
            fn drop(&mut self) {
                self.seen_large_on_drop.store(
                    self.tracker.active_large_transfers.load(Ordering::Acquire),
                    Ordering::Release,
                );
            }
        }
        impl hyper::body::Body for DropOrderProbeBody {
            type Data = Bytes;
            type Error = std::io::Error;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<std::io::Result<Frame<Self::Data>>>> {
                Poll::Ready(None)
            }
            fn size_hint(&self) -> hyper::body::SizeHint {
                hyper::body::SizeHint::with_exact((EDGE_MIN_WRITE_BYTES_PER_WINDOW * 2) as u64)
            }
        }
        let tracker4 = Arc::new(ConnStreamTracker::default());
        let seen_large = Arc::new(AtomicUsize::new(usize::MAX));
        let g4 = ActiveRequestGuard::enter(&tracker4);
        let wrapped = GuardedResponseBody::wrap(
            BodyExt::boxed(DropOrderProbeBody {
                tracker: tracker4.clone(),
                seen_large_on_drop: seen_large.clone(),
            }),
            g4,
            0,
        );
        assert_eq!(tracker4.active_large_transfers.load(Ordering::Acquire), 1);
        drop(wrapped);
        assert_eq!(
            seen_large.load(Ordering::Acquire),
            0,
            "ActiveRequestGuard must drop BEFORE inner BoxBody inside GuardedResponseBody"
        );
    }

    #[test]
    fn grpc_error_response_sanitizes_non_ascii_without_panicking() {
        let resp = grpc_error_response(14, "upstream TLS error: üñîçødé 🚀\r\nforged: 1");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("grpc-status").unwrap(), "14");
        let msg = resp
            .headers()
            .get("grpc-message")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(msg.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        assert!(msg.contains("upstream TLS error:"));
    }

    #[tokio::test]
    async fn verify_envelope_fails_closed_when_policy_is_absent() {
        let witness_key = SigningKey::from_bytes(&[95u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[96u8; 32]));
        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: None,
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let body = b"{\"result\":1}";
        let env = EdgeEnvelope::sign(
            "sol-rpc",
            "key-1",
            200,
            100,
            now_ms,
            now_ms + 60_000,
            body,
            "w1",
            &witness_key,
        );
        assert!(
            handle
                .runtime
                .verify_envelope(&env, body, "sol-rpc", "key-1", 200, now_ms)
                .is_err(),
            "verify_envelope MUST fail closed when no active policy is installed"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn pass2_edge_auth_envelope_epoch_and_anonymous_isolation() {
        use crate::policy::EdgeResponseSigner;
        use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, EDGE_RESP_MLDSA_DOMAIN};

        let witness_key = SigningKey::from_bytes(&[91u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let witness_pq = mldsa65_pubkey_sha256(&derive_mldsa_seed(
            EDGE_RESP_MLDSA_DOMAIN,
            &witness_key.to_bytes(),
        ))
        .unwrap();
        let signer_a_key = SigningKey::from_bytes(&[92u8; 32]);
        let signer_b_key = SigningKey::from_bytes(&[93u8; 32]);
        let signer_a = EdgeResponseSigner {
            public_key_hex: hex::encode(signer_a_key.verifying_key().to_bytes()),
            pq_pubkey_sha256: Some(
                mldsa65_pubkey_sha256(&derive_mldsa_seed(
                    EDGE_RESP_MLDSA_DOMAIN,
                    &signer_a_key.to_bytes(),
                ))
                .unwrap(),
            ),
        };
        let signer_b = EdgeResponseSigner {
            public_key_hex: hex::encode(signer_b_key.verifying_key().to_bytes()),
            pq_pubkey_sha256: Some(
                mldsa65_pubkey_sha256(&derive_mldsa_seed(
                    EDGE_RESP_MLDSA_DOMAIN,
                    &signer_b_key.to_bytes(),
                ))
                .unwrap(),
            ),
        };
        let signer_b_no_pq = EdgeResponseSigner {
            public_key_hex: signer_b.public_key_hex.clone(),
            pq_pubkey_sha256: None,
        };
        let node_key = Arc::new(SigningKey::from_bytes(&[94u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let now_unix = chrono::Utc::now().timestamp();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let policy_with = |version: u64, signers: Vec<EdgeResponseSigner>| {
            SignedEdgePolicy::sign(
                EdgePolicyDocument {
                    schema_version: 1,
                    policy_version: version,
                    issued_at_unix: now_unix,
                    expires_at_unix: now_unix + 3600,
                    rollout_mode: "tier1_verified".into(),
                    allow_direct_public_solana_reads: true,
                    max_cache_fraction_pct: 20,
                    max_entry_bytes: 4 * 1024 * 1024,
                    origins: Vec::new(),
                    trust: crate::policy::EdgePolicyTrust {
                        response_signers: signers,
                        stream_node_pubkeys: Vec::new(),
                    },
                },
                "w",
                &witness_key,
            )
            .unwrap()
        };

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk.clone()],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy_with(1, vec![signer_a.clone(), signer_b.clone()])),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let rt = handle.runtime.clone();
        // Install PQ pin on witness keyset to verify `ks.requires_pq()` is honored for response_signers.
        {
            let mut ws = rt.witness_state.write().unwrap_or_else(|e| e.into_inner());
            ws.0 = ws.0.wrapping_add(1).max(1);
            ws.1 = ws.1.wrapping_add(1).max(1);
            ws.2 = Arc::new(TrustedWitnessKeySet::new(
                vec![witness_pk.clone()],
                vec![witness_pq],
            ));
        }

        // 1. Cross-key pairing `(ed_B, pq_A)` MUST be rejected even when both A and B are trusted.
        let body = b"{\"ok\":true}";
        let env_a = EdgeEnvelope::sign(
            "r",
            "k",
            200,
            1,
            now_ms,
            now_ms + 60_000,
            body,
            "a",
            &signer_a_key,
        );
        let mut env_mixed = EdgeEnvelope::sign(
            "r",
            "k",
            200,
            1,
            now_ms,
            now_ms + 60_000,
            body,
            "b",
            &signer_b_key,
        );
        env_mixed.pq_signature = env_a.pq_signature.clone();
        assert!(
            rt.verify_envelope(&env_mixed, body, "r", "k", 200, now_ms)
                .is_err(),
            "mixed (ed_B, pq_A) cross-key envelope pairing must be rejected"
        );
        assert!(rt
            .verify_envelope(&env_a, body, "r", "k", 200, now_ms)
            .is_ok());

        // 2. Policy update changing `response_signers` bumps `envelope_epoch` WITHOUT invalidating
        //    live gateway sessions (`witness_epoch` stays unchanged), AND a response signer without
        //    PQ pin fails closed when witness keyset requires PQ.
        let gw_key = SigningKey::from_bytes(&[97u8; 32]);
        let gw_pk = gw_key.verifying_key().to_bytes();
        let gw_ip: IpAddr = "198.51.100.77".parse().unwrap();
        let cred_long = crate::gateway_auth::GatewayCredential::sign(
            &gw_pk,
            now_ms,
            now_ms + 3_600_000,
            "w",
            &witness_key,
        )
        .unwrap();
        let exp_long = rt
            .accept_gateway_credential(gw_ip, &cred_long, now_ms)
            .unwrap();
        assert_eq!(exp_long, now_ms + 3_600_000);
        // Authenticate one signed request so `gw_ip` is promoted to `gateway_ips`.
        let gw_auth = crate::gateway_auth::sign_gateway_request(&gw_key, &node_pk, now_ms);
        let mut gw_headers = HeaderMap::new();
        gw_headers.insert(HDR_GATEWAY_AUTH, gw_auth.parse().unwrap());
        assert!(matches!(
            rt.classify_caller(gw_ip, true, &gw_headers).0,
            ClientKey::Gateway(_)
        ));
        assert!(rt.is_authenticated_gateway_ip(gw_ip));

        let witness_epoch_before = rt.snapshot_witnesses().0;
        let env_epoch_before = rt.snapshot_envelope_state().0;
        assert!(
            handle
                .update_policy(policy_with(2, vec![signer_b_no_pq]))
                .is_err(),
            "policy with Ed25519-only response_signer must be rejected at admission when PQ pins are active"
        );
        handle
            .update_policy(policy_with(2, vec![signer_b]))
            .unwrap();
        assert_eq!(
            rt.snapshot_witnesses().0,
            witness_epoch_before,
            "policy response_signers update must not bump witness_epoch and evict gateways"
        );
        assert!(
            rt.snapshot_envelope_state().0 > env_epoch_before,
            "policy response_signers update must bump envelope_epoch"
        );
        assert!(
            rt.is_authenticated_gateway_ip(gw_ip),
            "live gateway session must survive policy response_signers update"
        );
        let mut env_b_ed_only = EdgeEnvelope::sign(
            "r",
            "k",
            200,
            1,
            now_ms,
            now_ms + 60_000,
            body,
            "b",
            &signer_b_key,
        );
        env_b_ed_only.pq_signature = None;
        assert!(
            rt.verify_envelope(&env_b_ed_only, body, "r", "k", 200, now_ms)
                .is_err(),
            "Ed25519-only envelope must fail closed when PQ response_signer pin is enforced"
        );

        // 3. Re-authenticating in a new `witness_epoch` MUST overwrite old `expires_at_ms` instead
        //    of keeping the larger expiry from the previous epoch.
        let witness_key2 = SigningKey::from_bytes(&[98u8; 32]);
        let witness_pk2 = hex::encode(witness_key2.verifying_key().to_bytes());
        {
            let mut ws = rt.witness_state.write().unwrap_or_else(|e| e.into_inner());
            ws.0 = ws.0.wrapping_add(1).max(1);
            ws.1 = ws.1.wrapping_add(1).max(1);
            ws.2 = Arc::new(TrustedWitnessKeySet::new(
                vec![witness_pk, witness_pk2],
                vec![],
            ));
        }
        let new_epoch = rt.snapshot_witnesses().0;
        let cred_short = crate::gateway_auth::GatewayCredential::sign(
            &gw_pk,
            now_ms,
            now_ms + 60_000,
            "w2",
            &witness_key2,
        )
        .unwrap();
        rt.accept_gateway_credential(gw_ip, &cred_short, now_ms)
            .unwrap();
        {
            let sessions = rt
                .gateway_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let sess = sessions.get(&gw_pk).unwrap();
            assert_eq!(sess.witness_epoch, new_epoch);
            assert_eq!(
                sess.expires_at_ms,
                now_ms + 60_000,
                "new-epoch gateway session must not inherit inflated expires_at_ms from prior epoch"
            );
        }

        // 4. Gateway `/_pipe/edge/gateway/hello` has its own limiter so exhausting anonymous RPM
        //    for an IP cannot lock out gateway re-authentication.
        let lim = IpRateLimiter::new();
        let blocked_ip: IpAddr = "198.51.100.88".parse().unwrap();
        for _ in 0..MAX_RPM_PER_IP {
            assert!(lim.allow(blocked_ip));
        }
        assert!(!lim.allow(blocked_ip));
        assert!(
            lim.allow_hello(blocked_ip),
            "hello limiter must stay available even when anonymous request RPM is saturated"
        );

        // 5. Anonymous per-route origin fills & response bytes leave guaranteed gateway headroom.
        let fills = OriginFillLimiter::new();
        let gw_client = ClientKey::Gateway([9u8; 8]);
        let mut held_route = Vec::new();
        for i in 0..64u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, (i + 1) as u8));
            if let Some(p) = fills.try_acquire(ip, "hot-route") {
                held_route.push(p);
            }
        }
        assert_eq!(
            held_route.len(),
            MAX_CONCURRENT_ORIGIN_FILLS_PER_ROUTE_ANONYMOUS
        );
        assert!(
            fills.try_acquire(gw_client, "hot-route").is_some(),
            "gateway must retain per-route origin-fill headroom despite anonymous single-route flood"
        );
        drop(held_route);

        let bytes = ResponseByteBudget::new();
        let mut held_bytes = Vec::new();
        let mut anon_bytes = 0usize;
        for i in 0..64u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, (i + 1) as u8));
            if let Some(g) = bytes.try_reserve(ip, MAX_INFLIGHT_RESPONSE_BYTES_PER_IP) {
                anon_bytes += MAX_INFLIGHT_RESPONSE_BYTES_PER_IP;
                held_bytes.push(g);
            }
        }
        assert_eq!(anon_bytes, MAX_INFLIGHT_RESPONSE_BYTES_ANONYMOUS);
        assert!(
            bytes.try_reserve(gw_client, 16 * 1024 * 1024).is_some(),
            "gateway must retain response-byte headroom despite anonymous byte flood"
        );
        drop(held_bytes);

        handle.shutdown();
    }

    #[tokio::test]
    async fn bidi_geyser_subscribe_streams_without_end_stream_and_preserves_bittorrent_mime() {
        assert_eq!(
            sanitize_cached_rest_content_type("application/x-bittorrent"),
            "application/x-bittorrent"
        );

        let witness_key = SigningKey::from_bytes(&[73u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[74u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());

        // Mock bidirectional Yellowstone Geyser origin that verifies the upstream request stream
        // stays half-open (no immediate END_STREAM after the initial SubscribeRequest frame) and
        // responds immediately upon receiving the first 5-byte length-prefixed gRPC frame.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let Ok((tcp, _)) = upstream_listener.accept().await else {
                return;
            };
            let io = TokioIo::new(tcp);
            let svc = service_fn(move |req: Request<Incoming>| async move {
                let mut body = req.into_body();
                // Read ONLY the first DATA frame (do not wait for END_STREAM).
                let first = body.frame().await.unwrap().unwrap();
                let data = first.into_data().unwrap();
                assert_eq!(data, encode_grpc_frame(b"sub-slots"));
                let (tx, rx) = mpsc::channel::<std::io::Result<Frame<Bytes>>>(8);
                tokio::spawn(async move {
                    let _keep_req_open = body;
                    let _ = tx
                        .send(Ok(Frame::data(encode_grpc_frame(b"slot-200"))))
                        .await;
                    let _ = tx.send(Ok(Frame::trailers(grpc_ok_trailers()))).await;
                });
                let stream = futures_util::stream::unfold(rx, |mut r| async move {
                    r.recv().await.map(|item| (item, r))
                });
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .body(StreamBody::new(stream))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });

        let now_unix = chrono::Utc::now().timestamp();
        let mut doc = EdgePolicyDocument {
            schema_version: 1,
            policy_version: 1,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 3600,
            rollout_mode: "allowlist".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: 4 * 1024 * 1024,
            origins: vec![EdgeOriginRoute {
                route_id: "solana-geyser".into(),
                kind: EdgeRouteKind::GrpcStream,
                upstream_url: format!("http://{upstream_addr}"),
                path_prefix: "/geyser.Geyser/Subscribe".into(),
                default_ttl_ms: 0,
                max_entry_bytes: 4 * 1024 * 1024,
                allow_direct_non_tls: true,
                method_rules: BTreeMap::new(),
            }],
            trust: Default::default(),
        };
        doc.trust.stream_node_pubkeys = vec![node_pk];
        let policy = SignedEdgePolicy::sign(doc, "w1", &witness_key).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();
        let edge_addr = handle.local_addr();

        // Stock bidirectional Yellowstone client: sends initial SubscribeRequest frame WITHOUT
        // closing the request stream (no HTTP/2 END_STREAM) and expects SubscribeUpdate promptly.
        let tcp = tokio::net::TcpStream::connect(edge_addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let (req_tx, req_rx) =
            mpsc::channel::<std::result::Result<Frame<Bytes>, std::convert::Infallible>>(2);
        req_tx
            .send(Ok(Frame::data(encode_grpc_frame(b"sub-slots"))))
            .await
            .unwrap();
        // Deliberately keep `req_tx` alive (NO END_STREAM!) while awaiting the server's response.
        let req_body = http_body_util::BodyExt::boxed(StreamBody::new(
            futures_util::stream::unfold(req_rx, |mut r| async move {
                r.recv().await.map(|item| (item, r))
            }),
        ));
        let req = Request::builder()
            .method("POST")
            .uri(format!("http://{edge_addr}/geyser.Geyser/Subscribe"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(req_body)
            .unwrap();
        let mut resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("bidi Subscribe must NOT block 10s awaiting END_STREAM")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let first_update = tokio::time::timeout(Duration::from_secs(3), resp.body_mut().frame())
            .await
            .expect("bidi Subscribe must receive first SubscribeUpdate promptly")
            .unwrap()
            .unwrap();
        assert_eq!(
            first_update.into_data().unwrap(),
            encode_grpc_frame(b"slot-200")
        );
        drop(req_tx);
        conn_task.abort();
        upstream_task.abort();
        handle.shutdown();
    }

    #[tokio::test]
    async fn health_probe_signs_nat_remapped_advertised_port() {
        let witness_key = SigningKey::from_bytes(&[75u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[76u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: None,
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();

        let local_port = handle.local_addr().port();
        let remapped_port = if local_port == 54321 { 54322 } else { 54321 };
        handle.set_advertised_port(remapped_port);
        assert_eq!(handle.status().edge_port, remapped_port);

        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();
        let hresp: serde_json::Value = client
            .get(format!("{base}/_pipe/edge/health?nonce=nat-remap-1"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hresp["node_pubkey"], node_pk);
        assert_eq!(hresp["edge_port"].as_u64(), Some(u64::from(remapped_port)));
        verify_health_challenge(
            hresp["node_pubkey"].as_str().unwrap(),
            "nat-remap-1",
            remapped_port,
            hresp["ts_unix"].as_i64().unwrap(),
            hresp["signature_hex"].as_str().unwrap(),
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        verify_health_challenge_pq(
            hresp["node_pubkey"].as_str().unwrap(),
            hresp["pq_pubkey_hex"].as_str().unwrap(),
            hresp["pq_signature_hex"].as_str().unwrap(),
            "nat-remap-1",
            remapped_port,
            hresp["ts_unix"].as_i64().unwrap(),
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        handle.shutdown();
    }

    #[tokio::test]
    async fn oversized_origin_rest_response_returns_422_bypass_not_502() {
        let witness_key = SigningKey::from_bytes(&[77u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[78u8; 32]));

        // Mock origin-signer returning a 200 OK body larger than route `max_entry_bytes` (64 KiB).
        let big_body = vec![b'x'; 96 * 1024];
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_body = big_body.clone();
        let origin_task = tokio::spawn(async move {
            let Ok((tcp, _)) = origin_listener.accept().await else {
                return;
            };
            let io = TokioIo::new(tcp);
            let body_clone = origin_body.clone();
            let svc = service_fn(move |_req: Request<Incoming>| {
                let b = body_clone.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/octet-stream")
                            .header("cache-control", "public, max-age=60")
                            .header("content-length", b.len().to_string())
                            .body(Full::new(Bytes::from(b)))
                            .unwrap(),
                    )
                }
            });
            let _ = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });

        let now_unix = chrono::Utc::now().timestamp();
        let doc = EdgePolicyDocument {
            schema_version: 1,
            policy_version: 1,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 3600,
            rollout_mode: "public".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: 64 * 1024,
            origins: vec![EdgeOriginRoute {
                route_id: "pipe-api".into(),
                kind: EdgeRouteKind::RestGet,
                upstream_url: format!("http://{origin_addr}"),
                path_prefix: "/v1/".into(),
                default_ttl_ms: 5_000,
                max_entry_bytes: 64 * 1024,
                allow_direct_non_tls: true,
                method_rules: BTreeMap::new(),
            }],
            trust: Default::default(),
        };
        let policy = SignedEdgePolicy::sign(doc, "w1", &witness_key).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: Some(policy),
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();

        let base = format!("http://{}", handle.local_addr());
        let resp = reqwest::Client::new()
            .get(format!("{base}/edge/api/pipe-api/v1/large.bin"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            "oversized origin response must return 422 bypass, not 502 node error"
        );
        assert_eq!(
            resp.headers()
                .get("x-pipe-edge-bypass")
                .and_then(|v| v.to_str().ok()),
            Some("origin")
        );
        origin_task.abort();
        handle.shutdown();
    }

    #[tokio::test]
    async fn edge_program_endpoint_requires_gateway_and_runs_lean_http_hello() {
        use crate::gateway_auth::sign_gateway_request;

        let witness_key = SigningKey::from_bytes(&[81u8; 32]);
        let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
        let node_key = Arc::new(SigningKey::from_bytes(&[82u8; 32]));
        let node_pk = hex::encode(node_key.verifying_key().to_bytes());
        let tmp = tempfile::tempdir().unwrap();
        let handle = EdgeServerHandle::start(EdgeServerOptions {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cache_dir: tmp.path().join("edge-cache"),
            api_url: String::new(),
            witness_keys: vec![witness_pk],
            node_key,
            upload_limiter: Arc::new(RateLimiter::new(0)),
            total_storage_budget_bytes: 100 * 1024 * 1024,
            disk_cache_override_bytes: None,
            ram_cache_bytes: 8 * 1024 * 1024,
            initial_policy: None,
            allow_loopback_origins: true,
            tls_server_config: None,
            verbose: false,
        })
        .await
        .unwrap();

        let (sbpf_rt, _) = handle
            .runtime
            .sbpf
            .clone()
            .expect("sbpf_v1 must be enabled");
        let elf = include_bytes!("../../pipe-sbpf/tests/fixtures/http_hello.so");
        let sha = sbpf_rt.load_module(elf).unwrap();

        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();
        let url = format!("{base}/_pipe/edge/program/prog-test-1/hello");

        // 1. Health probe advertises sbpf_v1 = true.
        let health: serde_json::Value = client
            .get(format!("{base}/_pipe/edge/health?nonce=sbpfcheck"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["sbpf_v1"], true);

        // 2. Direct unauthenticated call MUST be rejected (403).
        let unauth = client
            .get(&url)
            .header("x-pipe-program-sha256", &sha)
            .header("x-pipe-program-owner-scope", "tenant-a")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::FORBIDDEN);

        // 3. Authenticated gateway call executes Lean-compiled `http_hello.so`.
        let now_ms = chrono::Utc::now().timestamp_millis();
        let gw_session = SigningKey::from_bytes(&[83u8; 32]);
        let cred = GatewayCredential::sign(
            &gw_session.verifying_key().to_bytes(),
            now_ms - 1000,
            now_ms + 600_000,
            "w1",
            &witness_key,
        )
        .unwrap();
        handle
            .runtime
            .accept_gateway_credential("127.0.0.1".parse().unwrap(), &cred, now_ms)
            .unwrap();
        let gw_auth = sign_gateway_request(&gw_session, &node_pk, now_ms);

        let ok = client
            .get(&url)
            .header(HDR_GATEWAY_AUTH, &gw_auth)
            .header("x-pipe-program-sha256", &sha)
            .header("x-pipe-program-owner-scope", "tenant-a")
            .header("x-pipe-program-max-cu", "500000")
            .header("x-pipe-debug", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);
        assert_eq!(
            ok.headers()
                .get("x-pipe-program-status")
                .and_then(|v| v.to_str().ok()),
            Some("ok")
        );
        let cu: u64 = ok
            .headers()
            .get("x-pipe-program-cu")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .parse()
            .unwrap();
        assert!(cu > 0);
        assert!(ok.headers().get("x-pipe-program-logs").is_some());
        let body = ok.text().await.unwrap();
        assert_eq!(body, r#"{"ok":true,"runtime":"pipe-lean-sbpf"}"#);

        handle.shutdown();
    }
}
