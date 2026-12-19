//! Full-stack E2E integration tests for `pipe-edge`:
//! - Auto-provisioned SPKI-pinned PQ TLS 1.3 (`X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384`) over HTTP/2 (`h2`)
//! - Solana JSON-RPC read caching, ID rewriting, write/batch/auth bypass, and tampered-origin rejection
//! - REST canonical query sharing, duplicate-key order preservation, and traversal blocking
//! - Disk cache corruption self-healing after RAM eviction
//! - Unary gRPC caching + 1-to-N server-streaming gRPC fan-out + gRPC path traversal rejection

use bytes::{Bytes, BytesMut};
use ed25519_dalek::SigningKey;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::envelope::{
    classify_and_key_solana_rpc, grpc_unary_cache_key, rest_cache_key, verify_health_challenge,
    verify_health_challenge_pq, EdgeEnvelope, SolanaRpcClassification, HDR_EDGE_CACHE,
};
use pipe_edge::grpc_fanout::{encode_grpc_frame, grpc_ok_trailers};
use pipe_edge::policy::{EdgeOriginRoute, EdgePolicyDocument, EdgeRouteKind, SignedEdgePolicy};
use pipe_edge::{EdgeServerHandle, EdgeServerOptions};
use pipe_pq::tls::extract_ed25519_spki_pubkey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CipherSuite, ClientConfig, DigitallySignedStruct, Error as TlsError, NamedGroup,
    ProtocolVersion, SignatureScheme,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WiremockReq, Respond, ResponseTemplate};

#[derive(Debug)]
struct ExactEd25519SpkiVerifier {
    expected_pubkey: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for ExactEd25519SpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = extract_ed25519_spki_pubkey(end_entity.as_ref())
            .ok_or_else(|| TlsError::General("missing Ed25519 SPKI in leaf certificate".into()))?;
        if got != self.expected_pubkey {
            return Err(TlsError::General("SPKI pubkey mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn build_spki_pq_client_config(expected_pubkey: [u8; 32]) -> Arc<ClientConfig> {
    let provider = pipe_pq::tls::arc_strict_pq_provider();
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExactEd25519SpkiVerifier {
            expected_pubkey,
            algs: provider.signature_verification_algorithms,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn h2_tls_request(
    sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

struct SignedRestOrigin {
    route_id: String,
    witness_key: SigningKey,
    calls: Arc<AtomicUsize>,
    tamper_sig: bool,
}

impl Respond for SignedRestOrigin {
    fn respond(&self, req: &WiremockReq) -> ResponseTemplate {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let path_str = req.url.path();
        let query_opt = req.url.query();
        let key = rest_cache_key(&self.route_id, "GET", path_str, query_opt).unwrap();
        let body = serde_json::to_vec(&serde_json::json!({
            "path": path_str,
            "query": query_opt.unwrap_or(""),
            "origin_call": n,
        }))
        .unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut env = EdgeEnvelope::sign(
            &self.route_id,
            &key,
            200,
            0,
            now_ms,
            now_ms + 60_000,
            &body,
            "e2e-w1",
            &self.witness_key,
        );
        if self.tamper_sig {
            env.signature_hex = "00".repeat(64);
        }
        let mut hdrs = http::HeaderMap::new();
        env.write_headers(&mut hdrs);
        let mut tpl = ResponseTemplate::new(200).set_body_raw(body, "application/json");
        for (k, v) in hdrs.iter() {
            tpl = tpl.insert_header(k.as_str(), v.to_str().unwrap());
        }
        tpl
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_e2e_spki_pinned_pq_tls13_h2_solana_rpc_and_rest_lifecycle() {
    pipe_pq::tls::install_default();

    let witness_key = SigningKey::from_bytes(&[91u8; 32]);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let node_key = Arc::new(SigningKey::from_bytes(&[92u8; 32]));
    let node_pk_bytes = node_key.verifying_key().to_bytes();
    let node_pk_hex = hex::encode(node_pk_bytes);

    let origin = MockServer::start().await;
    let rest_calls = Arc::new(AtomicUsize::new(0));
    let rpc_calls = Arc::new(AtomicUsize::new(0));

    let solana_route = EdgeOriginRoute {
        route_id: "solana-rpc".into(),
        kind: EdgeRouteKind::SolanaJsonRpc,
        upstream_url: format!("{}/rpc", origin.uri()),
        path_prefix: String::new(),
        default_ttl_ms: 15_000,
        max_entry_bytes: 2 * 1024 * 1024,
        allow_direct_non_tls: true,
        method_rules: BTreeMap::new(),
    };
    let rest_route = EdgeOriginRoute {
        route_id: "rest-api".into(),
        kind: EdgeRouteKind::RestGet,
        upstream_url: origin.uri(),
        path_prefix: "/v1/".into(),
        default_ttl_ms: 30_000,
        max_entry_bytes: 2 * 1024 * 1024,
        allow_direct_non_tls: true,
        method_rules: BTreeMap::new(),
    };
    let tamper_route = EdgeOriginRoute {
        route_id: "rest-tampered".into(),
        kind: EdgeRouteKind::RestGet,
        upstream_url: origin.uri(),
        path_prefix: "/tampered/".into(),
        default_ttl_ms: 30_000,
        max_entry_bytes: 2 * 1024 * 1024,
        allow_direct_non_tls: true,
        method_rules: BTreeMap::new(),
    };

    // Signed Solana RPC getBlock mock
    let req_block = br#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[777]}"#;
    let SolanaRpcClassification::Cacheable {
        cache_key: rpc_key, ..
    } = classify_and_key_solana_rpc(&solana_route, req_block)
    else {
        panic!("expected getBlock to be cacheable");
    };
    let rpc_resp_body =
        br#"{"jsonrpc":"2.0","id":1,"result":{"blockHeight":777,"parentSlot":776}}"#;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let rpc_env = EdgeEnvelope::sign(
        "solana-rpc",
        &rpc_key,
        200,
        777,
        now_ms,
        now_ms + 60_000,
        rpc_resp_body,
        "e2e-w1",
        &witness_key,
    );
    let rpc_calls_c = rpc_calls.clone();
    Mock::given(method("POST"))
        .and(path("/rpc"))
        .respond_with(move |_req: &WiremockReq| {
            rpc_calls_c.fetch_add(1, Ordering::SeqCst);
            let mut hdrs = http::HeaderMap::new();
            rpc_env.write_headers(&mut hdrs);
            let mut tpl =
                ResponseTemplate::new(200).set_body_raw(rpc_resp_body.to_vec(), "application/json");
            for (k, v) in hdrs.iter() {
                tpl = tpl.insert_header(k.as_str(), v.to_str().unwrap());
            }
            tpl
        })
        .mount(&origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/markets"))
        .respond_with(SignedRestOrigin {
            route_id: "rest-api".into(),
            witness_key: witness_key.clone(),
            calls: rest_calls.clone(),
            tamper_sig: false,
        })
        .mount(&origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/tampered/bad"))
        .respond_with(SignedRestOrigin {
            route_id: "rest-tampered".into(),
            witness_key: witness_key.clone(),
            calls: Arc::new(AtomicUsize::new(0)),
            tamper_sig: true,
        })
        .mount(&origin)
        .await;

    let now_unix = chrono::Utc::now().timestamp();
    let policy = SignedEdgePolicy::sign(
        EdgePolicyDocument {
            schema_version: 1,
            policy_version: 10,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 3600,
            rollout_mode: "allowlist".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: 4 * 1024 * 1024,
            origins: vec![solana_route, rest_route, tamper_route],
            trust: Default::default(),
        },
        "e2e-w1",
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
        tls_server_config: None, // zero-config auto-provisioned node-bound PQ TLS 1.3
        verbose: false,
    })
    .await
    .unwrap();
    let edge_addr = handle.local_addr();

    // 1. Wrong SPKI pin MUST fail TLS handshake
    let wrong_tls = TlsConnector::from(build_spki_pq_client_config([0x55u8; 32]));
    let tcp_bad = TcpStream::connect(edge_addr).await.unwrap();
    let sni = ServerName::from(edge_addr.ip());
    assert!(
        wrong_tls.connect(sni.clone(), tcp_bad).await.is_err(),
        "SPKI pin mismatch must abort TLS handshake"
    );

    // 2. Exact node SPKI pin negotiates TLS 1.3 + X25519MLKEM768 + AES-256-GCM + h2 ALPN
    let connector = TlsConnector::from(build_spki_pq_client_config(node_pk_bytes));
    let tcp = TcpStream::connect(edge_addr).await.unwrap();
    let tls_stream = connector.connect(sni, tcp).await.unwrap();
    let (_, conn_info) = tls_stream.get_ref();
    assert_eq!(conn_info.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn_info.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        conn_info.negotiated_cipher_suite().map(|c| c.suite()),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(conn_info.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 3. Tier-1 PQ-signed health check over SPKI-pinned h2
    let (st, _, hbody) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!(
                "https://{edge_addr}/_pipe/edge/health?nonce=pq-h2-e2e"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hjson: Value = serde_json::from_slice(&hbody).unwrap();
    assert_eq!(hjson["node_pubkey"], node_pk_hex);
    let ts = hjson["ts_unix"].as_i64().unwrap();
    verify_health_challenge(
        &node_pk_hex,
        "pq-h2-e2e",
        edge_addr.port(),
        ts,
        hjson["signature_hex"].as_str().unwrap(),
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    verify_health_challenge_pq(
        &node_pk_hex,
        hjson["pq_pubkey_hex"].as_str().unwrap(),
        hjson["pq_signature_hex"].as_str().unwrap(),
        "pq-h2-e2e",
        edge_addr.port(),
        ts,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();

    // 4. Solana RPC MISS -> HIT with ID rewrite + write/batch/auth bypasses
    let (st1, hdr1, b1) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("POST")
            .uri(format!("https://{edge_addr}/edge/solana-rpc"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(req_block)))
            .unwrap(),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(hdr1.get(HDR_EDGE_CACHE).unwrap(), "MISS");
    assert_eq!(serde_json::from_slice::<Value>(&b1).unwrap()["id"], 1);

    let (st2, hdr2, b2) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("POST")
            .uri(format!("https://{edge_addr}/edge/solana-rpc"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"jsonrpc":"2.0","id":"client-two","method":"getBlock","params":[777]}"#,
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(hdr2.get(HDR_EDGE_CACHE).unwrap(), "HIT");
    let j2: Value = serde_json::from_slice(&b2).unwrap();
    assert_eq!(j2["id"], "client-two");
    assert_eq!(j2["result"]["blockHeight"], 777);
    assert_eq!(rpc_calls.load(Ordering::SeqCst), 1);

    // Write and batch requests must bypass with 422; authenticated requests must be rejected with 403
    for (body, auth, expected_status) in [
        (
            br#"{"jsonrpc":"2.0","id":3,"method":"sendTransaction","params":["AAAA"]}"#.as_slice(),
            false,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            br#"[{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[777]}]"#.as_slice(),
            false,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (req_block.as_slice(), true, StatusCode::FORBIDDEN),
    ] {
        let mut rb = Request::builder()
            .method("POST")
            .uri(format!("https://{edge_addr}/edge/solana-rpc"))
            .header("content-type", "application/json");
        if auth {
            rb = rb.header("authorization", "Bearer secret-token");
        }
        let (st, hdrs, _) = h2_tls_request(
            &mut sender,
            rb.body(Full::new(Bytes::copy_from_slice(body))).unwrap(),
        )
        .await;
        assert_eq!(st, expected_status);
        if auth {
            assert_eq!(hdrs.get("x-pipe-edge-bypass").unwrap(), "auth");
        }
    }

    // 5. REST canonical query sharing + duplicate-key order preservation + traversal rejection
    let (st, hdr, b) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!("https://{edge_addr}/edge/api/v1/markets?b=2&a=1"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(HDR_EDGE_CACHE).unwrap(), "MISS");
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["origin_call"],
        1
    );

    let (st, hdr, b) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!("https://{edge_addr}/edge/api/v1/markets?a=1&b=2"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(HDR_EDGE_CACHE).unwrap(), "HIT");
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["origin_call"],
        1
    );

    // Duplicate query keys in different orders must NOT collide
    let (st, hdr, _) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!("https://{edge_addr}/edge/api/v1/markets?k=2&k=1"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(HDR_EDGE_CACHE).unwrap(), "MISS");

    let (st, hdr, _) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!("https://{edge_addr}/edge/api/v1/markets?k=1&k=2"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(HDR_EDGE_CACHE).unwrap(), "MISS");
    assert_eq!(rest_calls.load(Ordering::SeqCst), 3);

    // Path traversal attempts must be rejected with 400
    for bad in [
        "/edge/api/v1/%2e%2e/secret",
        "/edge/api/v1/a%2fb",
        "/edge/api/v1//double",
    ] {
        let (st, _, _) = h2_tls_request(
            &mut sender,
            Request::builder()
                .method("GET")
                .uri(format!("https://{edge_addr}{bad}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad}");
    }

    // Tampered origin signature must be rejected with 502 (never cached or served)
    let (st, _, _) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!(
                "https://{edge_addr}/edge/api/rest-tampered/tampered/bad"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_e2e_disk_cache_corruption_self_healing_after_ram_eviction() {
    pipe_pq::tls::install_default();

    let witness_key = SigningKey::from_bytes(&[93u8; 32]);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let node_key = Arc::new(SigningKey::from_bytes(&[94u8; 32]));

    let origin = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let payload_a = vec![b'A'; 4096];
    let payload_b = vec![b'B'; 4096];

    let wk_a = witness_key.clone();
    let calls_a = calls.clone();
    let pa = payload_a.clone();
    Mock::given(method("GET"))
        .and(path("/v1/a"))
        .respond_with(move |_req: &WiremockReq| {
            calls_a.fetch_add(1, Ordering::SeqCst);
            let key = rest_cache_key("rest-api", "GET", "/v1/a", None).unwrap();
            let now_ms = chrono::Utc::now().timestamp_millis();
            let env = EdgeEnvelope::sign(
                "rest-api",
                &key,
                200,
                0,
                now_ms,
                now_ms + 60_000,
                &pa,
                "w1",
                &wk_a,
            );
            let mut hdrs = http::HeaderMap::new();
            env.write_headers(&mut hdrs);
            let mut tpl =
                ResponseTemplate::new(200).set_body_raw(pa.clone(), "application/octet-stream");
            for (k, v) in hdrs.iter() {
                tpl = tpl.insert_header(k.as_str(), v.to_str().unwrap());
            }
            tpl
        })
        .mount(&origin)
        .await;

    let wk_b = witness_key.clone();
    let pb = payload_b.clone();
    Mock::given(method("GET"))
        .and(path("/v1/b"))
        .respond_with(move |_req: &WiremockReq| {
            let key = rest_cache_key("rest-api", "GET", "/v1/b", None).unwrap();
            let now_ms = chrono::Utc::now().timestamp_millis();
            let env = EdgeEnvelope::sign(
                "rest-api",
                &key,
                200,
                0,
                now_ms,
                now_ms + 60_000,
                &pb,
                "w1",
                &wk_b,
            );
            let mut hdrs = http::HeaderMap::new();
            env.write_headers(&mut hdrs);
            let mut tpl =
                ResponseTemplate::new(200).set_body_raw(pb.clone(), "application/octet-stream");
            for (k, v) in hdrs.iter() {
                tpl = tpl.insert_header(k.as_str(), v.to_str().unwrap());
            }
            tpl
        })
        .mount(&origin)
        .await;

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
            max_entry_bytes: 1024 * 1024,
            origins: vec![EdgeOriginRoute {
                route_id: "rest-api".into(),
                kind: EdgeRouteKind::RestGet,
                upstream_url: origin.uri(),
                path_prefix: "/v1/".into(),
                default_ttl_ms: 60_000,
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
    let cache_dir = tmp.path().join("edge-cache");
    let handle = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: cache_dir.clone(),
        api_url: String::new(),
        witness_keys: vec![witness_pk],
        node_key,
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 10 * 1024 * 1024,
        disk_cache_override_bytes: Some(1024 * 1024),
        ram_cache_bytes: 5 * 1024, // holds only one 4 KiB entry at a time
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap();
    let edge_addr = handle.local_addr();
    let client = reqwest::Client::new();

    // Fetch /v1/a (MISS) -> persisted asynchronously to disk
    let r1 = client
        .get(format!("http://{edge_addr}/edge/api/v1/a"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers().get(HDR_EDGE_CACHE).unwrap(), "MISS");
    assert_eq!(r1.bytes().await.unwrap().as_ref(), payload_a.as_slice());

    let key_a = rest_cache_key("rest-api", "GET", "/v1/a", None).unwrap();
    let shard_dir = cache_dir.join(&key_a[..2]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let entry_path = loop {
        if let Ok(rd) = std::fs::read_dir(&shard_dir) {
            if let Some(p) = rd.flatten().map(|e| e.path()).find(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(&key_a) && n.ends_with(".entry"))
            }) {
                break p;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "disk entry for {key_a} was never persisted in {}",
            shard_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // Corrupt disk entry and evict /v1/a from RAM by loading /v1/b
    std::fs::write(&entry_path, b"corrupted-disk-bytes").unwrap();
    let rb = client
        .get(format!("http://{edge_addr}/edge/api/v1/b"))
        .send()
        .await
        .unwrap();
    assert_eq!(rb.status(), 200);

    // Re-fetch /v1/a: must detect corrupt disk entry, unlink it, and self-heal from origin
    let r2 = client
        .get(format!("http://{edge_addr}/edge/api/v1/a"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(r2.headers().get(HDR_EDGE_CACHE).unwrap(), "MISS");
    assert_eq!(r2.bytes().await.unwrap().as_ref(), payload_a.as_slice());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_e2e_grpc_unary_and_streaming_fanout_and_path_traversal_rejection() {
    pipe_pq::tls::install_default();

    let witness_key = SigningKey::from_bytes(&[95u8; 32]);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let node_key = Arc::new(SigningKey::from_bytes(&[96u8; 32]));

    let unary_calls = Arc::new(AtomicUsize::new(0));
    let stream_calls = Arc::new(AtomicUsize::new(0));
    let (stream_tx, _) = tokio::sync::broadcast::channel::<Bytes>(16);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let uc = unary_calls.clone();
    let sc = stream_calls.clone();
    let stx = stream_tx.clone();
    let wk = witness_key.clone();
    let upstream_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let uc = uc.clone();
            let sc = sc.clone();
            let stx = stx.clone();
            let wk = wk.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let uc = uc.clone();
                    let sc = sc.clone();
                    let stx = stx.clone();
                    let wk = wk.clone();
                    async move {
                        let p = req.uri().path().to_owned();
                        if p == "/solana.rpc.v1.Rpc/GetBlock" {
                            uc.fetch_add(1, Ordering::SeqCst);
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let key = grpc_unary_cache_key("solana-grpc-unary", &p, &body);
                            let reply = encode_grpc_frame(b"block:999");
                            let now_ms = chrono::Utc::now().timestamp_millis();
                            let env = EdgeEnvelope::sign(
                                "solana-grpc-unary",
                                &key,
                                200,
                                999,
                                now_ms,
                                now_ms + 30_000,
                                &reply,
                                "w1",
                                &wk,
                            );
                            let mut resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .body(Full::new(reply).map_err(|never| match never {}).boxed())
                                .unwrap();
                            env.write_headers(resp.headers_mut());
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        if p == "/solana.rpc.v1.Rpc/SubscribeSlots" {
                            sc.fetch_add(1, Ordering::SeqCst);
                            let mut rx = stx.subscribe();
                            let (tx, mpsc_rx) = mpsc::channel::<
                                std::result::Result<Frame<Bytes>, std::io::Error>,
                            >(8);
                            tokio::spawn(async move {
                                // Emit initial ready frame so subscriber headers flush immediately
                                let _ = tx
                                    .send(Ok(Frame::data(encode_grpc_frame(b"slot:init"))))
                                    .await;
                                while let Ok(msg) = rx.recv().await {
                                    if tx.send(Ok(Frame::data(msg))).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = tx.send(Ok(Frame::trailers(grpc_ok_trailers()))).await;
                            });
                            let stream =
                                futures_util::stream::unfold(mpsc_rx, |mut r| async move {
                                    r.recv().await.map(|item| (item, r))
                                });
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(stream).boxed())
                                .unwrap();
                            return Ok(resp);
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(
                                Full::new(Bytes::new())
                                    .map_err(|never| match never {})
                                    .boxed(),
                            )
                            .unwrap())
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
            policy_version: 2,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 3600,
            rollout_mode: "allowlist".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: 2 * 1024 * 1024,
            origins: vec![
                EdgeOriginRoute {
                    route_id: "solana-grpc-unary".into(),
                    kind: EdgeRouteKind::GrpcUnary,
                    upstream_url: format!("http://{upstream_addr}"),
                    path_prefix: "/solana.rpc.v1.Rpc/GetBlock".into(),
                    default_ttl_ms: 30_000,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
                EdgeOriginRoute {
                    route_id: "solana-grpc-stream".into(),
                    kind: EdgeRouteKind::GrpcStream,
                    upstream_url: format!("http://{upstream_addr}"),
                    path_prefix: "/solana.rpc.v1.Rpc/SubscribeSlots".into(),
                    default_ttl_ms: 0,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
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

    // 1. Unary gRPC MISS -> HIT (1 upstream call)
    for expected in ["MISS", "HIT"] {
        let tcp = TcpStream::connect(edge_addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri(format!("http://{edge_addr}/solana.rpc.v1.Rpc/GetBlock"))
                    .header("content-type", "application/grpc")
                    .body(Full::new(encode_grpc_frame(b"slot=999")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(HDR_EDGE_CACHE).unwrap(), expected);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, encode_grpc_frame(b"block:999"));
    }
    assert_eq!(unary_calls.load(Ordering::SeqCst), 1);

    // 2. gRPC path traversal must be rejected with 400
    {
        let tcp = TcpStream::connect(edge_addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri(format!("http://{edge_addr}/solana.rpc.v1.Rpc/..%2fadmin"))
                    .header("content-type", "application/grpc")
                    .body(Full::new(encode_grpc_frame(b"")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("5"),
            "gRPC path traversal must be rejected with gRPC NOT_FOUND (5)"
        );
    }

    // 3. 1-to-N Server-Streaming gRPC Fan-Out: 3 subscribers share 1 upstream stream
    let mut sub_resps = Vec::new();
    for _ in 0..3 {
        let tcp = TcpStream::connect(edge_addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "http://{edge_addr}/solana.rpc.v1.Rpc/SubscribeSlots"
                    ))
                    .header("content-type", "application/grpc")
                    .body(Full::new(encode_grpc_frame(b"all")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        sub_resps.push(resp);
    }

    // Allow all 3 subscribers to attach, then broadcast 1 live slot frame
    tokio::time::sleep(Duration::from_millis(100)).await;
    let live_frame = encode_grpc_frame(b"slot:1001");
    let _ = stream_tx.send(live_frame.clone());

    for mut resp in sub_resps {
        let mut received = BytesMut::new();
        let found = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(frame) = resp.body_mut().frame().await {
                if let Some(data) = frame.unwrap().data_ref() {
                    received.extend_from_slice(data);
                    if received
                        .windows(live_frame.len())
                        .any(|w| w == live_frame.as_ref())
                    {
                        return true;
                    }
                }
            }
            false
        })
        .await
        .unwrap();
        assert!(
            found,
            "subscriber did not receive fanned-out live slot frame"
        );
    }
    assert_eq!(
        stream_calls.load(Ordering::SeqCst),
        1,
        "all 3 subscribers must share a single upstream gRPC stream"
    );

    upstream_task.abort();
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_e2e_strict_tls_required_refuses_cleartext_http_and_accepts_spki_pinned_pq_tls() {
    use pipe_edge::build_auto_node_pq_tls_server_config;
    use pipe_edge::envelope::{verify_health_challenge, verify_health_challenge_pq};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pipe_pq::tls::install_default();

    let witness_key = SigningKey::from_bytes(&[97u8; 32]);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let node_key = Arc::new(SigningKey::from_bytes(&[98u8; 32]));
    let node_pk_bytes = node_key.verifying_key().to_bytes();
    let node_pk_hex = hex::encode(node_pk_bytes);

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
            max_entry_bytes: 1024 * 1024,
            origins: vec![],
            trust: Default::default(),
        },
        "w1",
        &witness_key,
    )
    .unwrap();

    let tls_cfg = build_auto_node_pq_tls_server_config(&node_key).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let handle = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().join("strict-tls-cache"),
        api_url: String::new(),
        witness_keys: vec![witness_pk],
        node_key: node_key.clone(),
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 32 * 1024 * 1024,
        disk_cache_override_bytes: None,
        ram_cache_bytes: 2 * 1024 * 1024,
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: Some(tls_cfg),
        verbose: false,
    })
    .await
    .unwrap();
    let edge_addr = handle.local_addr();

    // 1. Plaintext HTTP/1.1 connection MUST be refused immediately (no HTTP 200 bytes)
    {
        let mut raw = TcpStream::connect(edge_addr).await.unwrap();
        let _ = raw
            .write_all(
                b"GET /_pipe/edge/health?nonce=plain HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await;
        let mut resp_buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), raw.read_to_end(&mut resp_buf)).await;
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            !resp_str.contains("200 OK") && !resp_str.contains(&node_pk_hex),
            "strict TLS listener must refuse plaintext HTTP, got: {resp_str:?}"
        );
    }

    // 2. Wrong SPKI pin MUST fail TLS handshake
    {
        let wrong_pin_cfg = build_spki_pq_client_config([0xFFu8; 32]);
        let connector = TlsConnector::from(wrong_pin_cfg);
        let tcp = TcpStream::connect(edge_addr).await.unwrap();
        let server_name = ServerName::from(edge_addr.ip());
        assert!(
            connector.connect(server_name, tcp).await.is_err(),
            "mismatched SPKI pin must fail TLS handshake"
        );
    }

    // 3. Matching SPKI-pinned PQ TLS 1.3 HTTP/2 connection MUST succeed and verify Ed25519 + ML-DSA-65
    let good_pin_cfg = build_spki_pq_client_config(node_pk_bytes);
    let connector = TlsConnector::from(good_pin_cfg);
    let tcp = TcpStream::connect(edge_addr).await.unwrap();
    let tls_stream = connector
        .connect(ServerName::from(edge_addr.ip()), tcp)
        .await
        .expect("SPKI-pinned PQ TLS 1.3 handshake must succeed");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (st, _, body) = h2_tls_request(
        &mut sender,
        Request::builder()
            .method("GET")
            .uri(format!(
                "https://{edge_addr}/_pipe/edge/health?nonce=tls-only"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hj: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(hj["node_pubkey"], node_pk_hex);
    assert_eq!(hj["edge_port"], edge_addr.port());
    verify_health_challenge(
        &node_pk_hex,
        "tls-only",
        edge_addr.port(),
        hj["ts_unix"].as_i64().unwrap(),
        hj["signature_hex"].as_str().unwrap(),
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    verify_health_challenge_pq(
        &node_pk_hex,
        hj["pq_pubkey_hex"].as_str().unwrap(),
        hj["pq_signature_hex"].as_str().unwrap(),
        "tls-only",
        edge_addr.port(),
        hj["ts_unix"].as_i64().unwrap(),
        chrono::Utc::now().timestamp(),
    )
    .unwrap();

    handle.shutdown();
}
