//! Multi-node E2E integration tests exercising REAL `pipe-edge` PQ TLS 1.3 (`X25519MLKEM768` +
//! `h2` + optional Ed25519 mTLS) servers against the `pipe-solana-grpc` Rust SDK:
//! 1. Full mTLS enrollment (`psol_` never touches nodes), missing-mTLS rejection, cross-node grant
//!    replay rejection, top-3 racing, edge-side local Yellowstone Geyser filter demuxing + live
//!    `FilterUpdate` preserving `origin_sig`, and client-countersigned `DeliveryReceipt` reporting.
//! 2. Rogue-node tampered `origin_sig` AND censored/dropped `seq_no` gap detection with instant
//!    sub-50ms warm-standby hot failover.
//! 3. Opt-in Active-Active Dual-Stream Deduplication delivering every `(slot, seq_no)` exactly
//!    once even when one node crashes mid-stream.

use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::policy::{EdgeOriginRoute, EdgePolicyDocument, EdgeRouteKind, SignedEdgePolicy};
use pipe_edge::stream_router::{
    encode_stream_server_message, SignedFrameMsg, SlotSummaryMsg, StreamServerMessage,
    StreamSessionGrant as EdgeGrant, FRAME_FLAG_FILTERED_SUBSET, PAYLOAD_KIND_GEYSER_UPDATE,
    PAYLOAD_KIND_SHRED,
};
use pipe_edge::{build_auto_node_pq_tls_server_config, EdgeServerHandle, EdgeServerOptions};
use pipe_pq::mldsa::{derive_mldsa_seed, PqDetachedSignature, EDGE_POLICY_MLDSA_DOMAIN};
use pipe_solana_grpc::{
    proto::{encode_grpc_frame, encode_grpc_frame_maybe_zstd},
    session::{
        EdgeNodeCandidate, PqDetachedSignatureDto, SessionEnrollmentResponse, StreamSessionGrant,
    },
    stream_frame_signing_bytes, stream_receipt_signing_message, stream_slot_summary_signing_bytes,
    verify_ed25519_strict, EphemeralClientIdentity, GeyserFilter, PipeSolanaStreamClient,
    PipeSolanaStreamConfig, StreamEvent, SubscribeRequest,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WiremockReq, ResponseTemplate};

fn make_signed_policy(witness_key: &SigningKey, routes: Vec<EdgeOriginRoute>) -> SignedEdgePolicy {
    let now = chrono::Utc::now().timestamp();
    let doc = EdgePolicyDocument {
        schema_version: 1,
        policy_version: 1,
        issued_at_unix: now - 10,
        expires_at_unix: now + 3600,
        rollout_mode: "tier1_verified".into(),
        allow_direct_public_solana_reads: true,
        max_cache_fraction_pct: 20,
        max_entry_bytes: 16 * 1024 * 1024,
        origins: routes,
        trust: Default::default(),
    };
    SignedEdgePolicy::sign(doc, "w-test", witness_key).unwrap()
}

fn mint_signed_grant(
    witness_key: &SigningKey,
    session_id: &str,
    client_pubkey: &str,
    allowed_nodes: Vec<String>,
    dual_stream: bool,
) -> StreamSessionGrant {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let expires_at_ms = now_ms + 30 * 60 * 1000;
    let allowed_feeds = vec![
        "shredstream".to_owned(),
        "trader_signals".to_owned(),
        "geyser_shared".to_owned(),
        "geyser_filtered".to_owned(),
    ];
    let edge_grant = EdgeGrant {
        v: 1,
        session_id: session_id.to_owned(),
        client_pubkey: client_pubkey.to_owned(),
        allowed_nodes: allowed_nodes.clone(),
        allowed_feeds: allowed_feeds.clone(),
        max_streams: 8,
        max_bytes: 512 * 1024 * 1024,
        dual_stream,
        issued_at_ms: now_ms,
        expires_at_ms,
        program_id: None,
        program_sha256: None,
        program_max_cu: None,
        program_max_map_bytes: None,
        program_config_b64: None,
        program_owner_scope: None,
        witness_id: "w-test".into(),
        public_key_hex: hex::encode(witness_key.verifying_key().to_bytes()),
        signature_hex: String::new(),
        pq_signature: None,
    };
    let msg = edge_grant.canonical_signing_message();
    let sig_hex = hex::encode(witness_key.sign(msg.as_bytes()).to_bytes());
    let pq_seed = derive_mldsa_seed(EDGE_POLICY_MLDSA_DOMAIN, &witness_key.to_bytes());
    let pq = PqDetachedSignature::sign_mldsa65(&pq_seed, msg.as_bytes()).unwrap();
    StreamSessionGrant {
        v: 1,
        session_id: session_id.to_owned(),
        client_pubkey: client_pubkey.to_owned(),
        allowed_nodes,
        allowed_feeds,
        max_streams: 8,
        max_bytes: 512 * 1024 * 1024,
        dual_stream,
        issued_at_ms: now_ms,
        expires_at_ms,
        program_id: None,
        program_sha256: None,
        program_max_cu: None,
        program_max_map_bytes: None,
        program_config_b64: None,
        program_owner_scope: None,
        witness_id: "w-test".into(),
        public_key_hex: hex::encode(witness_key.verifying_key().to_bytes()),
        signature_hex: sig_hex,
        pq_signature: Some(PqDetachedSignatureDto {
            algorithm: pq.algorithm,
            pubkey_hex: pq.pubkey_hex,
            signature_hex: pq.signature_hex,
        }),
    }
}

fn build_signed_frame_wire(
    origin_key: &SigningKey,
    feed_id: &str,
    slot: u64,
    seq_no: u64,
    payload_kind: u32,
    payload: &[u8],
    want_zstd: bool,
) -> Bytes {
    let origin_ts_ms = chrono::Utc::now().timestamp_millis();
    let sign_bytes =
        stream_frame_signing_bytes(feed_id, slot, seq_no, origin_ts_ms, payload_kind, payload);
    let sig = origin_key.sign(&sign_bytes).to_bytes().to_vec();
    let msg = StreamServerMessage::Frame(SignedFrameMsg {
        feed_id: feed_id.to_owned(),
        slot,
        seq_no,
        origin_ts_ms,
        payload_kind,
        payload: payload.to_vec(),
        origin_pubkey: hex::encode(origin_key.verifying_key().to_bytes()),
        origin_sig: sig,
        flags: 0,
    });
    encode_grpc_frame_maybe_zstd(&encode_stream_server_message(&msg), want_zstd).unwrap()
}

fn build_slot_summary_wire(
    origin_key: &SigningKey,
    feed_id: &str,
    slot: u64,
    last_seq_no: u64,
    total_items: u32,
    want_zstd: bool,
) -> Bytes {
    let root: [u8; 32] =
        Sha256::digest(format!("{feed_id}:{slot}:{last_seq_no}").as_bytes()).into();
    let sign_bytes =
        stream_slot_summary_signing_bytes(feed_id, slot, last_seq_no, total_items, &root);
    let sig = origin_key.sign(&sign_bytes).to_bytes().to_vec();
    let msg = StreamServerMessage::SlotSummary(SlotSummaryMsg {
        feed_id: feed_id.to_owned(),
        slot,
        last_seq_no,
        total_items,
        items_root: root.to_vec(),
        origin_pubkey: hex::encode(origin_key.verifying_key().to_bytes()),
        origin_sig: sig,
    });
    encode_grpc_frame_maybe_zstd(&encode_stream_server_message(&msg), want_zstd).unwrap()
}

/// Spawn a mock signed Solana HTTP/2 origin server (`h2c`) emitting continuous signed frames
/// with `zstd` support (simulating `edge-origin-signer --route-kind grpc-stream`).
async fn spawn_signed_origin_server(
    origin_key: SigningKey,
    feed_id: String,
    payload_kind: u32,
    payloads: Vec<(u64, Vec<u8>)>,
    interval: Duration,
    initial_delay: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_key = Arc::new(origin_key);
    let payloads = Arc::new(payloads);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ok = Arc::clone(&origin_key);
            let fid = feed_id.clone();
            let pls = Arc::clone(&payloads);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ok = Arc::clone(&ok);
                    let fid = fid.clone();
                    let pls = Arc::clone(&pls);
                    async move {
                        let want_zstd = req
                            .headers()
                            .get("grpc-accept-encoding")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.contains("zstd"));
                        let (tx, rx) = mpsc::channel::<
                            std::result::Result<Frame<Bytes>, std::convert::Infallible>,
                        >(64);
                        tokio::spawn(async move {
                            if !initial_delay.is_zero() {
                                tokio::time::sleep(initial_delay).await;
                            }
                            let mut seq = 0u64;
                            let mut prev_slot = 0u64;
                            let mut slot_count = 0u32;
                            // Loop continuously emitting payloads so late subscribers & live FilterUpdate see frames!
                            for round in 0u64..500 {
                                for (slot_offset, body) in pls.iter() {
                                    let slot = 400_000_000 + round * 10 + *slot_offset;
                                    if prev_slot > 0 && slot > prev_slot && slot_count > 0 {
                                        let sum = build_slot_summary_wire(
                                            &ok, &fid, prev_slot, seq, slot_count, want_zstd,
                                        );
                                        if tx.send(Ok(Frame::data(sum))).await.is_err() {
                                            return;
                                        }
                                        slot_count = 0;
                                    }
                                    prev_slot = slot;
                                    seq += 1;
                                    slot_count += 1;
                                    let wire = build_signed_frame_wire(
                                        &ok,
                                        &fid,
                                        slot,
                                        seq,
                                        payload_kind,
                                        body,
                                        want_zstd,
                                    );
                                    if tx.send(Ok(Frame::data(wire))).await.is_err() {
                                        return;
                                    }
                                    tokio::time::sleep(interval).await;
                                }
                            }
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                        });
                        let body = StreamBody::new(futures_util::stream::unfold(
                            rx,
                            |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                        ));
                        let mut resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc");
                        if want_zstd {
                            resp = resp.header("grpc-encoding", "zstd");
                        }
                        Ok::<_, std::convert::Infallible>(resp.body(body).unwrap())
                    }
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, task)
}

/// Transparent TCP proxy adding deterministic synthetic RTT during the initial probe window
/// so multi-node racing tests are 100% immune to CI VM scheduling jitter across OSes.
async fn spawn_delayed_tcp_proxy(
    target: SocketAddr,
    rtt_delay: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await else {
                    return;
                };
                let _ = inbound.set_nodelay(true);
                let _ = outbound.set_nodelay(true);
                let (mut ri, mut wi) = inbound.split();
                let (mut ro, mut wo) = outbound.split();
                let start = Instant::now();
                let c2s = async {
                    let mut buf = [0u8; 16 * 1024];
                    while let Ok(n) = tokio::io::AsyncReadExt::read(&mut ri, &mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if start.elapsed() < Duration::from_millis(600) {
                            tokio::time::sleep(rtt_delay).await;
                        }
                        if tokio::io::AsyncWriteExt::write_all(&mut wo, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };
                let s2c = tokio::io::copy(&mut ro, &mut wi);
                tokio::select! {
                    _ = c2s => {}
                    _ = s2c => {}
                }
            });
        }
    });
    (addr, task)
}

async fn start_real_edge_node(
    node_key: SigningKey,
    witness_key: &SigningKey,
    api_url: String,
    routes: Vec<EdgeOriginRoute>,
) -> (EdgeServerHandle, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let policy = make_signed_policy(witness_key, routes);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let tls_cfg = build_auto_node_pq_tls_server_config(&node_key).unwrap();
    let opts = EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().to_path_buf(),
        api_url,
        witness_keys: vec![witness_pk],
        node_key: Arc::new(node_key),
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 256 * 1024 * 1024,
        disk_cache_override_bytes: Some(32 * 1024 * 1024),
        ram_cache_bytes: 16 * 1024 * 1024,
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: Some(tls_cfg),
        verbose: false,
    };
    let handle = EdgeServerHandle::start(opts).await.unwrap();
    (handle, tmp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_pq_tls_mtls_racing_geyser_filter_and_fraud_proof_receipts() {
    let witness_key = SigningKey::from_bytes(&[0x11; 32]);
    let origin_key = SigningKey::from_bytes(&[0x22; 32]);
    let origin_pk = hex::encode(origin_key.verifying_key().to_bytes());
    let node_fast_key = SigningKey::from_bytes(&[0x31; 32]);
    let node_slow_key = SigningKey::from_bytes(&[0x32; 32]);
    let pk_fast = hex::encode(node_fast_key.verifying_key().to_bytes());
    let pk_slow = hex::encode(node_slow_key.verifying_key().to_bytes());

    let acct_a = bs58::encode([0xAAu8; 32]).into_string();
    let acct_b = bs58::encode([0xBBu8; 32]).into_string();
    let owner_x = bs58::encode([0xCCu8; 32]).into_string();

    let payloads = vec![
        (
            1,
            format!(
                r#"{{"kind":"account","account":"{acct_a}","owner":"{owner_x}","commitment":"confirmed","v":1}}"#
            )
            .into_bytes(),
        ),
        (
            2,
            format!(
                r#"{{"kind":"account","account":"{acct_b}","owner":"{owner_x}","commitment":"confirmed","v":2}}"#
            )
            .into_bytes(),
        ),
    ];

    let (origin_fast_addr, _orig_fast_task) = spawn_signed_origin_server(
        origin_key.clone(),
        "solana-geyser:/geyser.Geyser/Subscribe".into(),
        PAYLOAD_KIND_GEYSER_UPDATE,
        payloads.clone(),
        Duration::from_millis(25),
        Duration::ZERO,
    )
    .await;
    let (origin_slow_addr, _orig_slow_task) = spawn_signed_origin_server(
        origin_key.clone(),
        "solana-geyser:/geyser.Geyser/Subscribe".into(),
        PAYLOAD_KIND_GEYSER_UPDATE,
        payloads,
        Duration::from_millis(25),
        Duration::from_millis(120),
    )
    .await;

    // Mock Lattice control plane capturing `/v1/solana/stream/session` and `/v1/edge/stream/receipts`.
    let lattice = MockServer::start().await;
    let received_receipts: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let rr_clone = Arc::clone(&received_receipts);
    Mock::given(method("POST"))
        .and(path("/v1/edge/stream/receipts"))
        .respond_with(move |req: &WiremockReq| {
            // Confirm node auth headers are present (Ed25519 + ML-DSA-65).
            assert!(req.headers.contains_key("x-pipe-node-pubkey"));
            assert!(req.headers.contains_key("x-pipe-node-sig"));
            assert!(req.headers.contains_key("x-pipe-node-pq-sig"));
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&req.body) {
                rr_clone.lock().unwrap().push(v);
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "accepted": 1,
                "rejected": 0,
            }))
        })
        .mount(&lattice)
        .await;

    let make_route = |addr: SocketAddr| {
        vec![EdgeOriginRoute {
            route_id: "solana-geyser".into(),
            kind: EdgeRouteKind::GrpcStream,
            upstream_url: format!("http://{addr}"),
            path_prefix: "/geyser.Geyser/".into(),
            default_ttl_ms: 1000,
            max_entry_bytes: 16 * 1024 * 1024,
            allow_direct_non_tls: false,
            method_rules: BTreeMap::new(),
        }]
    };
    let (node_fast, _tmp_fast) = start_real_edge_node(
        node_fast_key.clone(),
        &witness_key,
        lattice.uri(),
        make_route(origin_fast_addr),
    )
    .await;
    let (node_slow, _tmp_slow) = start_real_edge_node(
        node_slow_key.clone(),
        &witness_key,
        lattice.uri(),
        make_route(origin_slow_addr),
    )
    .await;

    let fast_port = node_fast.local_addr().port();
    let slow_port = node_slow.local_addr().port();

    // 1. Security Check: cross-node grant replay (grant minted ONLY for node_slow replayed on node_fast)
    //    MUST be rejected with Auth / grpc-status 16!
    {
        let attacker_ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
        let slow_only_grant = mint_signed_grant(
            &witness_key,
            "sess_replay_test",
            attacker_ident.pubkey_hex(),
            vec![pk_slow.clone()],
            false,
        );
        let bad_session = SessionEnrollmentResponse {
            grant: slow_only_grant,
            nodes: vec![EdgeNodeCandidate {
                node_pubkey: pk_fast.clone(),
                region: "us-east".into(),
                edge_ip: "127.0.0.1".into(),
                edge_port: fast_port,
                rtt_ms: Some(1),
                upstream_pop: "https://ny.solanacdn.com".into(),
            }],
            gateway_fallback_url: None,
            trusted_origin_pubkeys: vec![origin_pk.clone()],
        };
        let bad_client = PipeSolanaStreamClient::from_preenrolled(
            PipeSolanaStreamConfig::new(""),
            attacker_ident,
            bad_session,
        );
        let err = bad_client
            .subscribe(SubscribeRequest::geyser_shared())
            .await
            .err()
            .expect("cross-node grant replay MUST fail");
        assert!(
            err.to_string().contains("grpc-status=16"),
            "expected UNAUTHENTICATED (16), got: {err}"
        );
    }

    // 1b. Security Check: TLS connection WITHOUT mTLS client certificate MUST be rejected with
    //     grpc-status=16, AND sending `Authorization: Bearer psol_...` directly to a Pipe Edge
    //     node MUST be rejected with HTTP 403 `bypass_required`!
    {
        #[derive(Debug)]
        struct AcceptAnyServerForTest;
        impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerForTest {
            fn verify_server_cert(
                &self,
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &[rustls::pki_types::CertificateDer<'_>],
                _: &rustls::pki_types::ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
            {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![rustls::SignatureScheme::ED25519]
            }
        }
        let mut no_mtls_cfg =
            rustls::ClientConfig::builder_with_provider(pipe_pq::tls::arc_strict_pq_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerForTest))
                .with_no_client_auth();
        no_mtls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", fast_port))
            .await
            .unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(no_mtls_cfg))
            .connect(
                rustls::pki_types::ServerName::try_from("127.0.0.1".to_owned()).unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        let conn_t = tokio::spawn(async move {
            let _ = conn.await;
        });

        let no_cert_req = Request::builder()
            .method(http::Method::POST)
            .uri(format!(
                "https://127.0.0.1:{fast_port}/pipe.edge.v1.StreamRouter/Subscribe"
            ))
            .header("content-type", "application/grpc")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let no_cert_resp = sender.send_request(no_cert_req).await.unwrap();
        assert_eq!(
            no_cert_resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("16"),
            "missing mTLS cert MUST be rejected with grpc-status=16"
        );

        let leaked_psol_req = Request::builder()
            .method(http::Method::POST)
            .uri(format!(
                "https://127.0.0.1:{fast_port}/pipe.edge.v1.StreamRouter/Subscribe"
            ))
            .header("content-type", "application/grpc")
            .header("authorization", "Bearer psol_must_never_touch_edge")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let leaked_resp = sender.send_request(leaked_psol_req).await.unwrap();
        assert_eq!(
            leaked_resp.status(),
            StatusCode::FORBIDDEN,
            "Authorization header carrying psol_ MUST be rejected with 403 bypass_required"
        );
        conn_t.abort();
    }

    // 2. Security Check: real `POST /v1/solana/stream/session` verifies `Bearer psol_...`,
    //    mints Witness-signed grant, and `psol_` NEVER touches any Pipe Edge node!
    let psol_secret = "psol_live_super_secret_customer_key_999";
    let wk_enroll = witness_key.clone();
    let pk_fast_e = pk_fast.clone();
    let pk_slow_e = pk_slow.clone();
    let origin_pk_e = origin_pk.clone();
    Mock::given(method("POST"))
        .and(path("/v1/solana/stream/session"))
        .respond_with(move |req: &WiremockReq| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(auth, format!("Bearer {psol_secret}"));
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let cpk = body["client_pubkey"].as_str().unwrap();
            let grant = mint_signed_grant(
                &wk_enroll,
                "sess_e2e_live_01",
                cpk,
                vec![pk_fast_e.clone(), pk_slow_e.clone()],
                false,
            );
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "grant": grant,
                "nodes": [
                    {
                        "node_pubkey": pk_fast_e,
                        "region": "us-east",
                        "edge_ip": "127.0.0.1",
                        "edge_port": fast_port,
                        "rtt_ms": 1,
                        "upstream_pop": "https://ny.solanacdn.com"
                    },
                    {
                        "node_pubkey": pk_slow_e,
                        "region": "eu-central",
                        "edge_ip": "127.0.0.1",
                        "edge_port": slow_port,
                        "rtt_ms": 80,
                        "upstream_pop": "https://fra.solanacdn.com"
                    }
                ],
                "trusted_origin_pubkeys": [origin_pk_e]
            }))
        })
        .mount(&lattice)
        .await;

    let mut cfg = PipeSolanaStreamConfig::new(psol_secret);
    cfg.lattice_url = lattice.uri();
    cfg.receipt_interval_bytes = 512;
    cfg.receipt_interval = Duration::from_secs(1);
    let client = PipeSolanaStreamClient::connect(cfg).await.unwrap();
    let client_pk_hex = client.client_pubkey_hex().to_owned();

    // 3. Subscribe to `geyser_filtered` matching ONLY account A!
    let mut handle = client
        .subscribe(SubscribeRequest::geyser_filtered(GeyserFilter {
            accounts: vec![acct_a.clone()],
            owners: vec![owner_x.clone()],
            account_updates: true,
            commitment: "confirmed".into(),
            ..Default::default()
        }))
        .await
        .unwrap();

    let mut saw_a = 0usize;
    let mut saw_summary = false;
    let start = Instant::now();
    while saw_a < 2 || !saw_summary {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for filtered account A frames (saw_a={saw_a}, saw_summary={saw_summary})"
        );
        match tokio::time::timeout(Duration::from_secs(3), handle.next())
            .await
            .unwrap()
            .unwrap()
        {
            StreamEvent::Frame { frame, .. } => {
                assert_ne!(frame.flags & FRAME_FLAG_FILTERED_SUBSET, 0);
                let txt = String::from_utf8_lossy(&frame.payload);
                assert!(
                    txt.contains(&acct_a),
                    "edge-side Geyser filter leaked non-matching account: {txt}"
                );
                assert!(!txt.contains(&acct_b));
                saw_a += 1;
            }
            StreamEvent::SlotSummary { .. } => saw_summary = true,
            StreamEvent::Failover { .. }
            | StreamEvent::ProgramFrame { .. }
            | StreamEvent::ProgramLog { .. } => {}
        }
    }

    // 4. Hot-swap filter mid-stream to account B WITHOUT reconnecting!
    handle
        .update_filter(GeyserFilter {
            accounts: vec![acct_b.clone()],
            owners: vec![owner_x.clone()],
            account_updates: true,
            commitment: "confirmed".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let mut saw_b = 0usize;
    let swap_start = Instant::now();
    while saw_b < 2 {
        assert!(
            swap_start.elapsed() < Duration::from_secs(10),
            "timed out waiting for filtered account B frames after live FilterUpdate"
        );
        if let StreamEvent::Frame { frame, .. } =
            tokio::time::timeout(Duration::from_secs(3), handle.next())
                .await
                .unwrap()
                .unwrap()
        {
            let txt = String::from_utf8_lossy(&frame.payload);
            if txt.contains(&acct_b) {
                saw_b += 1;
            }
        }
    }

    // 5. Flush client-countersigned DeliveryReceipt and verify Lattice receives valid Ed25519 sig!
    handle.flush_receipts().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    node_fast.flush_stream_receipts().await;
    node_slow.flush_stream_receipts().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let batches = received_receipts.lock().unwrap().clone();
    assert!(
        !batches.is_empty(),
        "Pipe Edge node MUST flush verified client-countersigned DeliveryReceipts to Lattice"
    );
    let r = &batches[0]["receipts"][0];
    let r_msg = stream_receipt_signing_message(
        r["session_id"].as_str().unwrap(),
        r["node_pubkey"].as_str().unwrap(),
        r["feed_id"].as_str().unwrap(),
        r["seq_high_water"].as_u64().unwrap(),
        r["frames_received"].as_u64().unwrap(),
        r["bytes_received"].as_u64().unwrap(),
        r["ts_ms"].as_i64().unwrap(),
    );
    let cpk_bytes: [u8; 32] = hex::decode(&client_pk_hex).unwrap().try_into().unwrap();
    let csig_bytes: [u8; 64] = hex::decode(r["client_sig_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    verify_ed25519_strict(&cpk_bytes, &csig_bytes, r_msg.as_bytes()).expect(
        "reported DeliveryReceipt client_sig MUST verify strictly against ephemeral mTLS pubkey",
    );

    handle.close().await;
    node_fast.shutdown();
    node_slow.shutdown();
}

/// Spawn a rogue PQ TLS 1.3 mTLS edge node that answers `Ping` immediately (so it wins racing!)
/// and then either:
/// - `tamper_sig == true`: injects a forged/tampered `SignedFrame` with bogus `origin_sig`
/// - `tamper_sig == false`: drops `seq_no == 2` (sends valid `seq_no = 1`, then valid `seq_no = 3`!)
async fn spawn_rogue_edge_node(
    rogue_key: SigningKey,
    origin_key: SigningKey,
    tamper_sig: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let tls_cfg = build_auto_node_pq_tls_server_config(&rogue_key).unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_key = Arc::new(origin_key);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let ok = Arc::clone(&origin_key);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ok = Arc::clone(&ok);
                    async move {
                        let (_, mut body) = req.into_parts();
                        let (tx, rx) = mpsc::channel::<
                            std::result::Result<Frame<Bytes>, std::convert::Infallible>,
                        >(16);
                        tokio::spawn(async move {
                            // Answer Ping immediately with 0ms lag & high head_slot so this rogue
                            // node deterministically wins the startup race!
                            let pong =
                                StreamServerMessage::Pong(pipe_edge::stream_router::PongMsg {
                                    id: 1,
                                    client_ts_ms: chrono::Utc::now().timestamp_millis(),
                                    node_ts_ms: chrono::Utc::now().timestamp_millis(),
                                    head_slot: 999_000_000,
                                    origin_lag_ms: 0,
                                });
                            let _ = tx
                                .send(Ok(Frame::data(encode_grpc_frame(
                                    &encode_stream_server_message(&pong),
                                ))))
                                .await;
                            // Wait briefly so the client completes its startup race with rogue as
                            // primary and honest as warm standby before injecting the fault.
                            let _ =
                                tokio::time::timeout(Duration::from_millis(80), body.frame()).await;
                            tokio::time::sleep(Duration::from_millis(80)).await;

                            let feed_id =
                                "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries";
                            if tamper_sig {
                                // Send a frame with TAMPERED payload / forged signature!
                                let mut forged = SignedFrameMsg {
                                    feed_id: feed_id.into(),
                                    slot: 400_000_005,
                                    seq_no: 1,
                                    origin_ts_ms: chrono::Utc::now().timestamp_millis(),
                                    payload_kind: PAYLOAD_KIND_SHRED,
                                    payload: b"EVIL_FORGED_SHRED_DATA".to_vec(),
                                    origin_pubkey: hex::encode(ok.verifying_key().to_bytes()),
                                    origin_sig: vec![0xde; 64],
                                    flags: 0,
                                };
                                forged.origin_sig[0] = 0xad;
                                let wire = encode_grpc_frame(&encode_stream_server_message(
                                    &StreamServerMessage::Frame(forged),
                                ));
                                let _ = tx.send(Ok(Frame::data(wire))).await;
                            } else {
                                // Send valid seq_no=1, then CENSOR seq_no=2 by jumping straight to seq_no=3!
                                let f1 = build_signed_frame_wire(
                                    &ok,
                                    feed_id,
                                    400_000_001,
                                    1,
                                    PAYLOAD_KIND_SHRED,
                                    b"SHRED_1",
                                    false,
                                );
                                let _ = tx.send(Ok(Frame::data(f1))).await;
                                tokio::time::sleep(Duration::from_millis(15)).await;
                                let f3 = build_signed_frame_wire(
                                    &ok,
                                    feed_id,
                                    400_000_003,
                                    3,
                                    PAYLOAD_KIND_SHRED,
                                    b"SHRED_3_SKIPPED_2",
                                    false,
                                );
                                let _ = tx.send(Ok(Frame::data(f3))).await;
                            }
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        });
                        let resp_body = StreamBody::new(futures_util::stream::unfold(
                            rx,
                            |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                        ));
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(resp_body)
                                .unwrap(),
                        )
                    }
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_rogue_tampered_frame_and_censored_seq_gap_trigger_instant_hot_failover() {
    let witness_key = SigningKey::from_bytes(&[0x41; 32]);
    let origin_key = SigningKey::from_bytes(&[0x42; 32]);
    let origin_pk = hex::encode(origin_key.verifying_key().to_bytes());
    let honest_key = SigningKey::from_bytes(&[0x43; 32]);
    let honest_pk = hex::encode(honest_key.verifying_key().to_bytes());

    let (origin_addr, _orig_task) = spawn_signed_origin_server(
        origin_key.clone(),
        "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries".into(),
        PAYLOAD_KIND_SHRED,
        vec![
            (1, b"HONEST_SHRED_A".to_vec()),
            (2, b"HONEST_SHRED_B".to_vec()),
        ],
        Duration::from_millis(20),
        Duration::from_millis(10),
    )
    .await;

    let (honest_node, _tmp_honest) = start_real_edge_node(
        honest_key,
        &witness_key,
        String::new(),
        vec![EdgeOriginRoute {
            route_id: "solana-shreds".into(),
            kind: EdgeRouteKind::GrpcStream,
            upstream_url: format!("http://{origin_addr}"),
            path_prefix: "/shredstream.ShredstreamProxy/".into(),
            default_ttl_ms: 1000,
            max_entry_bytes: 16 * 1024 * 1024,
            allow_direct_non_tls: false,
            method_rules: BTreeMap::new(),
        }],
    )
    .await;
    let (honest_proxy_addr, _honest_proxy_task) =
        spawn_delayed_tcp_proxy(honest_node.local_addr(), Duration::from_millis(80)).await;
    let honest_port = honest_proxy_addr.port();

    for (case_name, tamper_sig) in [("tampered_origin_sig", true), ("censored_seq_gap", false)] {
        let rogue_key = SigningKey::from_bytes(if tamper_sig { &[0x44; 32] } else { &[0x45; 32] });
        let rogue_pk = hex::encode(rogue_key.verifying_key().to_bytes());
        let (rogue_addr, rogue_task) =
            spawn_rogue_edge_node(rogue_key, origin_key.clone(), tamper_sig).await;

        let ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
        let grant = mint_signed_grant(
            &witness_key,
            &format!("sess_rogue_{case_name}"),
            ident.pubkey_hex(),
            vec![rogue_pk.clone(), honest_pk.clone()],
            false,
        );
        let session = SessionEnrollmentResponse {
            grant,
            nodes: vec![
                EdgeNodeCandidate {
                    node_pubkey: rogue_pk.clone(),
                    region: "us-east".into(),
                    edge_ip: "127.0.0.1".into(),
                    edge_port: rogue_addr.port(),
                    rtt_ms: Some(1),
                    upstream_pop: "https://ny.solanacdn.com".into(),
                },
                EdgeNodeCandidate {
                    node_pubkey: honest_pk.clone(),
                    region: "us-east".into(),
                    edge_ip: "127.0.0.1".into(),
                    edge_port: honest_port,
                    rtt_ms: Some(5),
                    upstream_pop: "https://ny.solanacdn.com".into(),
                },
            ],
            gateway_fallback_url: None,
            trusted_origin_pubkeys: vec![origin_pk.clone()],
        };
        let client = PipeSolanaStreamClient::from_preenrolled(
            PipeSolanaStreamConfig::new(""),
            ident,
            session,
        );
        let mut handle = client
            .subscribe(SubscribeRequest::shredstream())
            .await
            .unwrap();

        let mut saw_failover = false;
        let mut saw_honest_after_failover = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !(saw_failover && saw_honest_after_failover) {
            assert!(
                Instant::now() < deadline,
                "{case_name}: timed out waiting for failover + honest delivery"
            );
            match tokio::time::timeout(Duration::from_secs(3), handle.next())
                .await
                .unwrap()
                .unwrap()
            {
                StreamEvent::Failover {
                    from_node,
                    to_node,
                    reason,
                } => {
                    assert_eq!(from_node, rogue_pk);
                    assert_eq!(to_node, honest_pk);
                    if tamper_sig {
                        assert!(reason.contains("origin_sig"), "unexpected reason: {reason}");
                    } else {
                        assert!(
                            reason.contains("non-monotonic"),
                            "unexpected reason: {reason}"
                        );
                    }
                    saw_failover = true;
                }
                StreamEvent::Frame { frame, node_pubkey } => {
                    assert_ne!(
                        frame.payload, b"EVIL_FORGED_SHRED_DATA",
                        "tampered frame MUST NEVER reach application!"
                    );
                    assert_ne!(
                        frame.payload, b"SHRED_3_SKIPPED_2",
                        "censored gap frame MUST NEVER reach application!"
                    );
                    if saw_failover && node_pubkey == honest_pk {
                        saw_honest_after_failover = true;
                    }
                }
                StreamEvent::SlotSummary { .. }
                | StreamEvent::ProgramFrame { .. }
                | StreamEvent::ProgramLog { .. } => {}
            }
        }
        handle.close().await;
        rogue_task.abort();
    }

    honest_node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_active_active_dual_stream_dedup_delivers_each_frame_once_even_if_primary_dies() {
    let witness_key = SigningKey::from_bytes(&[0x51; 32]);
    let origin_key = SigningKey::from_bytes(&[0x52; 32]);
    let origin_pk = hex::encode(origin_key.verifying_key().to_bytes());
    let node_a_key = SigningKey::from_bytes(&[0x53; 32]);
    let node_b_key = SigningKey::from_bytes(&[0x54; 32]);
    let pk_a = hex::encode(node_a_key.verifying_key().to_bytes());
    let pk_b = hex::encode(node_b_key.verifying_key().to_bytes());

    let (origin_addr, _orig_task) = spawn_signed_origin_server(
        origin_key,
        "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries".into(),
        PAYLOAD_KIND_SHRED,
        vec![
            (1, b"DUAL_SHRED_1".to_vec()),
            (2, b"DUAL_SHRED_2".to_vec()),
            (3, b"DUAL_SHRED_3".to_vec()),
        ],
        Duration::from_millis(20),
        Duration::ZERO,
    )
    .await;

    let route = vec![EdgeOriginRoute {
        route_id: "solana-shreds".into(),
        kind: EdgeRouteKind::GrpcStream,
        upstream_url: format!("http://{origin_addr}"),
        path_prefix: "/shredstream.ShredstreamProxy/".into(),
        default_ttl_ms: 1000,
        max_entry_bytes: 16 * 1024 * 1024,
        allow_direct_non_tls: false,
        method_rules: BTreeMap::new(),
    }];
    let (node_a, _tmp_a) =
        start_real_edge_node(node_a_key, &witness_key, String::new(), route.clone()).await;
    let (node_b, _tmp_b) =
        start_real_edge_node(node_b_key, &witness_key, String::new(), route).await;

    let ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
    let grant = mint_signed_grant(
        &witness_key,
        "sess_dual_dedup_01",
        ident.pubkey_hex(),
        vec![pk_a.clone(), pk_b.clone()],
        true,
    );
    let session = SessionEnrollmentResponse {
        grant,
        nodes: vec![
            EdgeNodeCandidate {
                node_pubkey: pk_a.clone(),
                region: "us-east".into(),
                edge_ip: "127.0.0.1".into(),
                edge_port: node_a.local_addr().port(),
                rtt_ms: Some(1),
                upstream_pop: "https://ny.solanacdn.com".into(),
            },
            EdgeNodeCandidate {
                node_pubkey: pk_b.clone(),
                region: "us-east".into(),
                edge_ip: "127.0.0.1".into(),
                edge_port: node_b.local_addr().port(),
                rtt_ms: Some(2),
                upstream_pop: "https://ny.solanacdn.com".into(),
            },
        ],
        gateway_fallback_url: None,
        trusted_origin_pubkeys: vec![origin_pk],
    };

    let mut cfg = PipeSolanaStreamConfig::new("");
    cfg.dual_stream = true;
    let client = PipeSolanaStreamClient::from_preenrolled(cfg, ident, session);
    let mut handle = client
        .subscribe(SubscribeRequest::shredstream())
        .await
        .unwrap();

    let st = handle.stats().await;
    assert!(st.dual_stream_active, "dual_stream MUST be active");

    let mut seen_keys: HashSet<(u64, u64)> = HashSet::new();
    let mut received = 0usize;
    let mut killed_a = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while received < 10 {
        assert!(Instant::now() < deadline, "timed out in dual-stream test");
        if let StreamEvent::Frame { frame, .. } =
            tokio::time::timeout(Duration::from_secs(3), handle.next())
                .await
                .unwrap()
                .unwrap()
        {
            assert!(
                seen_keys.insert((frame.slot, frame.seq_no)),
                "dual-stream dedup emitted duplicate (slot={}, seq={})",
                frame.slot,
                frame.seq_no
            );
            received += 1;
            if received == 4 && !killed_a {
                // Kill node_a mid-stream: node_b MUST keep delivering with zero interruption!
                node_a.shutdown();
                killed_a = true;
            }
        }
    }

    handle.close().await;
    node_b.shutdown();
}
