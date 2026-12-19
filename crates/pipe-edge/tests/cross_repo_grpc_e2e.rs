//! Live cross-repository HTTP/2 gRPC & Rogue-Node Cheater-Detection E2E integration tests
//! exercising the REAL compiled `lattice-control-plane` (`edge-origin-signer`, `edge-gateway`,
//! `bt-witness-keygen`) alongside `pipe-edge` over strict SPKI-pinned PQ TLS 1.3 (`X25519MLKEM768`).

use bytes::{Bytes, BytesMut};
use ed25519_dalek::SigningKey;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::envelope::{grpc_unary_cache_key, EdgeEnvelope};
use pipe_edge::grpc_fanout::{encode_grpc_frame, grpc_ok_trailers};
use pipe_edge::policy::{EdgeOriginRoute, EdgePolicyDocument, EdgeRouteKind, SignedEdgePolicy};
use pipe_edge::{build_auto_node_pq_tls_server_config, EdgeServerHandle, EdgeServerOptions};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WiremockReq, ResponseTemplate};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn find_lattice_bin() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("LATTICE_CONTROL_PLANE_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "../../../lattice/target/debug/lattice-control-plane",
        "../../../lattice/target/release/lattice-control-plane",
    ] {
        let candidate = manifest_dir.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if matches!(
        std::env::var("REQUIRE_CROSS_REPO_E2E").ok().as_deref(),
        Some("1" | "true" | "TRUE")
    ) {
        panic!("REQUIRE_CROSS_REPO_E2E=1 set, but lattice-control-plane binary was not found");
    }
    eprintln!(
        "skipping cross-repo gRPC Lattice E2E test: set LATTICE_CONTROL_PLANE_BIN or build ../lattice/target/debug/lattice-control-plane"
    );
    None
}

fn free_tcp_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_tcp_ready(addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for TCP service at {addr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_repo_live_4hop_grpc_unary_stream_and_rogue_cheater_demotion() {
    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };
    pipe_pq::tls::install_default();

    let tmp = tempfile::tempdir().unwrap();
    let witness_key_path = tmp.path().join("witness.key");

    // 1. Real witness keygen via `lattice-control-plane bt-witness-keygen`
    let keygen = Command::new(&lattice_bin)
        .args(["bt-witness-keygen", witness_key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(keygen.status.success());
    let kj: Value = serde_json::from_slice(&keygen.stdout).unwrap();
    let witness_pk_hex = kj["public_key_hex"].as_str().unwrap().to_owned();
    let witness_pq_sha256 = kj["pq_pubkey_sha256"].as_str().unwrap().to_owned();
    let seed_bytes = hex::decode(fs::read_to_string(&witness_key_path).unwrap().trim()).unwrap();
    let witness_key = SigningKey::from_bytes(&seed_bytes.try_into().unwrap());

    // 2. Start stock HTTP/2 (`h2c`) gRPC Origin supporting:
    //    - Unary OK (`/solana.rpc.v1.Rpc/GetBlock`)
    //    - Unary gRPC error via HTTP/2 trailers (`/solana.rpc.v1.Rpc/FailInTrailers`)
    //    - Server-streaming (`/solana.rpc.v1.Rpc/SubscribeSlots`)
    let unary_origin_hits = Arc::new(AtomicUsize::new(0));
    let stream_origin_hits = Arc::new(AtomicUsize::new(0));
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_origin_addr = grpc_listener.local_addr().unwrap();
    let uoh = unary_origin_hits.clone();
    let soh = stream_origin_hits.clone();
    let grpc_origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = grpc_listener.accept().await {
            let uoh = uoh.clone();
            let soh = soh.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let uoh = uoh.clone();
                    let soh = soh.clone();
                    async move {
                        let p = req.uri().path().to_owned();
                        let _ = req.into_body().collect().await;
                        if p == "/solana.rpc.v1.Rpc/GetBlock" {
                            let n = uoh.fetch_add(1, Ordering::SeqCst) + 1;
                            let payload =
                                encode_grpc_frame(format!("block:555:hit={n}").as_bytes());
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(
                                        Full::new(payload).map_err(|never| match never {}).boxed(),
                                    )
                                    .unwrap(),
                            );
                        }
                        if p == "/solana.rpc.v1.Rpc/FailInTrailers" {
                            // Standard gRPC server returning HTTP 200 with non-zero grpc-status in HTTP/2 trailers
                            let (tx, rx) = mpsc::channel::<
                                std::result::Result<Frame<Bytes>, std::io::Error>,
                            >(4);
                            tokio::spawn(async move {
                                let mut trailers = http::HeaderMap::new();
                                trailers.insert("grpc-status", "13".parse().unwrap());
                                trailers.insert("grpc-message", "internal-error".parse().unwrap());
                                let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                            });
                            let stream = futures_util::stream::unfold(rx, |mut r| async move {
                                r.recv().await.map(|item| (item, r))
                            });
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(stream).boxed())
                                .unwrap());
                        }
                        if p == "/solana.rpc.v1.Rpc/SubscribeSlots" {
                            soh.fetch_add(1, Ordering::SeqCst);
                            let (tx, rx) = mpsc::channel::<
                                std::result::Result<Frame<Bytes>, std::io::Error>,
                            >(4);
                            tokio::spawn(async move {
                                let _ = tx
                                    .send(Ok(Frame::data(encode_grpc_frame(b"stream:slot:9001"))))
                                    .await;
                                let _ = tx.send(Ok(Frame::trailers(grpc_ok_trailers()))).await;
                            });
                            let stream = futures_util::stream::unfold(rx, |mut r| async move {
                                r.recv().await.map(|item| (item, r))
                            });
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(stream).boxed())
                                .unwrap());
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

    // 3. Launch real `lattice-control-plane edge-origin-signer` for `solana-grpc-unary`
    let grpc_signer_port = free_tcp_port();
    let grpc_signer_addr: SocketAddr = format!("127.0.0.1:{grpc_signer_port}").parse().unwrap();
    let _grpc_signer = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-origin-signer")
            .env("LATTICE_EDGE_SIGNER_BIND", grpc_signer_addr.to_string())
            .env("LATTICE_EDGE_SIGNER_ROUTE_ID", "solana-grpc-unary")
            .env("LATTICE_EDGE_SIGNER_ROUTE_KIND", "grpc_unary")
            .env("LATTICE_EDGE_ORIGIN_PATH_PREFIX", "/solana.rpc.v1.Rpc/")
            .env(
                "LATTICE_EDGE_SIGNER_UPSTREAM_URL",
                format!("http://{grpc_origin_addr}"),
            )
            .env("LATTICE_EDGE_SIGNER_TTL_MS", "30000")
            .env(
                "LATTICE_MODELS_WITNESS_KEY_FILE",
                witness_key_path.to_str().unwrap(),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(grpc_signer_addr, Duration::from_secs(10)).await;

    // 4. Launch honest `pipe-edge` server (with auto-provisioned SPKI PQ TLS 1.3)
    let honest_node_key = Arc::new(SigningKey::from_bytes(&[41u8; 32]));
    let honest_node_pk = hex::encode(honest_node_key.verifying_key().to_bytes());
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
            max_entry_bytes: 2 * 1024 * 1024,
            origins: vec![
                EdgeOriginRoute {
                    route_id: "solana-grpc-unary".into(),
                    kind: EdgeRouteKind::GrpcUnary,
                    upstream_url: format!("http://{grpc_signer_addr}"),
                    path_prefix: "/solana.rpc.v1.Rpc/".into(),
                    default_ttl_ms: 30_000,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
                EdgeOriginRoute {
                    route_id: "solana-grpc-stream".into(),
                    kind: EdgeRouteKind::GrpcStream,
                    upstream_url: format!("http://{grpc_origin_addr}"),
                    path_prefix: "/solana.rpc.v1.Rpc/SubscribeSlots".into(),
                    default_ttl_ms: 0,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
            ],
            trust: Default::default(),
        },
        "pipe-witness-1",
        &witness_key,
    )
    .unwrap();

    let honest_edge = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().join("honest-edge-cache"),
        api_url: String::new(),
        witness_keys: vec![witness_pk_hex.clone()],
        node_key: honest_node_key,
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: None,
        ram_cache_bytes: 4 * 1024 * 1024,
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap();
    let honest_edge_port = honest_edge.local_addr().port();

    // 5. Launch a ROGUE permissionless edge node with valid SPKI PQ TLS 1.3 that serves a
    //    TAMPERED unsigned/bogus-signature 200 OK body to test real cheater detection & fallback!
    let rogue_node_key = SigningKey::from_bytes(&[42u8; 32]);
    let rogue_node_pk = hex::encode(rogue_node_key.verifying_key().to_bytes());
    let rogue_tls = build_auto_node_pq_tls_server_config(&rogue_node_key).unwrap();
    let rogue_acceptor = TlsAcceptor::from(rogue_tls);
    let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_port = rogue_listener.local_addr().unwrap().port();
    let rogue_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = rogue_listener.accept().await {
            let acc = rogue_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    let tampered = encode_grpc_frame(b"TAMPERED_EVIL_BLOCK");
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .header("x-pipe-edge-sig", "deadbeef".repeat(16))
                            .body(Full::new(tampered))
                            .unwrap(),
                    )
                });
                let _ = AutoConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 6. Control plane mock with switchable directory + telemetry capture
    let control = MockServer::start().await;
    let directory_nodes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![serde_json::json!({
        "node_pubkey": honest_node_pk,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": honest_edge_port,
        "allowlisted": false,
        "rtt_ms": 1
    })]));
    let telemetry_batches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/witness-keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "witnesses": [{
                "witness_id": "pipe-witness-1",
                "public_key_hex": witness_pk_hex,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": witness_pq_sha256,
                "active": true
            }]
        })))
        .mount(&control)
        .await;

    let dir_c = directory_nodes.clone();
    Mock::given(method("GET"))
        .and(path("/v1/edge/directory"))
        .respond_with(move |_req: &WiremockReq| {
            let nodes = dir_c.lock().unwrap().clone();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"nodes": nodes}))
        })
        .mount(&control)
        .await;

    let tb_c = telemetry_batches.clone();
    Mock::given(method("POST"))
        .and(path("/v1/edge/gateway/telemetry"))
        .respond_with(move |req: &WiremockReq| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                tb_c.lock().unwrap().push(v);
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true}))
        })
        .mount(&control)
        .await;

    // 7. Launch real `lattice-control-plane edge-gateway` with SPKI PQ TLS 1.3 (`USE_TLS=1`)
    let gw_port = free_tcp_port();
    let gw_addr: SocketAddr = format!("127.0.0.1:{gw_port}").parse().unwrap();
    let _gateway = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-gateway")
            .env("LATTICE_EDGE_GATEWAY_BIND", gw_addr.to_string())
            .env("LATTICE_EDGE_CONTROL_URL", control.uri())
            .env("LATTICE_EDGE_REGION", "us-west")
            .env(
                "LATTICE_EDGE_GRPC_ORIGIN",
                format!("http://{grpc_origin_addr}"),
            )
            .env("LATTICE_EDGE_GRPC_UNARY_ROUTE_ID", "solana-grpc-unary")
            .env("LATTICE_EDGE_GATEWAY_USE_TLS", "1")
            .env("LATTICE_EDGE_GATEWAY_SYNC_INTERVAL_SECS", "1")
            .env("LATTICE_EDGE_GATEWAY_TELEMETRY_TOKEN", "gw-grpc-tok")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(gw_addr, Duration::from_secs(10)).await;

    // Wait for edge-gateway directory sync
    let http_client = reqwest::Client::new();
    let wait_start = Instant::now();
    loop {
        assert!(wait_start.elapsed() < Duration::from_secs(10));
        if let Ok(r) = http_client
            .get(format!("http://{gw_addr}/healthz"))
            .send()
            .await
        {
            if let Ok(v) = r.json::<Value>().await {
                if v["edge_nodes"].as_u64() == Some(1) {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Helper: send real HTTP/2 (`h2c`) gRPC request to `edge-gateway`
    let send_h2_grpc = |grpc_path: &str, payload: Bytes| {
        let grpc_path = grpc_path.to_owned();
        async move {
            let tcp = TcpStream::connect(gw_addr).await.unwrap();
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut resp = sender
                .send_request(
                    Request::builder()
                        .method("POST")
                        .uri(format!("http://{gw_addr}{grpc_path}"))
                        .header("content-type", "application/grpc")
                        .header("te", "trailers")
                        .body(Full::new(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let mut body = BytesMut::new();
            let mut trailers = http::HeaderMap::new();
            while let Some(frame) = resp.body_mut().frame().await {
                let frame = frame.unwrap();
                if let Some(d) = frame.data_ref() {
                    body.extend_from_slice(d);
                }
                if let Some(t) = frame.trailers_ref() {
                    trailers.extend(t.clone());
                }
            }
            (status, headers, trailers, body.freeze())
        }
    };

    // 8. Live 4-hop Unary gRPC: client -> edge-gateway -> (PQ TLS 1.3 h2) -> pipe-edge -> edge-origin-signer -> h2c origin
    let req_frame = encode_grpc_frame(b"slot=555");
    for call_idx in 1..=2 {
        let (st, hdrs, trailers, body) =
            send_h2_grpc("/solana.rpc.v1.Rpc/GetBlock", req_frame.clone()).await;
        assert_eq!(st, StatusCode::OK, "unary gRPC call #{call_idx} failed");
        assert_eq!(
            hdrs.get("x-pipe-edge-served").and_then(|v| v.to_str().ok()),
            Some("true"),
            "unary gRPC call #{call_idx} must be served & ML-DSA-65 verified via pipe-edge"
        );
        let grpc_st = hdrs
            .get("grpc-status")
            .or_else(|| trailers.get("grpc-status"))
            .and_then(|v| v.to_str().ok());
        assert_eq!(
            grpc_st,
            Some("0"),
            "stock gRPC clients require grpc-status: 0 on verified unary response (headers={hdrs:?}, trailers={trailers:?})"
        );
        assert_eq!(body, encode_grpc_frame(b"block:555:hit=1"));
    }
    assert_eq!(
        unary_origin_hits.load(Ordering::SeqCst),
        1,
        "2nd unary gRPC call must hit pipe-edge cache with 0 additional origin calls"
    );

    // 9. Unary gRPC error delivered via HTTP/2 trailers MUST NOT be signed or cached by origin-signer!
    let (st_err, hdrs_err, _trail_err, _body_err) =
        send_h2_grpc("/solana.rpc.v1.Rpc/FailInTrailers", encode_grpc_frame(b"x")).await;
    assert_eq!(st_err, StatusCode::OK);
    assert!(
        hdrs_err.get("x-pipe-edge-served").is_none(),
        "gRPC trailer error (grpc-status: 13) must NEVER be signed or served as a cached edge hit"
    );

    // 10. Streaming gRPC on NON-allowlisted permissionless node MUST bypass edge directly to origin
    let (st_s, hdrs_s, _trail_s, body_s) =
        send_h2_grpc("/solana.rpc.v1.Rpc/SubscribeSlots", encode_grpc_frame(b"")).await;
    assert_eq!(st_s, StatusCode::OK);
    assert!(hdrs_s.get("x-pipe-edge-served").is_none());
    assert_eq!(body_s, encode_grpc_frame(b"stream:slot:9001"));
    assert_eq!(stream_origin_hits.load(Ordering::SeqCst), 1);

    // 11. Swap directory to ONLY the ROGUE PQ-TLS node -> verify edge-gateway REJECTS tampered body,
    //     falls back transparently to authentic gRPC origin, and reports `sig_failures >= 1`!
    *directory_nodes.lock().unwrap() = vec![serde_json::json!({
        "node_pubkey": rogue_node_pk,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": rogue_port,
        "allowlisted": false,
        "rtt_ms": 1
    })];
    // Wait for edge-gateway's 1s directory refresh to switch to the rogue node
    tokio::time::sleep(Duration::from_millis(1600)).await;

    let (st_r, hdrs_r, _tr_r, body_r) = send_h2_grpc(
        "/solana.rpc.v1.Rpc/GetBlock",
        encode_grpc_frame(b"rogue-check"),
    )
    .await;
    assert_eq!(st_r, StatusCode::OK);
    assert!(
        hdrs_r.get("x-pipe-edge-served").is_none(),
        "tampered rogue edge response must be rejected and fall back to origin"
    );
    assert_eq!(
        body_r,
        encode_grpc_frame(b"block:555:hit=2"),
        "client must transparently receive authentic origin payload after rejecting rogue edge node"
    );

    // Wait for edge-gateway to flush telemetry batch reporting `sig_failures >= 1` for `rogue_node_pk`
    let tel_deadline = Instant::now() + Duration::from_secs(6);
    let mut saw_sig_failure = false;
    while Instant::now() < tel_deadline {
        let batches = telemetry_batches.lock().unwrap().clone();
        for b in &batches {
            if let Some(reports) = b["reports"].as_array() {
                for r in reports {
                    if r["node_pubkey"].as_str() == Some(rogue_node_pk.as_str())
                        && r["sig_failures"].as_u64().unwrap_or(0) >= 1
                    {
                        saw_sig_failure = true;
                    }
                }
            }
        }
        if saw_sig_failure {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        saw_sig_failure,
        "edge-gateway must flush sig_failures >= 1 telemetry for tampered rogue node (got {:?})",
        telemetry_batches.lock().unwrap()
    );

    rogue_task.abort();
    grpc_origin_task.abort();
    honest_edge.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_repo_live_allowlisted_streaming_fanout_origin_pq_allowlist_and_replay_tarpit_defenses(
) {
    use pipe_pq::mldsa::{derive_mldsa_seed, mldsa65_pubkey_sha256, PIPE_NODE_MLDSA_DOMAIN};

    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };
    pipe_pq::tls::install_default();

    let tmp = tempfile::tempdir().unwrap();
    let witness_key_path = tmp.path().join("witness.key");
    let keygen = Command::new(&lattice_bin)
        .args(["bt-witness-keygen", witness_key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(keygen.status.success());
    let kj: Value = serde_json::from_slice(&keygen.stdout).unwrap();
    let witness_pk_hex = kj["public_key_hex"].as_str().unwrap().to_owned();
    let witness_pq_sha256 = kj["pq_pubkey_sha256"].as_str().unwrap().to_owned();
    let seed_bytes = hex::decode(fs::read_to_string(&witness_key_path).unwrap().trim()).unwrap();
    let witness_key = SigningKey::from_bytes(&seed_bytes.try_into().unwrap());

    // 1. Stock h2c gRPC origin supporting unary GetBlock + live broadcast SubscribeLive
    let unary_origin_hits = Arc::new(AtomicUsize::new(0));
    let live_stream_origin_hits = Arc::new(AtomicUsize::new(0));
    let (live_tx, _) = tokio::sync::broadcast::channel::<Bytes>(16);

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_origin_addr = grpc_listener.local_addr().unwrap();
    let uoh = unary_origin_hits.clone();
    let soh = live_stream_origin_hits.clone();
    let ltx = live_tx.clone();
    let grpc_origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = grpc_listener.accept().await {
            let uoh = uoh.clone();
            let soh = soh.clone();
            let ltx = ltx.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let uoh = uoh.clone();
                    let soh = soh.clone();
                    let ltx = ltx.clone();
                    async move {
                        let p = req.uri().path().to_owned();
                        let _ = req.into_body().collect().await;
                        if p == "/solana.rpc.v1.Rpc/GetBlock" {
                            let n = uoh.fetch_add(1, Ordering::SeqCst) + 1;
                            let payload =
                                encode_grpc_frame(format!("authentic:block:{n}").as_bytes());
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(
                                        Full::new(payload).map_err(|never| match never {}).boxed(),
                                    )
                                    .unwrap(),
                            );
                        }
                        if p == "/solana.rpc.v1.Rpc/SubscribeLive" {
                            soh.fetch_add(1, Ordering::SeqCst);
                            let mut rx = ltx.subscribe();
                            let (tx, mpsc_rx) = mpsc::channel::<
                                std::result::Result<Frame<Bytes>, std::io::Error>,
                            >(8);
                            tokio::spawn(async move {
                                let _ = tx
                                    .send(Ok(Frame::data(encode_grpc_frame(b"live:init"))))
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
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(stream).boxed())
                                .unwrap());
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

    // 2. Honest allowlisted pipe-edge node + its ML-DSA-65 fingerprint pinned into origin-signer
    let honest_node_key = Arc::new(SigningKey::from_bytes(&[51u8; 32]));
    let honest_node_pk = hex::encode(honest_node_key.verifying_key().to_bytes());
    let honest_node_pq_fp = mldsa65_pubkey_sha256(&derive_mldsa_seed(
        PIPE_NODE_MLDSA_DOMAIN,
        &honest_node_key.to_bytes(),
    ))
    .unwrap();

    let grpc_signer_port = free_tcp_port();
    let grpc_signer_addr: SocketAddr = format!("127.0.0.1:{grpc_signer_port}").parse().unwrap();
    let _grpc_signer = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-origin-signer")
            .env("LATTICE_EDGE_SIGNER_BIND", grpc_signer_addr.to_string())
            .env("LATTICE_EDGE_SIGNER_ROUTE_ID", "solana-grpc-unary")
            .env("LATTICE_EDGE_SIGNER_ROUTE_KIND", "grpc_unary")
            .env("LATTICE_EDGE_ORIGIN_PATH_PREFIX", "/solana.rpc.v1.Rpc/")
            .env(
                "LATTICE_EDGE_SIGNER_UPSTREAM_URL",
                format!("http://{grpc_origin_addr}"),
            )
            .env("LATTICE_EDGE_SIGNER_TTL_MS", "30000")
            .env("LATTICE_EDGE_SIGNER_ALLOWED_NODES", &honest_node_pk)
            .env("LATTICE_EDGE_SIGNER_ALLOWED_PQ_NODES", &honest_node_pq_fp)
            .env(
                "LATTICE_MODELS_WITNESS_KEY_FILE",
                witness_key_path.to_str().unwrap(),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(grpc_signer_addr, Duration::from_secs(10)).await;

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
            max_entry_bytes: 2 * 1024 * 1024,
            origins: vec![
                EdgeOriginRoute {
                    route_id: "solana-grpc-unary".into(),
                    kind: EdgeRouteKind::GrpcUnary,
                    upstream_url: format!("http://{grpc_signer_addr}"),
                    path_prefix: "/solana.rpc.v1.Rpc/".into(),
                    default_ttl_ms: 30_000,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
                EdgeOriginRoute {
                    route_id: "solana-grpc-stream".into(),
                    kind: EdgeRouteKind::GrpcStream,
                    upstream_url: format!("http://{grpc_origin_addr}"),
                    path_prefix: "/solana.rpc.v1.Rpc/SubscribeLive".into(),
                    default_ttl_ms: 0,
                    max_entry_bytes: 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
            ],
            trust: Default::default(),
        },
        "pipe-witness-1",
        &witness_key,
    )
    .unwrap();

    let honest_edge = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().join("honest-cache"),
        api_url: String::new(),
        witness_keys: vec![witness_pk_hex.clone()],
        node_key: honest_node_key,
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: None,
        ram_cache_bytes: 4 * 1024 * 1024,
        initial_policy: Some(policy.clone()),
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap();
    let honest_edge_port = honest_edge.local_addr().port();

    // 3. Unallowlisted pipe-edge node MUST be rejected by origin-signer PQ allowlist
    let unallowlisted_key = Arc::new(SigningKey::from_bytes(&[52u8; 32]));
    let unallowlisted_edge = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().join("unallowlisted-cache"),
        api_url: String::new(),
        witness_keys: vec![witness_pk_hex.clone()],
        node_key: unallowlisted_key,
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: None,
        ram_cache_bytes: 4 * 1024 * 1024,
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap();
    {
        let tcp = TcpStream::connect(unallowlisted_edge.local_addr())
            .await
            .unwrap();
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
                        "http://{}/solana.rpc.v1.Rpc/GetBlock",
                        unallowlisted_edge.local_addr()
                    ))
                    .header("content-type", "application/grpc")
                    .body(Full::new(encode_grpc_frame(b"blocked")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("14"),
            "origin-signer PQ allowlist must reject unallowlisted node origin-fills"
        );
    }
    unallowlisted_edge.shutdown();

    // 4. Spawn three adversarial SPKI-valid PQ-TLS nodes:
    //    (a) expired_node: serves genuinely witness-signed (Ed25519 + ML-DSA-65) EXPIRED envelope
    //    (b) crosskey_node: serves genuinely witness-signed fresh envelope for a DIFFERENT cache_key
    //    (c) tarpit_node: sleeps 1,650ms (> MAX_EDGE_SLOW_RTT_MS=1500ms) then returns valid signed envelope
    #[derive(Clone, Copy)]
    enum RogueBehavior {
        ExpiredReplay,
        CrossKeyReplay,
        SlowTarpit,
    }
    let spawn_adversarial_node = |seed_byte: u8,
                                  behavior: RogueBehavior,
                                  wk: SigningKey,
                                  hit_counter: Arc<AtomicUsize>| async move {
        let nk = SigningKey::from_bytes(&[seed_byte; 32]);
        let pk = hex::encode(nk.verifying_key().to_bytes());
        let tls = build_auto_node_pq_tls_server_config(&nk).unwrap();
        let acceptor = TlsAcceptor::from(tls);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let wk = wk.clone();
                let hc = hit_counter.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let wk = wk.clone();
                        let hc = hc.clone();
                        async move {
                            hc.fetch_add(1, Ordering::SeqCst);
                            let p = req.uri().path().to_owned();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let now_ms = chrono::Utc::now().timestamp_millis();
                            let reply = encode_grpc_frame(b"rogue:signed:payload");
                            let env = match behavior {
                                RogueBehavior::ExpiredReplay => {
                                    let k = grpc_unary_cache_key("solana-grpc-unary", &p, &body);
                                    EdgeEnvelope::sign(
                                        "solana-grpc-unary",
                                        &k,
                                        200,
                                        0,
                                        now_ms - 120_000,
                                        now_ms - 60_000,
                                        &reply,
                                        "pipe-witness-1",
                                        &wk,
                                    )
                                }
                                RogueBehavior::CrossKeyReplay => {
                                    let wrong_k = grpc_unary_cache_key(
                                        "solana-grpc-unary",
                                        &p,
                                        b"DIFFERENT_REQUEST_KEY",
                                    );
                                    EdgeEnvelope::sign(
                                        "solana-grpc-unary",
                                        &wrong_k,
                                        200,
                                        0,
                                        now_ms,
                                        now_ms + 60_000,
                                        &reply,
                                        "pipe-witness-1",
                                        &wk,
                                    )
                                }
                                RogueBehavior::SlowTarpit => {
                                    tokio::time::sleep(Duration::from_millis(1_650)).await;
                                    let k = grpc_unary_cache_key("solana-grpc-unary", &p, &body);
                                    EdgeEnvelope::sign(
                                        "solana-grpc-unary",
                                        &k,
                                        200,
                                        0,
                                        now_ms,
                                        now_ms + 60_000,
                                        &reply,
                                        "pipe-witness-1",
                                        &wk,
                                    )
                                }
                            };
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
                    let _ = AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
        (pk, port, task)
    };

    let expired_hits = Arc::new(AtomicUsize::new(0));
    let crosskey_hits = Arc::new(AtomicUsize::new(0));
    let tarpit_hits = Arc::new(AtomicUsize::new(0));
    let (expired_pk, expired_port, expired_task) = spawn_adversarial_node(
        53,
        RogueBehavior::ExpiredReplay,
        witness_key.clone(),
        expired_hits.clone(),
    )
    .await;
    let (crosskey_pk, crosskey_port, crosskey_task) = spawn_adversarial_node(
        54,
        RogueBehavior::CrossKeyReplay,
        witness_key.clone(),
        crosskey_hits.clone(),
    )
    .await;
    let (tarpit_pk, tarpit_port, tarpit_task) = spawn_adversarial_node(
        55,
        RogueBehavior::SlowTarpit,
        witness_key.clone(),
        tarpit_hits.clone(),
    )
    .await;

    // 5. Control plane mock starting with ALLOWLISTED honest node (`allowlisted: true`)
    let control = MockServer::start().await;
    let directory_nodes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![serde_json::json!({
        "node_pubkey": honest_node_pk,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": honest_edge_port,
        "allowlisted": true,
        "rtt_ms": 1
    })]));
    let telemetry_batches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/witness-keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "witnesses": [{
                "witness_id": "pipe-witness-1",
                "public_key_hex": witness_pk_hex,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": witness_pq_sha256,
                "active": true
            }]
        })))
        .mount(&control)
        .await;

    let dir_c = directory_nodes.clone();
    Mock::given(method("GET"))
        .and(path("/v1/edge/directory"))
        .respond_with(move |_req: &WiremockReq| {
            let nodes = dir_c.lock().unwrap().clone();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"nodes": nodes}))
        })
        .mount(&control)
        .await;

    let tb_c = telemetry_batches.clone();
    Mock::given(method("POST"))
        .and(path("/v1/edge/gateway/telemetry"))
        .respond_with(move |req: &WiremockReq| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                tb_c.lock().unwrap().push(v);
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true}))
        })
        .mount(&control)
        .await;

    // 6. Launch real `edge-gateway`
    let gw_port = free_tcp_port();
    let gw_addr: SocketAddr = format!("127.0.0.1:{gw_port}").parse().unwrap();
    let _gateway = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-gateway")
            .env("LATTICE_EDGE_GATEWAY_BIND", gw_addr.to_string())
            .env("LATTICE_EDGE_CONTROL_URL", control.uri())
            .env("LATTICE_EDGE_REGION", "us-west")
            .env(
                "LATTICE_EDGE_GRPC_ORIGIN",
                format!("http://{grpc_origin_addr}"),
            )
            .env("LATTICE_EDGE_GRPC_UNARY_ROUTE_ID", "solana-grpc-unary")
            .env("LATTICE_EDGE_GATEWAY_USE_TLS", "1")
            .env("LATTICE_EDGE_GATEWAY_SYNC_INTERVAL_SECS", "1")
            .env("LATTICE_EDGE_GATEWAY_TELEMETRY_TOKEN", "gw-adv-tok")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(gw_addr, Duration::from_secs(10)).await;

    let http_client = reqwest::Client::new();
    let wait_start = Instant::now();
    loop {
        assert!(wait_start.elapsed() < Duration::from_secs(10));
        if let Ok(r) = http_client
            .get(format!("http://{gw_addr}/healthz"))
            .send()
            .await
        {
            if let Ok(v) = r.json::<Value>().await {
                if v["edge_nodes"].as_u64() == Some(1) && v["witness_keys_loaded"] == true {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let send_h2_unary = |grpc_path: &str, payload: Bytes| {
        let grpc_path = grpc_path.to_owned();
        async move {
            let tcp = TcpStream::connect(gw_addr).await.unwrap();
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
                        .uri(format!("http://{gw_addr}{grpc_path}"))
                        .header("content-type", "application/grpc")
                        .header("te", "trailers")
                        .body(Full::new(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, headers, body)
        }
    };

    // 7. Verify allowlisted PQ node succeeds through origin-signer PQ allowlist + edge-gateway
    let (st_ok, hdrs_ok, body_ok) = send_h2_unary(
        "/solana.rpc.v1.Rpc/GetBlock",
        encode_grpc_frame(b"allowlist-ok"),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(
        hdrs_ok
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(body_ok, encode_grpc_frame(b"authentic:block:1"));

    // 8. Allowlisted Streaming gRPC 1-to-N fan-out through edge-gateway -> (PQ TLS) -> pipe-edge -> origin!
    let mut sub_resps = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect(gw_addr).await.unwrap();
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
                    .uri(format!("http://{gw_addr}/solana.rpc.v1.Rpc/SubscribeLive"))
                    .header("content-type", "application/grpc")
                    .header("te", "trailers")
                    .body(Full::new(encode_grpc_frame(b"sub-all")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        sub_resps.push(resp);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let live_frame = encode_grpc_frame(b"live:slot:42000");
    let _ = live_tx.send(live_frame.clone());
    for mut resp in sub_resps {
        let mut received = BytesMut::new();
        let got_it = tokio::time::timeout(Duration::from_secs(4), async {
            while let Some(frame) = resp.body_mut().frame().await {
                if let Some(d) = frame.unwrap().data_ref() {
                    received.extend_from_slice(d);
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
            got_it,
            "allowlisted streaming gRPC client through edge-gateway -> pipe-edge missed live frame"
        );
    }
    assert_eq!(
        live_stream_origin_hits.load(Ordering::SeqCst),
        1,
        "2 concurrent streaming subscribers through edge-gateway -> allowlisted pipe-edge must fan out from 1 origin stream"
    );

    // 9. Expired-envelope replay MUST be rejected (falls back to origin & triggers sig_failures)
    *directory_nodes.lock().unwrap() = vec![serde_json::json!({
        "node_pubkey": expired_pk,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": expired_port,
        "allowlisted": false,
        "rtt_ms": 1
    })];
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (st_exp, hdrs_exp, body_exp) = send_h2_unary(
        "/solana.rpc.v1.Rpc/GetBlock",
        encode_grpc_frame(b"expired-test"),
    )
    .await;
    assert_eq!(st_exp, StatusCode::OK);
    assert!(
        hdrs_exp.get("x-pipe-edge-served").is_none(),
        "expired witness-signed envelope replay must be rejected"
    );
    assert_eq!(body_exp, encode_grpc_frame(b"authentic:block:2"));
    assert_eq!(expired_hits.load(Ordering::SeqCst), 1);

    // 10. Cross-key replay MUST be rejected (falls back to origin & triggers sig_failures)
    *directory_nodes.lock().unwrap() = vec![serde_json::json!({
        "node_pubkey": crosskey_pk,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": crosskey_port,
        "allowlisted": false,
        "rtt_ms": 1
    })];
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (st_ck, hdrs_ck, body_ck) = send_h2_unary(
        "/solana.rpc.v1.Rpc/GetBlock",
        encode_grpc_frame(b"crosskey-test"),
    )
    .await;
    assert_eq!(st_ck, StatusCode::OK);
    assert!(
        hdrs_ck.get("x-pipe-edge-served").is_none(),
        "cross-key witness-signed envelope replay must be rejected"
    );
    assert_eq!(body_ck, encode_grpc_frame(b"authentic:block:3"));
    assert_eq!(crosskey_hits.load(Ordering::SeqCst), 1);

    // 11. Slow-tarpit node (>1500ms RTT) gets locally penalized so follow-up request bypasses it!
    *directory_nodes.lock().unwrap() = vec![serde_json::json!({
        "node_pubkey": tarpit_pk,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": tarpit_port,
        "allowlisted": false,
        "rtt_ms": 1
    })];
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (st_t1, hdrs_t1, _) = send_h2_unary(
        "/solana.rpc.v1.Rpc/GetBlock",
        encode_grpc_frame(b"tarpit-1"),
    )
    .await;
    assert_eq!(st_t1, StatusCode::OK);
    assert_eq!(
        hdrs_t1
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "initial tarpit response was validly signed so client gets it while gateway penalizes node"
    );
    assert_eq!(tarpit_hits.load(Ordering::SeqCst), 1);

    let t2_start = Instant::now();
    let (st_t2, hdrs_t2, body_t2) = send_h2_unary(
        "/solana.rpc.v1.Rpc/GetBlock",
        encode_grpc_frame(b"tarpit-2"),
    )
    .await;
    assert_eq!(st_t2, StatusCode::OK);
    assert!(
        hdrs_t2.get("x-pipe-edge-served").is_none(),
        "penalized tarpit node must be bypassed on subsequent requests"
    );
    assert_eq!(body_t2, encode_grpc_frame(b"authentic:block:4"));
    assert_eq!(
        tarpit_hits.load(Ordering::SeqCst),
        1,
        "tarpit node must not be contacted again while penalized"
    );
    assert!(
        t2_start.elapsed() < Duration::from_millis(600),
        "fallback after tarpit penalty must be fast, took {:?}",
        t2_start.elapsed()
    );

    // 12. Telemetry: the cross-key replay is a forgery and MUST be reported as a signature
    //     failure. The expired replay was rejected above, but a genuine witness-signed envelope
    //     that is merely past its expiry is a freshness miss (honest nodes hit that race on
    //     short TTLs and any client can provoke it), so it must NOT feed the 24h forgery ban.
    let tel_deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_expired_fail = false;
    let mut saw_expired_report = false;
    let mut saw_crosskey_fail = false;
    while Instant::now() < tel_deadline {
        let batches = telemetry_batches.lock().unwrap().clone();
        for b in &batches {
            if let Some(reports) = b["reports"].as_array() {
                for r in reports {
                    let pk = r["node_pubkey"].as_str();
                    let sig_failed = r["sig_failures"].as_u64().unwrap_or(0) >= 1;
                    if pk == Some(expired_pk.as_str()) {
                        saw_expired_report = true;
                        saw_expired_fail |= sig_failed;
                    }
                    if pk == Some(crosskey_pk.as_str()) && sig_failed {
                        saw_crosskey_fail = true;
                    }
                }
            }
        }
        if saw_crosskey_fail && saw_expired_report {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        saw_crosskey_fail,
        "gateway telemetry must report sig_failures for the cross-key replay node"
    );
    assert!(
        !saw_expired_fail,
        "an authentic but expired envelope is a cache miss and must not be reported as a signature failure"
    );

    expired_task.abort();
    crosskey_task.abort();
    tarpit_task.abort();
    grpc_origin_task.abort();
    honest_edge.shutdown();
}

/// Live cross-repo E2E proving:
/// 1. 2-node Edge failover: 2 live `pipe-edge` PQ-TLS nodes behind real `edge-gateway` ->
///    killing Node A mid-flight produces zero client errors, penalizes Node A, and seamlessly
///    serves subsequent reads (`x-pipe-edge-served: true`) from healthy Node B.
/// 2. Live `edge-origin-signer` `OriginSignerRateGuard` (`LATTICE_EDGE_ORIGIN_NODE_RPM=10`):
///    11th signed fill from a node returns `429 Too Many Requests` + `Retry-After: 15`.
/// 3. Live `edge-gateway` `GatewayIngressGuard`:
///    - `LATTICE_EDGE_GATEWAY_ORIGIN_BYPASS_IP_RPM=10` returns `429` + `Retry-After` on 11th write,
///      AND collapses IPv6 `/48` siblings (`2001:db8:cafe:1::1` + `2001:db8:cafe:9999::2`) into one bucket.
///    - `LATTICE_EDGE_GATEWAY_IP_RPM=30` returns `429` + `Retry-After: 10` on 31st cached read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_repo_live_two_node_edge_failover_and_gateway_origin_429_rate_guards() {
    use pipe_edge::envelope::{
        classify_and_key_solana_rpc, sign_node_origin_request, sign_node_origin_request_pq,
        SolanaRpcClassification, HDR_NODE_PQ_PUBKEY, HDR_NODE_PQ_SIG, HDR_NODE_PUBKEY,
        HDR_NODE_SIG, HDR_NODE_TS,
    };

    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };
    pipe_pq::tls::install_default();

    let tmp = tempfile::tempdir().unwrap();
    let witness_key_path = tmp.path().join("witness.key");
    let keygen = Command::new(&lattice_bin)
        .args(["bt-witness-keygen", witness_key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(keygen.status.success());
    let kj: Value = serde_json::from_slice(&keygen.stdout).unwrap();
    let witness_pk_hex = kj["public_key_hex"].as_str().unwrap().to_owned();
    let witness_pq_sha256 = kj["pq_pubkey_sha256"].as_str().unwrap().to_owned();
    let seed_bytes = hex::decode(fs::read_to_string(&witness_key_path).unwrap().trim()).unwrap();
    let witness_key = SigningKey::from_bytes(&seed_bytes.try_into().unwrap());

    // 1. Mock stock Solana JSON-RPC origin (handles getBlock reads and sendTransaction writes)
    let solana_origin = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(move |req: &WiremockReq| {
            let v: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let id = v.get("id").cloned().unwrap_or(serde_json::json!(1));
            let m = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
            if m == "sendTransaction" {
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "result": "txSigOk11111111111111111111111111111111111111",
                    "id": id
                }));
            }
            let slot = v["params"][0].as_u64().unwrap_or(100);
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "result": { "parentSlot": slot, "blockHeight": slot },
                "id": id
            }))
        })
        .mount(&solana_origin)
        .await;

    // 2. Launch real `edge-origin-signer` for Solana RPC with `LATTICE_EDGE_ORIGIN_NODE_RPM=15`
    //    (large enough that Node B can absorb all 13 failover slots regardless of random HRW salt,
    //    while Step 8 still exercises the exact per-node 429 guard on `flood_node_key`).
    let signer_port = free_tcp_port();
    let signer_addr: SocketAddr = format!("127.0.0.1:{signer_port}").parse().unwrap();
    let _signer = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-origin-signer")
            .env("LATTICE_EDGE_SIGNER_BIND", signer_addr.to_string())
            .env("LATTICE_EDGE_SIGNER_ROUTE_ID", "solana-rpc")
            .env("LATTICE_EDGE_SIGNER_ROUTE_KIND", "solana_jsonrpc")
            .env("LATTICE_EDGE_SIGNER_UPSTREAM_URL", solana_origin.uri())
            .env("LATTICE_EDGE_SIGNER_TTL_MS", "30000")
            .env("LATTICE_EDGE_ORIGIN_NODE_RPM", "15")
            .env(
                "LATTICE_MODELS_WITNESS_KEY_FILE",
                witness_key_path.to_str().unwrap(),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(signer_addr, Duration::from_secs(10)).await;

    // 3. Spawn TWO live PQ-TLS `pipe-edge` nodes (Node A & Node B)
    let now_unix = chrono::Utc::now().timestamp();
    let sol_route = EdgeOriginRoute {
        route_id: "solana-rpc".into(),
        kind: EdgeRouteKind::SolanaJsonRpc,
        upstream_url: format!("http://{signer_addr}"),
        path_prefix: String::new(),
        default_ttl_ms: 30_000,
        max_entry_bytes: 1024 * 1024,
        allow_direct_non_tls: true,
        method_rules: BTreeMap::new(),
    };
    let policy = SignedEdgePolicy::sign(
        EdgePolicyDocument {
            schema_version: 1,
            policy_version: 1,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 3600,
            rollout_mode: "tier1_verified".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: 2 * 1024 * 1024,
            origins: vec![sol_route.clone()],
            trust: Default::default(),
        },
        "pipe-witness-1",
        &witness_key,
    )
    .unwrap();

    let key_a = Arc::new(SigningKey::from_bytes(&[61u8; 32]));
    let pk_a = hex::encode(key_a.verifying_key().to_bytes());
    let node_a = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().join("node-a-cache"),
        api_url: String::new(),
        witness_keys: vec![witness_pk_hex.clone()],
        node_key: key_a,
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: None,
        ram_cache_bytes: 4 * 1024 * 1024,
        initial_policy: Some(policy.clone()),
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap();
    let port_a = node_a.local_addr().port();

    let key_b = Arc::new(SigningKey::from_bytes(&[62u8; 32]));
    let pk_b = hex::encode(key_b.verifying_key().to_bytes());
    let node_b = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().join("node-b-cache"),
        api_url: String::new(),
        witness_keys: vec![witness_pk_hex.clone()],
        node_key: key_b,
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: None,
        ram_cache_bytes: 4 * 1024 * 1024,
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap();
    let port_b = node_b.local_addr().port();

    // 4. Mock Lattice control plane advertising BOTH Node A and Node B
    let control = MockServer::start().await;
    let directory_nodes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![
        serde_json::json!({
            "node_pubkey": pk_a,
            "region": "us-west",
            "edge_ip": "127.0.0.1",
            "edge_port": port_a,
            "allowlisted": false,
            "rtt_ms": 2
        }),
        serde_json::json!({
            "node_pubkey": pk_b,
            "region": "us-west",
            "edge_ip": "127.0.0.1",
            "edge_port": port_b,
            "allowlisted": false,
            "rtt_ms": 2
        }),
    ]));

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/witness-keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "witnesses": [{
                "witness_id": "pipe-witness-1",
                "public_key_hex": witness_pk_hex,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": witness_pq_sha256,
                "active": true
            }]
        })))
        .mount(&control)
        .await;

    let dir_c = directory_nodes.clone();
    Mock::given(method("GET"))
        .and(path("/v1/edge/directory"))
        .respond_with(move |_req: &WiremockReq| {
            let nodes = dir_c.lock().unwrap().clone();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"nodes": nodes}))
        })
        .mount(&control)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/edge/gateway/telemetry"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
        .mount(&control)
        .await;

    // 5. Launch real `edge-gateway` with strict PQ TLS + trusted proxy CIDRs + tight 429 guard caps
    let gw_port = free_tcp_port();
    let gw_addr: SocketAddr = format!("127.0.0.1:{gw_port}").parse().unwrap();
    let _gateway = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-gateway")
            .env("LATTICE_EDGE_GATEWAY_BIND", gw_addr.to_string())
            .env("LATTICE_EDGE_CONTROL_URL", control.uri())
            .env("LATTICE_EDGE_REGION", "us-west")
            .env("LATTICE_EDGE_SOLANA_RPC_ORIGIN", solana_origin.uri())
            .env("LATTICE_EDGE_GATEWAY_USE_TLS", "1")
            .env("LATTICE_EDGE_GATEWAY_SYNC_INTERVAL_SECS", "1")
            .env("LATTICE_TRUST_PROXY_HEADERS", "1")
            .env("LATTICE_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
            .env("LATTICE_EDGE_GATEWAY_IP_RPM", "30")
            .env("LATTICE_EDGE_GATEWAY_ORIGIN_BYPASS_IP_RPM", "10")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(gw_addr, Duration::from_secs(10)).await;

    let http = reqwest::Client::new();
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(10));
        if let Ok(r) = http.get(format!("http://{gw_addr}/healthz")).send().await {
            if let Ok(v) = r.json::<Value>().await {
                if v["edge_nodes"].as_u64() == Some(2) && v["witness_keys_loaded"] == true {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 6. Warm 2-node cluster across 4 distinct slots -> all served via PQ-TLS edge nodes
    for slot in 1001u64..=1004 {
        let resp = http
            .post(format!("http://{gw_addr}/"))
            .header("content-type", "application/json")
            .body(format!(
                r#"{{"jsonrpc":"2.0","id":{slot},"method":"getBlock","params":[{slot}]}}"#
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("x-pipe-edge-served")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        let j: Value = resp.json().await.unwrap();
        assert_eq!(j["result"]["blockHeight"], slot);
    }

    // 7. Kill Node A mid-flight! Immediate requests MUST produce zero client errors while failing over
    node_a.shutdown();
    for slot in 2001u64..=2006 {
        let resp = http
            .post(format!("http://{gw_addr}/"))
            .header("content-type", "application/json")
            .body(format!(
                r#"{{"jsonrpc":"2.0","id":{slot},"method":"getBlock","params":[{slot}]}}"#
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "mid-flight Node A shutdown must never return client errors (slot={slot})"
        );
        let j: Value = resp.json().await.unwrap();
        assert_eq!(j["result"]["blockHeight"], slot);
    }

    // Once Node A is penalized (and/or removed from directory), EVERY request serves from healthy Node B
    *directory_nodes.lock().unwrap() = vec![serde_json::json!({
        "node_pubkey": pk_b,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": port_b,
        "allowlisted": false,
        "rtt_ms": 2
    })];
    let sync_start = Instant::now();
    loop {
        assert!(
            sync_start.elapsed() < Duration::from_secs(10),
            "edge-gateway did not converge to 1 healthy node after directory update"
        );
        if let Ok(r) = http.get(format!("http://{gw_addr}/healthz")).send().await {
            if let Ok(v) = r.json::<Value>().await {
                if v["edge_nodes"].as_u64() == Some(1) {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    for slot in 3001u64..=3003 {
        let resp = http
            .post(format!("http://{gw_addr}/"))
            .header("content-type", "application/json")
            .body(format!(
                r#"{{"jsonrpc":"2.0","id":{slot},"method":"getBlock","params":[{slot}]}}"#
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("x-pipe-edge-served")
                .and_then(|v| v.to_str().ok()),
            Some("true"),
            "after Node A failure, healthy Node B must serve 100% of reads via edge"
        );
        let j: Value = resp.json().await.unwrap();
        assert_eq!(j["result"]["blockHeight"], slot);
    }

    // 8. Live `edge-origin-signer` `OriginSignerRateGuard` (`LATTICE_EDGE_ORIGIN_NODE_RPM=15`):
    //    First 15 signed origin fills from a fresh node succeed; 16th returns 429 + Retry-After: 15
    let flood_node_key = SigningKey::from_bytes(&[63u8; 32]);
    for i in 1u64..=16 {
        let rpc_body = format!(
            r#"{{"jsonrpc":"2.0","id":0,"method":"getBlock","params":[{}]}}"#,
            9000 + i
        );
        let SolanaRpcClassification::Cacheable { cache_key, .. } =
            classify_and_key_solana_rpc(&sol_route, rpc_body.as_bytes())
        else {
            panic!("expected cacheable getBlock");
        };
        let ts = chrono::Utc::now().timestamp();
        let (npk, nts, nsig) =
            sign_node_origin_request(&flood_node_key, ts, "solana-rpc", &cache_key);
        let (npq_pk, npq_sig) =
            sign_node_origin_request_pq(&flood_node_key, ts, "solana-rpc", &cache_key).unwrap();
        let resp = http
            .post(format!("http://{signer_addr}/"))
            .header("content-type", "application/json")
            .header(HDR_NODE_PUBKEY, npk)
            .header(HDR_NODE_TS, nts)
            .header(HDR_NODE_SIG, nsig)
            .header(HDR_NODE_PQ_PUBKEY, npq_pk)
            .header(HDR_NODE_PQ_SIG, npq_sig)
            .body(rpc_body)
            .send()
            .await
            .unwrap();
        if i <= 15 {
            assert_eq!(
                resp.status(),
                200,
                "origin-signer fill #{i} within RPM=15 must succeed"
            );
            assert!(resp.headers().contains_key("x-pipe-edge-sig"));
        } else {
            assert_eq!(
                resp.status(),
                429,
                "16th origin-signer fill must hit OriginSignerRateGuard 429"
            );
            assert_eq!(
                resp.headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok()),
                Some("15")
            );
        }
    }

    // 9. Live `edge-gateway` `GatewayIngressGuard` origin-bypass cap (`ORIGIN_BYPASS_IP_RPM=10`):
    //    10 writes succeed from 198.51.100.77; 11th returns 429 + Retry-After
    let write_body = r#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AAAA"]}"#;
    for i in 1..=11 {
        let resp = http
            .post(format!("http://{gw_addr}/"))
            .header("content-type", "application/json")
            .header("x-forwarded-for", "198.51.100.77")
            .body(write_body)
            .send()
            .await
            .unwrap();
        if i <= 10 {
            assert_eq!(resp.status(), 200, "bypass write #{i} must succeed");
        } else {
            assert_eq!(
                resp.status(),
                429,
                "11th origin-bypass write must return 429 Too Many Requests"
            );
            assert!(resp.headers().contains_key("retry-after"));
        }
    }

    // 10. IPv6 `/48` prefix collapsing on live `edge-gateway`:
    //     10 writes from `2001:db8:cafe:1::1`, then 1 write from `2001:db8:cafe:9999::2` -> 429!
    for i in 1..=11 {
        let v6_ip = if i <= 10 {
            "2001:db8:cafe:1::1"
        } else {
            "2001:db8:cafe:9999::2"
        };
        let resp = http
            .post(format!("http://{gw_addr}/"))
            .header("content-type", "application/json")
            .header("x-forwarded-for", v6_ip)
            .body(write_body)
            .send()
            .await
            .unwrap();
        if i <= 10 {
            assert_eq!(resp.status(), 200);
        } else {
            assert_eq!(
                resp.status(),
                429,
                "distinct IPv6 subnet inside the same /48 must share the 10-RPM bypass bucket"
            );
        }
    }

    // 11. Live `edge-gateway` general per-IP RPM cap (`LATTICE_EDGE_GATEWAY_IP_RPM=30`):
    //     30 cached reads from 198.51.100.88 succeed; 31st returns 429 + Retry-After: 10
    let cached_read = r#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[3001]}"#;
    for i in 1..=31 {
        let resp = http
            .post(format!("http://{gw_addr}/"))
            .header("content-type", "application/json")
            .header("x-forwarded-for", "198.51.100.88")
            .body(cached_read)
            .send()
            .await
            .unwrap();
        if i <= 30 {
            assert_eq!(
                resp.status(),
                200,
                "cached read #{i} within RPM=30 must succeed"
            );
            assert_eq!(
                resp.headers()
                    .get("x-pipe-edge-served")
                    .and_then(|v| v.to_str().ok()),
                Some("true")
            );
        } else {
            assert_eq!(
                resp.status(),
                429,
                "31st request from 198.51.100.88 must hit GatewayIngressGuard IP RPM 429"
            );
            assert_eq!(
                resp.headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok()),
                Some("10")
            );
        }
    }

    node_b.shutdown();
}
