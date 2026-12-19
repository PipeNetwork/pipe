//! Live cross-repository integration tests exercising the REAL compiled `pipe` binary
//! alongside the REAL compiled `lattice-control-plane` binary (`bt-witness-keygen`,
//! `bt-tracker`, `edge-origin-signer`, and `edge-gateway`) over loopback sockets.
//!
//! Discovery:
//! - Set `LATTICE_CONTROL_PLANE_BIN=/path/to/lattice-control-plane`, OR
//! - Build `../lattice/target/{debug,release}/lattice-control-plane` alongside this repo.
//! - Set `REQUIRE_CROSS_REPO_E2E=1` to fail instead of skipping when the Lattice binary is absent.

use ed25519_dalek::SigningKey;
use pipe_bittorrent::tracker::{announce_with_options, AnnounceRequest, TrackerEvent};
use pipe_edge::policy::{EdgeOriginRoute, EdgePolicyDocument, EdgeRouteKind, SignedEdgePolicy};
use pipe_wasm::manifest::{
    AssignedWorkloadSpec, SignedWorkloadAssignmentBundle, WorkloadAssignmentDocument,
    WorkloadCapabilities,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
        "../lattice/target/debug/lattice-control-plane",
        "../lattice/target/release/lattice-control-plane",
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
        "skipping cross-repo Lattice E2E test: set LATTICE_CONTROL_PLANE_BIN or build ../lattice/target/debug/lattice-control-plane"
    );
    None
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn pipe_bt(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pipe"))
        .current_dir(root)
        .env("PIPE_DISABLE_KEYRING", "1")
        .env("PIPE_CLI_STATE_DIR", root.join("pipe-secrets-state"))
        .env("PIPE_BT_DATA_DIR", root.join("bt-data"))
        .arg("--output")
        .arg("json")
        .args(args)
        .output()
        .unwrap()
}

fn ok_result(output: Output) -> Value {
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["schema_version"], 1);
    doc["result"].clone()
}

async fn wait_tcp_ready(addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for TCP service at {addr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_repo_live_udp_tracker_and_bep52_p2p_swarm_transfer() {
    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };

    let udp_port = free_udp_port();
    let tracker_bind = format!("127.0.0.1:{udp_port}");
    let tracker_url = format!("udp://{tracker_bind}/announce");

    // 1. Launch real `lattice-control-plane bt-tracker` BEP-15 UDP tracker
    let _tracker = ChildGuard(
        Command::new(&lattice_bin)
            .arg("bt-tracker")
            .env("LATTICE_MODELS_TRACKER_UDP_BIND", &tracker_bind)
            .env("LATTICE_MODELS_TRACKER_ALLOW_PRIVATE_IPS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    // Give UDP listener a moment to bind
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 2. Pack a real BEP-52 model archive and launch a real `pipe bt seed` daemon
    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let src_dir = root.path().join("src-model");
    fs::create_dir_all(&src_dir).unwrap();
    let weights: Vec<u8> = (0..96 * 1024).map(|i| ((i * 7 + 13) % 251) as u8).collect();
    fs::write(src_dir.join("config.json"), b"{\"model_type\":\"qwen2\"}").unwrap();
    fs::write(src_dir.join("model.gguf"), &weights).unwrap();

    let torrent_path = root.path().join("tracker-demo.pipe.torrent");
    let manifest_path = root.path().join("tracker-demo.pipe.manifest.json");
    let packed = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pack",
            src_dir.to_str().unwrap(),
            "--name",
            "acme/tracker-demo",
            "--out",
            torrent_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--tracker",
            &tracker_url,
        ],
    ));
    let ih2 = packed["infohash_v2"].as_str().unwrap().to_owned();
    let torrent_name = packed["torrent_name"].as_str().unwrap().to_owned();

    let seed_weight_dir = bt_data.join("data").join(&torrent_name);
    fs::create_dir_all(&seed_weight_dir).unwrap();
    fs::copy(
        src_dir.join("config.json"),
        seed_weight_dir.join("config.json"),
    )
    .unwrap();
    fs::copy(
        src_dir.join("model.gguf"),
        seed_weight_dir.join("model.gguf"),
    )
    .unwrap();

    let mut daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pipe"))
            .current_dir(root.path())
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_BT_DATA_DIR", &bt_data)
            .args([
                "bt",
                "seed",
                "--standalone",
                "--storage-budget",
                "50GB",
                "--bind",
                "127.0.0.1",
                "--port",
                "0",
                "--no-upnp",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let start = Instant::now();
    let live_status = loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "pipe bt seed daemon did not come online"
        );
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true {
                break v["result"].clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let seeder_tcp: SocketAddr = live_status["tcp_addr"].as_str().unwrap().parse().unwrap();
    let _ = ok_result(pipe_bt(
        root.path(),
        &["bt", "pin", torrent_path.to_str().unwrap()],
    ));

    // 3. Exercise real BEP-15 UDP handshake + announce against `lattice-control-plane bt-tracker`
    let torrent_bytes = fs::read(&torrent_path).unwrap();
    let meta = pipe_bittorrent::pack::parse_torrent(&torrent_bytes).unwrap();
    let wire_ih = meta.wire_infohash();
    let http = reqwest::Client::new();
    let udp_mux = pipe_bittorrent::udp_mux::UdpMux::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let seeder_pid = *b"-PI0300-SEEDER000001";
    let tracker_ready_deadline = Instant::now() + Duration::from_secs(10);
    let announce_seed = loop {
        match announce_with_options(
            &tracker_url,
            &AnnounceRequest {
                info_hash: wire_ih,
                peer_id: seeder_pid,
                port: seeder_tcp.port(),
                uploaded: 0,
                downloaded: 0,
                left: 0,
                event: TrackerEvent::Completed,
            },
            Some(&udp_mux.mux),
            &http,
            Duration::from_millis(500),
            true,
        )
        .await
        {
            Ok(resp) => break resp,
            Err(e) if Instant::now() < tracker_ready_deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("BEP-15 UDP announce from seeder must succeed: {e:?}"),
        }
    };
    assert!(announce_seed.interval > 0);
    assert!(
        announce_seed.seeders >= 1,
        "expected >=1 seeder after Completed announce, got {announce_seed:?}"
    );

    let leecher_pid = *b"-PI0300-LEECHER00002";
    let announce_leech = announce_with_options(
        &tracker_url,
        &AnnounceRequest {
            info_hash: wire_ih,
            peer_id: leecher_pid,
            port: 49_999,
            uploaded: 0,
            downloaded: 0,
            left: weights.len() as u64,
            event: TrackerEvent::Started,
        },
        Some(&udp_mux.mux),
        &http,
        Duration::from_secs(5),
        true,
    )
    .await
    .expect("BEP-15 UDP announce from leecher must succeed");
    assert!(
        announce_leech.peers.contains(&seeder_tcp),
        "real Lattice UDP tracker must return seeder {seeder_tcp}, got {:?}",
        announce_leech.peers
    );

    // 4. Pull the model over P2P using the peer address returned by the real Lattice UDP tracker
    let discovered_peer = announce_leech
        .peers
        .iter()
        .find(|p| **p == seeder_tcp)
        .unwrap()
        .to_string();
    let pull_out = root.path().join("pulled-via-lattice-tracker");
    let pulled = ok_result(pipe_bt(
        root.path(),
        &[
            "models",
            "pull",
            torrent_path.to_str().unwrap(),
            "--out",
            pull_out.to_str().unwrap(),
            "--no-webseed",
            "--peer",
            &discovered_peer,
        ],
    ));
    assert_eq!(pulled["infohash_v2"], ih2);
    assert_eq!(fs::read(pull_out.join("model.gguf")).unwrap(), weights);

    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(daemon.0.wait().unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_repo_live_4hop_edge_cdn_pq_tls_origin_signer_and_gateway() {
    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };
    pipe_pq::tls::install_default();

    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let witness_key_path = root.path().join("witness.key");

    // 1. Run real `lattice-control-plane bt-witness-keygen` to generate Ed25519 + ML-DSA-65 witness keys
    let keygen_out = Command::new(&lattice_bin)
        .args(["bt-witness-keygen", witness_key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        keygen_out.status.success(),
        "bt-witness-keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let keygen_json: Value = serde_json::from_slice(&keygen_out.stdout).unwrap();
    let witness_pk_hex = keygen_json["public_key_hex"].as_str().unwrap().to_owned();
    let witness_pq_sha256 = keygen_json["pq_pubkey_sha256"].as_str().unwrap().to_owned();
    assert_eq!(keygen_json["pq_algorithm"], "ML-DSA-65");
    assert_eq!(witness_pk_hex.len(), 64);
    assert_eq!(witness_pq_sha256.len(), 64);

    let seed_bytes = hex::decode(fs::read_to_string(&witness_key_path).unwrap().trim()).unwrap();
    let witness_seed: [u8; 32] = seed_bytes.try_into().unwrap();
    let witness_key = SigningKey::from_bytes(&witness_seed);

    // 2. Start stock Solana RPC origin + stock REST API origin
    let solana_origin = MockServer::start().await;
    let rpc_block_hits = Arc::new(AtomicUsize::new(0));
    let rpc_write_hits = Arc::new(AtomicUsize::new(0));
    let rpc_error_hits = Arc::new(AtomicUsize::new(0));

    let bh = rpc_block_hits.clone();
    let wh = rpc_write_hits.clone();
    let eh = rpc_error_hits.clone();
    Mock::given(method("POST"))
        .respond_with(move |req: &WiremockReq| {
            let v: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let id = v.get("id").cloned().unwrap_or(Value::from(1));
            match v.get("method").and_then(Value::as_str).unwrap_or("") {
                "getBlock" => {
                    bh.fetch_add(1, Ordering::SeqCst);
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"blockHeight": 4242, "parentSlot": 4241}
                    }))
                }
                "sendTransaction" => {
                    wh.fetch_add(1, Ordering::SeqCst);
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": "sig_direct_origin_ok"
                    }))
                }
                "getTransaction" => {
                    eh.fetch_add(1, Ordering::SeqCst);
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32000, "message": "simulated rpc error"}
                    }))
                }
                other => ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": format!("unexpected method {other}")}
                })),
            }
        })
        .mount(&solana_origin)
        .await;

    let rest_origin = MockServer::start().await;
    let rest_ticker_hits = Arc::new(AtomicUsize::new(0));
    let rth = rest_ticker_hits.clone();
    Mock::given(method("GET"))
        .and(path("/v1/tickers"))
        .respond_with(move |req: &WiremockReq| {
            let n = rth.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "symbol": "SOL",
                "origin_hit": n,
                "query": req.url.query().unwrap_or("")
            }))
        })
        .mount(&rest_origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/xss"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            b"<html><script>alert(1)</script></html>".to_vec(),
            "text/html",
        ))
        .mount(&rest_origin)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/private"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "private, max-age=60")
                .set_body_json(serde_json::json!({"secret": true})),
        )
        .mount(&rest_origin)
        .await;

    // 3. Launch TWO real `lattice-control-plane edge-origin-signer` processes
    let solana_signer_port = free_tcp_port();
    let solana_signer_addr: SocketAddr = format!("127.0.0.1:{solana_signer_port}").parse().unwrap();
    let _solana_signer = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-origin-signer")
            .env("LATTICE_EDGE_SIGNER_BIND", solana_signer_addr.to_string())
            .env("LATTICE_EDGE_SIGNER_ROUTE_ID", "solana-rpc")
            .env("LATTICE_EDGE_SIGNER_ROUTE_KIND", "solana_rpc")
            .env("LATTICE_EDGE_SIGNER_UPSTREAM_URL", solana_origin.uri())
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

    let rest_signer_port = free_tcp_port();
    let rest_signer_addr: SocketAddr = format!("127.0.0.1:{rest_signer_port}").parse().unwrap();
    let _rest_signer = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-origin-signer")
            .env("LATTICE_EDGE_SIGNER_BIND", rest_signer_addr.to_string())
            .env("LATTICE_EDGE_SIGNER_ROUTE_ID", "pipe-api")
            .env("LATTICE_EDGE_SIGNER_ROUTE_KIND", "rest_get")
            .env("LATTICE_EDGE_ORIGIN_PATH_PREFIX", "/v1/")
            .env("LATTICE_EDGE_SIGNER_UPSTREAM_URL", rest_origin.uri())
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

    wait_tcp_ready(solana_signer_addr, Duration::from_secs(10)).await;
    wait_tcp_ready(rest_signer_addr, Duration::from_secs(10)).await;

    // 4. Start mock Control Plane serving JWKS, signed EdgePolicy, directory, and telemetry
    let control = MockServer::start().await;
    let directory_nodes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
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

    let now_unix = chrono::Utc::now().timestamp();
    let signed_policy = SignedEdgePolicy::sign(
        EdgePolicyDocument {
            schema_version: 1,
            policy_version: 1,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 3600,
            rollout_mode: "allowlist".into(),
            allow_direct_public_solana_reads: true,
            max_cache_fraction_pct: 20,
            max_entry_bytes: 4 * 1024 * 1024,
            origins: vec![
                EdgeOriginRoute {
                    route_id: "solana-rpc".into(),
                    kind: EdgeRouteKind::SolanaJsonRpc,
                    upstream_url: format!("http://{solana_signer_addr}/"),
                    path_prefix: String::new(),
                    default_ttl_ms: 30_000,
                    max_entry_bytes: 4 * 1024 * 1024,
                    allow_direct_non_tls: true,
                    method_rules: BTreeMap::new(),
                },
                EdgeOriginRoute {
                    route_id: "pipe-api".into(),
                    kind: EdgeRouteKind::RestGet,
                    upstream_url: format!("http://{rest_signer_addr}"),
                    path_prefix: "/v1/".into(),
                    default_ttl_ms: 30_000,
                    max_entry_bytes: 4 * 1024 * 1024,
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

    Mock::given(method("GET"))
        .and(path("/v1/edge/policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&signed_policy))
        .mount(&control)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"items": [], "next_cursor": null})),
        )
        .mount(&control)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/models/swarm/heartbeat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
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

    // 5. Launch real `pipe bt seed` daemon with ZERO manual --witness-key (tests live JWKS auto-sync,
    //    auto-provisioned SPKI-pinned PQ TLS 1.3, AND `PIPE_EDGE_REQUIRE_TLS=1` cleartext refusal!)
    let mut pipe_daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pipe"))
            .current_dir(root.path())
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_CLI_STATE_DIR", root.path().join("pipe-secrets-state"))
            .env("PIPE_BT_DATA_DIR", &bt_data)
            .env("PIPE_EDGE_REQUIRE_TLS", "1")
            .args([
                "--control-api-url",
                &control.uri(),
                "bt",
                "seed",
                "--storage-budget",
                "50GB",
                "--bind",
                "127.0.0.1",
                "--port",
                "0",
                "--edge-port",
                "0",
                "--no-upnp",
                "--no-workloads",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let start = Instant::now();
    let live_status = loop {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "pipe bt seed did not load JWKS + signed edge policy in time"
        );
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true
                && v["result"]["edge"]["running"] == true
                && v["result"]["edge"]["policy_loaded"] == true
            {
                break v["result"].clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    };
    let node_pubkey = live_status["node_pubkey"].as_str().unwrap().to_owned();
    let edge_port = live_status["edge"]["edge_port"].as_u64().unwrap() as u16;
    assert!(edge_port > 0);
    assert_eq!(live_status["edge"]["routes_count"], 2);

    // 5b. Verify `PIPE_EDGE_REQUIRE_TLS=1` actively refuses plaintext HTTP to the real `pipe bt seed` edge listener
    let cleartext_probe = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
        .get(format!(
            "http://127.0.0.1:{edge_port}/_pipe/edge/health?nonce=plain"
        ))
        .send()
        .await;
    assert!(
        cleartext_probe.is_err(),
        "PIPE_EDGE_REQUIRE_TLS=1 must refuse plaintext HTTP on edge_port={edge_port}, got: {cleartext_probe:?}"
    );

    // Publish the real `pipe bt seed` node into `/v1/edge/directory`
    directory_nodes.lock().unwrap().push(serde_json::json!({
        "node_pubkey": node_pubkey,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": edge_port,
        "allowlisted": false,
        "rtt_ms": 2
    }));

    // 6. Launch real `lattice-control-plane edge-gateway` with STRICT SPKI PQ TLS 1.3 (`USE_TLS=1`)
    //    and ZERO manual witness keys (tests zero-ceremony JWKS auto-sync on edge-gateway too!)
    let gw_port = free_tcp_port();
    let gw_addr: SocketAddr = format!("127.0.0.1:{gw_port}").parse().unwrap();
    let _gateway = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-gateway")
            .env("LATTICE_EDGE_GATEWAY_BIND", gw_addr.to_string())
            .env("LATTICE_EDGE_CONTROL_URL", control.uri())
            .env("LATTICE_EDGE_REGION", "us-west")
            .env("LATTICE_EDGE_SOLANA_RPC_ORIGIN", solana_origin.uri())
            .env("LATTICE_EDGE_REST_API_ORIGIN", rest_origin.uri())
            .env("LATTICE_EDGE_GATEWAY_USE_TLS", "1")
            .env("LATTICE_EDGE_GATEWAY_SYNC_INTERVAL_SECS", "1")
            .env("LATTICE_EDGE_GATEWAY_TELEMETRY_TOKEN", "gw-e2e-token")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    wait_tcp_ready(gw_addr, Duration::from_secs(10)).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // Wait until edge-gateway's background sync has discovered our Pipe node + JWKS
    let gw_wait = Instant::now();
    loop {
        assert!(
            gw_wait.elapsed() < Duration::from_secs(10),
            "edge-gateway did not sync directory node + witness keys in time"
        );
        if let Ok(r) = client.get(format!("http://{gw_addr}/healthz")).send().await {
            if let Ok(v) = r.json::<Value>().await {
                if v["edge_nodes"].as_u64() == Some(1) && v["witness_keys_loaded"] == true {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 7. Live 4-hop Solana JSON-RPC: edge-gateway -> (PQ TLS 1.3 SPKI) -> pipe-edge -> edge-origin-signer -> origin
    let r1 = client
        .post(format!("http://{gw_addr}/"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":101,"method":"getBlock","params":[4242]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(
        r1.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "Solana RPC getBlock must be served & PQ-verified from real pipe-edge node over PQ TLS 1.3"
    );
    let j1: Value = r1.json().await.unwrap();
    assert_eq!(j1["id"], 101);
    assert_eq!(j1["result"]["blockHeight"], 4242);
    assert_eq!(rpc_block_hits.load(Ordering::SeqCst), 1);

    // 2nd caller with a different JSON-RPC ID must hit pipe-edge cache (zero new origin hits!)
    let r2 = client
        .post(format!("http://{gw_addr}/"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":"second-caller","method":"getBlock","params":[4242]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        r2.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let j2: Value = r2.json().await.unwrap();
    assert_eq!(j2["id"], "second-caller");
    assert_eq!(j2["result"]["blockHeight"], 4242);
    assert_eq!(
        rpc_block_hits.load(Ordering::SeqCst),
        1,
        "2nd Solana RPC getBlock must be served from pipe-edge cache with 0 additional origin calls"
    );

    // 8. Solana RPC write MUST bypass edge straight to origin
    let rw = client
        .post(format!("http://{gw_addr}/"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":9,"method":"sendTransaction","params":["AAAA"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(rw.status(), 200);
    assert!(rw.headers().get("x-pipe-edge-served").is_none());
    let jw: Value = rw.json().await.unwrap();
    assert_eq!(jw["result"], "sig_direct_origin_ok");
    assert_eq!(rpc_write_hits.load(Ordering::SeqCst), 1);

    // 9. Solana JSON-RPC error payload MUST NOT be signed or cached by origin-signer
    let re = client
        .post(format!("http://{gw_addr}/"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":77,"method":"getTransaction","params":["tx1"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(re.status(), 200);
    assert!(
        re.headers().get("x-pipe-edge-served").is_none(),
        "JSON-RPC error response must never be signed/cached at edge"
    );
    let je: Value = re.json().await.unwrap();
    assert_eq!(je["error"]["code"], -32000);

    // 10. Live 4-hop REST API: canonical query sharing + XSS neutralization + private bypass
    let rr1 = client
        .get(format!("http://{gw_addr}/v1/tickers?b=2&a=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(rr1.status(), 200);
    assert_eq!(
        rr1.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        rr1.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        rr1.headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; sandbox")
    );
    let jr1: Value = rr1.json().await.unwrap();
    assert_eq!(jr1["symbol"], "SOL");
    assert_eq!(jr1["origin_hit"], 1);

    let rr2 = client
        .get(format!("http://{gw_addr}/v1/tickers?a=1&b=2"))
        .send()
        .await
        .unwrap();
    assert_eq!(rr2.status(), 200);
    assert_eq!(
        rr2.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let jr2: Value = rr2.json().await.unwrap();
    assert_eq!(jr2["origin_hit"], 1);
    assert_eq!(
        rest_ticker_hits.load(Ordering::SeqCst),
        1,
        "reordered REST query must share cache entry across edge-gateway, pipe-edge, and origin-signer"
    );

    // XSS content-type sanitization on permissionless REST edge response
    let rxss = client
        .get(format!("http://{gw_addr}/v1/xss"))
        .send()
        .await
        .unwrap();
    assert_eq!(rxss.status(), 200);
    assert_eq!(
        rxss.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        rxss.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream"),
        "edge-gateway must neutralize text/html from permissionless edge nodes to application/octet-stream"
    );

    // Cache-Control: private must NOT be signed/cached at edge; gateway falls back to origin
    let rpriv = client
        .get(format!("http://{gw_addr}/v1/private"))
        .send()
        .await
        .unwrap();
    assert_eq!(rpriv.status(), 200);
    assert!(
        rpriv.headers().get("x-pipe-edge-served").is_none(),
        "Cache-Control: private must never be signed or served from edge"
    );
    assert_eq!(rpriv.json::<Value>().await.unwrap()["secret"], true);

    // 11. Security boundary checks directly against real origin-signer & edge-gateway
    let head_origin = client
        .head(format!("http://{rest_signer_addr}/v1/tickers"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        head_origin.status(),
        405,
        "origin-signer must reject HEAD so empty bodies are never signed as GET cache entries"
    );

    let cross_proto = client
        .get(format!("http://{solana_signer_addr}/v1/tickers"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_proto.status(),
        405,
        "Solana RPC origin-signer must reject cross-protocol REST GET requests"
    );

    // Send raw un-normalized `%2e%2e` over TCP (bypassing client URL normalization) to prove
    // `edge-gateway` rejects percent-encoded traversal on the wire with 400 Bad Request.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(gw_addr).await.unwrap();
        let raw_req = format!(
            "GET /v1/%2e%2e/secret HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 "),
            "expected raw 400 Bad Request for /v1/%2e%2e/secret, got: {resp_str}"
        );
    }

    // 12. Cleanly shut down `pipe bt seed` daemon
    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(pipe_daemon.0.wait().unwrap().success());
}

/// Build a tiny self-contained `pipe_run` WASM module that loops calling `pipe_is_stopping()`
/// and `pipe_sleep_ms(sleep_ms)` with a distinct sleep constant (0..=63) so each workload has a
/// unique SHA-256 without depending on private Solana WASM program sources in `lattice`.
fn synthetic_sleeper_wasm(sleep_ms: u8) -> Vec<u8> {
    assert!(sleep_ms <= 63, "single-byte signed LEB128 immediate");
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    // Types: 0 = [] -> [i32], 1 = [i32] -> [i32].
    w.extend_from_slice(&[
        0x01, 0x0a, 0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    ]);
    // Imports: pipe.pipe_is_stopping (type 0), pipe.pipe_sleep_ms (type 1).
    w.extend_from_slice(&[0x02, 0x2e, 0x02]);
    w.extend_from_slice(b"\x04pipe\x10pipe_is_stopping\x00\x00");
    w.extend_from_slice(b"\x04pipe\x0dpipe_sleep_ms\x00\x01");
    // Function 2 has type 0 and is exported as pipe_run.
    w.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    w.extend_from_slice(b"\x07\x0c\x01\x08pipe_run\x00\x02");
    // block { loop { br_if (is_stopping) out; drop(sleep(sleep_ms)); continue } } return 0
    w.extend_from_slice(&[
        0x0a, 0x17, 0x01, 0x15, 0x00, 0x02, 0x40, 0x03, 0x40, 0x10, 0x00, 0x0d, 0x01, 0x41,
        sleep_ms, 0x10, 0x01, 0x1a, 0x0c, 0x00, 0x0b, 0x0b, 0x41, 0x00, 0x0b,
    ]);
    w
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_repo_live_unified_three_plane_daemon_bt_edge_and_multi_wasm() {
    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };
    pipe_pq::tls::install_default();

    let (collector_wasm, repair_wasm, snap_wasm) = (
        synthetic_sleeper_wasm(40),
        synthetic_sleeper_wasm(50),
        synthetic_sleeper_wasm(60),
    );
    let collector_sha = hex::encode(pipe_pq::sha256(&collector_wasm));
    let repair_sha = hex::encode(pipe_pq::sha256(&repair_wasm));
    let snap_sha = hex::encode(pipe_pq::sha256(&snap_wasm));

    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let witness_key_path = root.path().join("witness.key");

    // 1. Real witness keygen via `lattice-control-plane bt-witness-keygen`
    let keygen_out = Command::new(&lattice_bin)
        .args(["bt-witness-keygen", witness_key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(keygen_out.status.success());
    let kj: Value = serde_json::from_slice(&keygen_out.stdout).unwrap();
    let witness_pk_hex = kj["public_key_hex"].as_str().unwrap().to_owned();
    let witness_pq_sha256 = kj["pq_pubkey_sha256"].as_str().unwrap().to_owned();
    let seed_bytes = hex::decode(fs::read_to_string(&witness_key_path).unwrap().trim()).unwrap();
    let witness_key = SigningKey::from_bytes(&seed_bytes.try_into().unwrap());

    // 2. Pack a real BEP-52 model archive and configure a 5s reconcile interval in bt-config.json
    let _ = ok_result(pipe_bt(
        root.path(),
        &[
            "--no-input",
            "bt",
            "init",
            "--data-dir",
            bt_data.to_str().unwrap(),
            "--storage-budget",
            "50GB",
            "--bind",
            "127.0.0.1",
            "--port",
            "0",
        ],
    ));
    let cfg_path = bt_data.join("bt-config.json");
    let mut cfg_doc: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg_doc["poll_interval_secs"] = serde_json::json!(5);
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_doc).unwrap()).unwrap();

    let model_dir = root.path().join("src-model");
    fs::create_dir_all(&model_dir).unwrap();
    let weights: Vec<u8> = (0..64 * 1024).map(|i| ((i * 5 + 3) % 239) as u8).collect();
    fs::write(model_dir.join("config.json"), b"{\"model_type\":\"llama\"}").unwrap();
    fs::write(model_dir.join("model.gguf"), &weights).unwrap();

    let torrent_path = root.path().join("unified.pipe.torrent");
    let manifest_path = root.path().join("unified.pipe.manifest.json");
    let packed = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pack",
            model_dir.to_str().unwrap(),
            "--name",
            "acme/unified-3plane",
            "--out",
            torrent_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
        ],
    ));
    let ih2 = packed["infohash_v2"].as_str().unwrap().to_owned();
    let torrent_name = packed["torrent_name"].as_str().unwrap().to_owned();
    let seed_weight_dir = bt_data.join("data").join(&torrent_name);
    fs::create_dir_all(&seed_weight_dir).unwrap();
    fs::copy(
        model_dir.join("config.json"),
        seed_weight_dir.join("config.json"),
    )
    .unwrap();
    fs::copy(
        model_dir.join("model.gguf"),
        seed_weight_dir.join("model.gguf"),
    )
    .unwrap();

    // 3. Solana RPC origin + real `lattice-control-plane edge-origin-signer`
    let solana_origin = MockServer::start().await;
    let rpc_hits = Arc::new(AtomicUsize::new(0));
    let rh = rpc_hits.clone();
    Mock::given(method("POST"))
        .respond_with(move |req: &WiremockReq| {
            rh.fetch_add(1, Ordering::SeqCst);
            let v: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let id = v.get("id").cloned().unwrap_or(Value::from(1));
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"blockHeight": 8888, "parentSlot": 8887}
            }))
        })
        .mount(&solana_origin)
        .await;

    let solana_signer_port = free_tcp_port();
    let solana_signer_addr: SocketAddr = format!("127.0.0.1:{solana_signer_port}").parse().unwrap();
    let _solana_signer = ChildGuard(
        Command::new(&lattice_bin)
            .arg("edge-origin-signer")
            .env("LATTICE_EDGE_SIGNER_BIND", solana_signer_addr.to_string())
            .env("LATTICE_EDGE_SIGNER_ROUTE_ID", "solana-rpc")
            .env("LATTICE_EDGE_SIGNER_ROUTE_KIND", "solana_rpc")
            .env("LATTICE_EDGE_SIGNER_UPSTREAM_URL", solana_origin.uri())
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
    wait_tcp_ready(solana_signer_addr, Duration::from_secs(10)).await;

    // 4. Control Plane mock serving Edge Policy, Directory, JWKS, AND dynamic Multi-WASM Workloads
    let control = MockServer::start().await;
    let directory_nodes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let active_etag: Arc<Mutex<String>> = Arc::new(Mutex::new("etag-3plane-v1".into()));
    let seen_workload_reports: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    let jwks_payload = serde_json::json!({
        "witnesses": [{
            "witness_id": "pipe-witness-1",
            "public_key_hex": witness_pk_hex,
            "pq_algorithm": "ML-DSA-65",
            "pq_pubkey_sha256": witness_pq_sha256,
            "active": true
        }],
        "signers": [{
            "signer_id": "pipe-witness-1",
            "public_key_hex": witness_pk_hex,
            "pq_algorithm": "ML-DSA-65",
            "pq_pubkey_sha256": witness_pq_sha256,
            "dedicated_key": false
        }]
    });
    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/witness-keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&jwks_payload))
        .mount(&control)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/workloads/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&jwks_payload))
        .mount(&control)
        .await;

    let now_unix = chrono::Utc::now().timestamp();
    let signed_policy = SignedEdgePolicy::sign(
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
                route_id: "solana-rpc".into(),
                kind: EdgeRouteKind::SolanaJsonRpc,
                upstream_url: format!("http://{solana_signer_addr}/"),
                path_prefix: String::new(),
                default_ttl_ms: 30_000,
                max_entry_bytes: 4 * 1024 * 1024,
                allow_direct_non_tls: true,
                method_rules: BTreeMap::new(),
            }],
            trust: Default::default(),
        },
        "pipe-witness-1",
        &witness_key,
    )
    .unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/edge/policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&signed_policy))
        .mount(&control)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models/swarm"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"items": [], "next_cursor": null})),
        )
        .mount(&control)
        .await;

    let etag_hb = active_etag.clone();
    let reports_hb = seen_workload_reports.clone();
    Mock::given(method("POST"))
        .and(path("/v1/models/swarm/heartbeat"))
        .respond_with(move |req: &WiremockReq| {
            if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                if let Some(arr) = v["workloads"].as_array() {
                    if !arr.is_empty() {
                        reports_hb.lock().unwrap().push(v["workloads"].clone());
                    }
                }
            }
            let etag = etag_hb.lock().unwrap().clone();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "workloads_etag": etag
            }))
        })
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

    // Serve all 3 synthetic `.wasm` binaries and require signed `x-pipe-node-*` headers on fetch
    for (url_path, sha, bytes) in [
        (
            "/v1/models/swarm/workloads/programs/synth-worker-a/1.0.0.wasm",
            collector_sha.clone(),
            collector_wasm.clone(),
        ),
        (
            "/v1/models/swarm/workloads/programs/synth-worker-b/1.0.0.wasm",
            repair_sha.clone(),
            repair_wasm.clone(),
        ),
        (
            "/v1/models/swarm/workloads/programs/synth-worker-c/1.0.0.wasm",
            snap_sha.clone(),
            snap_wasm.clone(),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(url_path))
            .respond_with(move |req: &WiremockReq| {
                if !req.headers.contains_key("x-pipe-node-pubkey")
                    || !req.headers.contains_key("x-pipe-node-ts")
                    || !req.headers.contains_key("x-pipe-node-sig")
                    || !req.headers.contains_key("x-pipe-node-pq-pubkey")
                    || !req.headers.contains_key("x-pipe-node-pq-sig")
                {
                    return ResponseTemplate::new(401).set_body_string("missing node auth headers");
                }
                ResponseTemplate::new(200)
                    .insert_header("x-pipe-wasm-sha256", sha.as_str())
                    .set_body_raw(bytes.clone(), "application/wasm")
            })
            .mount(&control)
            .await;
    }

    let etag_asgn = active_etag.clone();
    let wk_asgn = witness_key.clone();
    let api_base = control.uri();
    let c_sha = collector_sha.clone();
    let r_sha = repair_sha.clone();
    let s_sha = snap_sha.clone();
    let c_len = collector_wasm.len() as u64;
    let r_len = repair_wasm.len() as u64;
    let s_len = snap_wasm.len() as u64;
    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/workloads/assigned"))
        .respond_with(move |req: &WiremockReq| {
            let node_pk = req
                .headers
                .get("x-pipe-node-pubkey")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let etag = etag_asgn.lock().unwrap().clone();
            let now = chrono::Utc::now().timestamp();
            let assignments = if etag == "etag-3plane-v1" {
                vec![
                    AssignedWorkloadSpec {
                        assignment_id: "worker-a-3p".into(),
                        program_id: "synth-worker-a".into(),
                        version: "1.0.0".into(),
                        epoch: 1,
                        wasm_url: format!("{api_base}/v1/models/swarm/workloads/programs/synth-worker-a/1.0.0.wasm"),
                        sha256: c_sha.clone(),
                        size_bytes: c_len,
                        capabilities: WorkloadCapabilities {
                            max_udp_sockets: 0,
                            http_serve: false,
                            http_fetch: false,
                            shred_store: false,
                            shred_store_read_only: false,
                            bt_bridge: false,
                            cluster_namespace: Some("synth-cluster".into()),
                            max_ram_bytes: 64 * 1024 * 1024,
                            max_disk_bytes: 16 * 1024 * 1024,
                            max_egress_bps: 0,
                        },
                        config: serde_json::json!({"worker": "a"}),
                    },
                    AssignedWorkloadSpec {
                        assignment_id: "worker-b-3p".into(),
                        program_id: "synth-worker-b".into(),
                        version: "1.0.0".into(),
                        epoch: 1,
                        wasm_url: format!("{api_base}/v1/models/swarm/workloads/programs/synth-worker-b/1.0.0.wasm"),
                        sha256: r_sha.clone(),
                        size_bytes: r_len,
                        capabilities: WorkloadCapabilities {
                            max_udp_sockets: 0,
                            http_serve: false,
                            http_fetch: false,
                            shred_store: false,
                            shred_store_read_only: false,
                            bt_bridge: false,
                            cluster_namespace: Some("synth-cluster".into()),
                            max_ram_bytes: 64 * 1024 * 1024,
                            max_disk_bytes: 16 * 1024 * 1024,
                            max_egress_bps: 0,
                        },
                        config: serde_json::json!({"worker": "b"}),
                    },
                    AssignedWorkloadSpec {
                        assignment_id: "worker-c-3p".into(),
                        program_id: "synth-worker-c".into(),
                        version: "1.0.0".into(),
                        epoch: 1,
                        wasm_url: format!("{api_base}/v1/models/swarm/workloads/programs/synth-worker-c/1.0.0.wasm"),
                        sha256: s_sha.clone(),
                        size_bytes: s_len,
                        capabilities: WorkloadCapabilities {
                            max_udp_sockets: 0,
                            http_serve: false,
                            http_fetch: false,
                            shred_store: false,
                            shred_store_read_only: false,
                            bt_bridge: false,
                            cluster_namespace: Some("synth-cluster".into()),
                            max_ram_bytes: 64 * 1024 * 1024,
                            max_disk_bytes: 16 * 1024 * 1024,
                            max_egress_bps: 0,
                        },
                        config: serde_json::json!({"worker": "c"}),
                    },
                ]
            } else {
                Vec::new()
            };
            let doc = WorkloadAssignmentDocument {
                schema_version: 1,
                node_pubkey: node_pk,
                workloads_etag: etag,
                issued_at_unix: now,
                expires_at_unix: now + 900,
                assignments,
            };
            let signed =
                SignedWorkloadAssignmentBundle::sign(doc, "pipe-witness-1", &wk_asgn).unwrap();
            ResponseTemplate::new(200).set_body_json(signed)
        })
        .mount(&control)
        .await;

    // 5. Launch ONE real `pipe bt seed` binary with ALL 3 PLANES ACTIVE (BitTorrent + Edge CDN + Multi-WASM!)
    let mut pipe_daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pipe"))
            .current_dir(root.path())
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_CLI_STATE_DIR", root.path().join("pipe-secrets-state"))
            .env("PIPE_BT_DATA_DIR", &bt_data)
            .args([
                "--control-api-url",
                &control.uri(),
                "bt",
                "seed",
                "--storage-budget",
                "50GB",
                "--bind",
                "127.0.0.1",
                "--port",
                "0",
                "--edge-port",
                "0",
                "--no-upnp",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    // Wait until Edge CDN AND all 3 compiled Solana WASM programs are running simultaneously!
    let start = Instant::now();
    let live_status = loop {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "pipe bt seed did not bring all 3 planes online in time"
        );
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true
                && v["result"]["edge"]["running"] == true
                && v["result"]["edge"]["policy_loaded"] == true
                && v["result"]["workloads"]["enabled"] == true
                && v["result"]["workloads"]["active_count"].as_u64() == Some(3)
            {
                break v["result"].clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let node_pubkey = live_status["node_pubkey"].as_str().unwrap().to_owned();
    let edge_port = live_status["edge"]["edge_port"].as_u64().unwrap() as u16;
    let seeder_tcp = live_status["tcp_addr"].as_str().unwrap().to_owned();

    // Pin the BitTorrent model archive live while Edge + 3 WASM programs are running, and pull via P2P!
    let pinned = ok_result(pipe_bt(
        root.path(),
        &["bt", "pin", torrent_path.to_str().unwrap()],
    ));
    assert_eq!(pinned["pinned"], true);
    let pull_out = root.path().join("pulled-3plane");
    let pulled = ok_result(pipe_bt(
        root.path(),
        &[
            "models",
            "pull",
            torrent_path.to_str().unwrap(),
            "--out",
            pull_out.to_str().unwrap(),
            "--no-webseed",
            "--peer",
            &seeder_tcp,
        ],
    ));
    assert_eq!(pulled["infohash_v2"], ih2);
    assert_eq!(fs::read(pull_out.join("model.gguf")).unwrap(), weights);

    // 6. Launch real `edge-gateway` and serve Solana RPC through the SAME live 3-plane `pipe bt seed`!
    directory_nodes.lock().unwrap().push(serde_json::json!({
        "node_pubkey": node_pubkey,
        "region": "us-west",
        "edge_ip": "127.0.0.1",
        "edge_port": edge_port,
        "allowlisted": false,
        "rtt_ms": 2
    }));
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_tcp_ready(gw_addr, Duration::from_secs(10)).await;
    let client = reqwest::Client::new();
    let gw_wait = Instant::now();
    loop {
        assert!(gw_wait.elapsed() < Duration::from_secs(10));
        if let Ok(r) = client.get(format!("http://{gw_addr}/healthz")).send().await {
            if let Ok(v) = r.json::<Value>().await {
                if v["edge_nodes"].as_u64() == Some(1) && v["witness_keys_loaded"] == true {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let r1 = client
        .post(format!("http://{gw_addr}/"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[8888]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(
        r1.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(rpc_hits.load(Ordering::SeqCst), 1);

    // 7. Live workload revocation via changed `workloads_etag`: next 5s heartbeat revokes all 3 WASM
    //    programs cleanly to active_count == 0 without interrupting Edge CDN or BitTorrent!
    *active_etag.lock().unwrap() = "etag-3plane-revoked".into();
    let rev_wait = Instant::now();
    loop {
        assert!(
            rev_wait.elapsed() < Duration::from_secs(15),
            "pipe bt seed did not revoke all 3 WASM programs on etag change"
        );
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["workloads"]["active_count"].as_u64() == Some(0) {
                assert_eq!(v["result"]["edge"]["running"], true);
                assert_eq!(v["result"]["swarms"][0]["live"]["complete"], true);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Edge CDN continues serving cached Solana RPC after WASM revocation (0 extra origin calls!)
    let r2 = client
        .post(format!("http://{gw_addr}/"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":"post-revoke","method":"getBlock","params":[8888]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        r2.headers()
            .get("x-pipe-edge-served")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(rpc_hits.load(Ordering::SeqCst), 1);
    assert!(
        !seen_workload_reports.lock().unwrap().is_empty(),
        "pipe bt seed heartbeat must report live workload statuses to Lattice"
    );

    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(pipe_daemon.0.wait().unwrap().success());
}

/// Run the control plane's real storage-challenge verifier (`lattice-control-plane
/// bt-challenge-seeder`, the heartbeat path's block count, deadlines and `pipe_id` identity
/// proof) against a real `pipe bt seed` node. The two sides of the identity proof are otherwise
/// only tested against fixed vectors, and a mismatch would fail every honest node once
/// `LATTICE_MODELS_REQUIRE_SEEDER_IDENTITY_PROOF` is on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_repo_live_storage_challenge_and_identity_proof_against_real_node() {
    let Some(lattice_bin) = find_lattice_bin() else {
        return;
    };

    // 1. Pack an archive big enough for three blocks from distinct pieces, plus a second
    //    archive the node never seeds.
    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let pack = |label: &str, seed: u32, len: usize| {
        let src = root.path().join(format!("src-{label}"));
        fs::create_dir_all(&src).unwrap();
        let weights: Vec<u8> = (0..len)
            .map(|i| ((i as u32).wrapping_mul(31).wrapping_add(seed) % 251) as u8)
            .collect();
        fs::write(src.join("config.json"), b"{\"model_type\":\"qwen2\"}").unwrap();
        fs::write(src.join("model.gguf"), &weights).unwrap();
        let torrent = root.path().join(format!("{label}.pipe.torrent"));
        let manifest = root.path().join(format!("{label}.pipe.manifest.json"));
        let packed = ok_result(pipe_bt(
            root.path(),
            &[
                "bt",
                "pack",
                src.to_str().unwrap(),
                "--name",
                &format!("acme/{label}"),
                "--out",
                torrent.to_str().unwrap(),
                "--manifest",
                manifest.to_str().unwrap(),
            ],
        ));
        (src, torrent, packed)
    };
    let (src_dir, torrent_path, packed) = pack("challenge-demo", 13, 4 * 1024 * 1024);
    let (_, unseeded_torrent, _) = pack("never-seeded", 77, 1024 * 1024);
    let ih2 = packed["infohash_v2"].as_str().unwrap().to_owned();
    let torrent_name = packed["torrent_name"].as_str().unwrap().to_owned();
    let piece_length = packed["piece_length"].as_u64().unwrap();
    let model_pieces = (4 * 1024 * 1024u64).div_ceil(piece_length);
    let expected_blocks = 3u64.min(model_pieces + 1);

    let seed_dir = bt_data.join("data").join(&torrent_name);
    fs::create_dir_all(&seed_dir).unwrap();
    for f in ["config.json", "model.gguf"] {
        fs::copy(src_dir.join(f), seed_dir.join(f)).unwrap();
    }

    // 2. A real node seeding it.
    let _daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pipe"))
            .current_dir(root.path())
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_BT_DATA_DIR", &bt_data)
            .args([
                "bt",
                "seed",
                "--standalone",
                "--storage-budget",
                "50GB",
                "--bind",
                "127.0.0.1",
                "--port",
                "0",
                "--no-upnp",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let status = loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "pipe bt seed daemon did not come online"
        );
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true {
                break v["result"].clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let seeder_tcp = status["tcp_addr"].as_str().unwrap().to_owned();
    let node_pubkey = status["node_pubkey"].as_str().unwrap().to_owned();
    let _ = ok_result(pipe_bt(
        root.path(),
        &["bt", "pin", torrent_path.to_str().unwrap()],
    ));
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "node never reported the archive complete"
        );
        let v = ok_result(pipe_bt(root.path(), &["bt", "status"]));
        let complete = v["swarms"].as_array().is_some_and(|swarms| {
            swarms
                .iter()
                .any(|s| s["infohash_v2"] == ih2.as_str() && s["live"]["complete"] == true)
        });
        if complete {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let challenge = |torrent: &Path, pubkey: Option<&str>, require: bool| {
        let mut cmd = Command::new(&lattice_bin);
        cmd.arg("bt-challenge-seeder")
            .arg("--torrent")
            .arg(torrent)
            .arg("--peer")
            .arg(&seeder_tcp)
            .arg("--allow-private");
        if let Some(pk) = pubkey {
            cmd.arg("--node-pubkey").arg(pk);
        }
        if require {
            cmd.arg("--require-identity");
        }
        let out = cmd.output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
            panic!(
                "bt-challenge-seeder printed no JSON: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.code(), v)
    };

    // 3. The honest node passes with its identity proved, on every block, and repeatedly (the
    //    heartbeat path challenges up to three archives back to back).
    for round in 0..3 {
        let (code, v) = challenge(&torrent_path, Some(&node_pubkey), true);
        assert_eq!(code, Some(0), "round {round}: honest node failed: {v}");
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["identity_checked"], true, "{v}");
        assert_eq!(v["identity_proved"], true, "{v}");
        assert_eq!(v["infohash_v2"], ih2.as_str(), "{v}");
        assert_eq!(v["blocks_verified"].as_u64(), Some(expected_blocks), "{v}");
    }

    // 4. A verifier that does not ask for the proof (older control planes) still passes it.
    let (code, v) = challenge(&torrent_path, None, false);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["identity_checked"], false, "{v}");
    assert_eq!(v["blocks_verified"].as_u64(), Some(expected_blocks), "{v}");

    // 5. Bound to another node identity, the same endpoint fails: a node cannot be verified
    //    under a heartbeat key it does not hold.
    let other_pk = hex::encode(
        SigningKey::from_bytes(&[42u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    assert_ne!(other_pk, node_pubkey);
    let (code, v) = challenge(&torrent_path, Some(&other_pk), true);
    assert_eq!(code, Some(2), "a foreign identity must fail: {v}");
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["identity_proved"], false, "{v}");
    assert_eq!(v["blocks_verified"].as_u64(), Some(0), "{v}");

    // 6. An archive the node does not hold fails.
    let (code, v) = challenge(&unseeded_torrent, Some(&node_pubkey), true);
    assert_eq!(code, Some(2), "a node without the archive must fail: {v}");
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["blocks_verified"].as_u64(), Some(0), "{v}");
}
