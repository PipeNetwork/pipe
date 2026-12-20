//! End-to-end process-level tests for `pipe bt` and `pipe models pull` using the compiled
//! `pipe` binary across isolated directories, zero Pipe login, local IPC, and live P2P swarms.

use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

#[test]
fn bt_init_pack_verify_live_seed_ipc_and_p2p_pull_work_without_pipe_login() {
    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let model_dir = root.path().join("src-model");
    fs::create_dir_all(&model_dir).unwrap();
    let weights: Vec<u8> = (0..64 * 1024).map(|i| (i % 241) as u8).collect();
    fs::write(model_dir.join("config.json"), b"{\"model_type\":\"llama\"}").unwrap();
    fs::write(model_dir.join("model.gguf"), &weights).unwrap();

    // 1. Non-interactive `pipe bt init` writes isolated bt-config.json without any Pipe login
    let init = ok_result(pipe_bt(
        root.path(),
        &[
            "--no-input",
            "bt",
            "init",
            "--data-dir",
            bt_data.to_str().unwrap(),
            "--storage-budget",
            "50GB",
            "--max-upload",
            "10MB/s",
            "--port",
            "0",
            "--standalone",
        ],
    ));
    assert_eq!(init["initialized"], true);
    assert_eq!(init["standalone"], true);
    assert_eq!(init["storage_budget_bytes"], 50_000_000_000u64);
    // Verify Pipe's secrets directory was never even created
    assert!(!root.path().join("pipe-secrets-state").exists());

    // 2. Offline `pipe bt status` reports not running yet
    let offline_status = ok_result(pipe_bt(root.path(), &["bt", "status"]));
    assert_eq!(offline_status["running"], false);
    assert_eq!(offline_status["config_initialized"], true);

    // 3. Deterministic `pipe bt pack` + witness signing + `pipe bt verify`
    let key = SigningKey::from_bytes(&[21u8; 32]);
    let key_path = root.path().join("witness.key");
    fs::write(&key_path, hex::encode(key.to_bytes())).unwrap();
    let pk_hex = hex::encode(key.verifying_key().to_bytes());

    let torrent_path = root.path().join("tiny.pipe.torrent");
    let manifest_path = root.path().join("tiny.pipe.manifest.json");
    let packed = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pack",
            model_dir.to_str().unwrap(),
            "--name",
            "acme/tiny",
            "--out",
            torrent_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--sign-key",
            key_path.to_str().unwrap(),
            "--witness-id",
            "cli-test-witness",
        ],
    ));
    let ih2 = packed["infohash_v2"].as_str().unwrap().to_owned();
    let torrent_name = packed["torrent_name"].as_str().unwrap().to_owned();
    assert_eq!(packed["files"], 2);
    assert_eq!(packed["safety"]["status"], "safe");

    let verified = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "verify",
            model_dir.to_str().unwrap(),
            "--torrent",
            torrent_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--witness-key",
            &pk_hex,
        ],
    ));
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["witness_verified"], true);

    // Pre-populate the seeder's weight directory so the live daemon seeds immediately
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

    // 4. Launch foreground `pipe bt seed --standalone` child process
    let mut daemon_child: Child = Command::new(env!("CARGO_BIN_EXE_pipe"))
        .current_dir(root.path())
        .env("PIPE_DISABLE_KEYRING", "1")
        .env("PIPE_BT_DATA_DIR", &bt_data)
        .args(["bt", "seed", "--standalone", "--port", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait for IPC socket / named pipe to come online
    let start = Instant::now();
    let live_status = loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "pipe bt seed daemon did not come online within 10s"
        );
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true {
                break v["result"].clone();
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let seeder_tcp = live_status["tcp_addr"].as_str().unwrap().to_owned();
    let pq_fp = live_status["node_pq_pubkey_sha256"].as_str().unwrap();
    assert_eq!(pq_fp.len(), 64);
    assert!(pq_fp.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        live_status["telemetry"]["os"].as_str(),
        Some(std::env::consts::OS)
    );
    assert_eq!(
        live_status["telemetry"]["arch"].as_str(),
        Some(std::env::consts::ARCH)
    );
    assert!(live_status["telemetry"]["cpu_cores"].as_u64().unwrap_or(0) >= 1);
    assert!(
        live_status["telemetry"]["disk_total_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    let partial_tls = pipe_bt(
        root.path(),
        &["bt", "seed", "--edge-tls-cert", "/nonexistent-cert.pem"],
    );
    assert!(
        !partial_tls.status.success(),
        "passing --edge-tls-cert without --edge-tls-key must fail fast"
    );
    let seeder_peer = if let Some(port) = seeder_tcp.rsplit(':').next() {
        format!("127.0.0.1:{port}")
    } else {
        seeder_tcp.clone()
    };

    // 5. Pin the `.torrent` live over IPC, verify it reports complete, and pull via `pipe models pull`!
    let pinned = ok_result(pipe_bt(
        root.path(),
        &["bt", "pin", torrent_path.to_str().unwrap()],
    ));
    assert_eq!(pinned["pinned"], true);
    assert_eq!(pinned["infohash_v2"], ih2);

    let after_pin = ok_result(pipe_bt(root.path(), &["bt", "status"]));
    assert_eq!(after_pin["swarms"][0]["live"]["complete"], true);

    let pull_out = root.path().join("pulled-model");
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
            &seeder_peer,
        ],
    ));
    assert_eq!(pulled["infohash_v2"], ih2);
    assert!(
        pulled["next_steps"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("llama-server -m")))),
        "expected llama-server launch snippet in next_steps: {pulled}"
    );
    assert_eq!(fs::read(pull_out.join("model.gguf")).unwrap(), weights);
    assert_eq!(
        fs::read(pull_out.join("config.json")).unwrap(),
        b"{\"model_type\":\"llama\"}"
    );

    // 6. Unpin & verify destructive `pipe bt prune` requires `--yes` under `--no-input`
    let unpinned = ok_result(pipe_bt(root.path(), &["bt", "unpin", &ih2]));
    assert_eq!(unpinned["unpinned"], true);

    let prune_blocked = pipe_bt(root.path(), &["--no-input", "bt", "prune"]);
    assert!(!prune_blocked.status.success());

    let pruned = ok_result(pipe_bt(
        root.path(),
        &["--no-input", "--yes", "bt", "prune"],
    ));
    assert_eq!(pruned["pruned"][0], ih2);

    // 7. Cleanly stop daemon over local IPC
    let stopped = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert_eq!(stopped["stopping"], true);
    let exit_status = daemon_child.wait().unwrap();
    assert!(exit_status.success());
}

#[tokio::test]
async fn bt_index_hf_cli_streams_repo_without_login() {
    let server = MockServer::start().await;
    let commit = "11223344556677889900aabbccddeeff00112233";
    let body = vec![0x33u8; 20_000];

    Mock::given(method("GET"))
        .and(path("/api/models/Org/Demo/revision/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha": commit})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/models/Org/Demo/tree/{commit}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"type": "file", "path": "demo.gguf", "size": body.len()}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/Org/Demo/resolve/{commit}/demo.gguf")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;

    let root = tempfile::tempdir().unwrap();
    let out_dir = root.path().join("out");
    let res = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "index-hf",
            "Org/Demo",
            "--hf-base-url",
            &server.uri(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ],
    ));
    assert_eq!(res["torrent_name"], "Org--Demo@112233445566");
    assert_eq!(res["canonical_spec"], "openface.packing.v1.1");
    assert_eq!(res["files"], 1);
    assert!(Path::new(res["torrent_path"].as_str().unwrap()).is_file());
    assert!(Path::new(res["manifest_path"].as_str().unwrap()).is_file());

    // Legacy `pipe-bt-v1` packing profile remains explicitly selectable.
    let legacy_out = root.path().join("out-legacy");
    let legacy = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "index-hf",
            "Org/Demo",
            "--hf-base-url",
            &server.uri(),
            "--packing-profile",
            "pipe-bt-v1",
            "--out-dir",
            legacy_out.to_str().unwrap(),
        ],
    ));
    assert_eq!(legacy["torrent_name"], "pipe-hf--org--demo@112233445566");
    assert_eq!(legacy["canonical_spec"], "pipe-bt-v1");

    // Verify `pipe bt cross-seed --standalone` matches an existing local file with zero-copy hardlinks
    let cache_dir = root.path().join("local-cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("demo.gguf"), vec![0x33u8; 20_000]).unwrap();
    let cs = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "cross-seed",
            cache_dir.to_str().unwrap(),
            "--standalone",
            "--allow-unverified",
            "--manifests-dir",
            out_dir.to_str().unwrap(),
        ],
    ));
    assert_eq!(cs["matches"].as_array().unwrap().len(), 1);
    assert_eq!(cs["matches"][0]["linked"], true);
    assert_eq!(cs["matches"][0]["zero_copy_hardlink"], true);
}

#[tokio::test]
async fn bt_lease_cli_handles_pricing_pipe_boost_x402_max_spend_and_clear() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/pricing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "currency": "USDC",
            "decimals": 6,
            "x402_enabled": true,
            "lovepipe_enabled": true,
            "tiers": {
                "free": { "rpm_limit": 60, "max_concurrency": 4 },
                "pipe_boost": { "rpm_limit": 300, "max_concurrency": 12, "turbo_discount_pct": 50 },
                "paid_turbo": {
                    "price_atoms_per_gb": 20_000,
                    "pipe_discounted_atoms_per_gb": 10_000,
                    "min_lease_atoms": 500_000,
                    "ttl_secs": 86_400,
                    "max_concurrency": 32
                }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/models/swarm/leases"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"mode": "pipe_boost"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "lease_id": "11111111-1111-1111-1111-111111111111",
            "lease_token": "pbt_lease_demo_pipe",
            "tier": "pipe_boost",
            "payer_wallet": "aa".repeat(32),
            "pipe_eligible": true,
            "rpm_limit": 300,
            "max_concurrency": 12,
            "expires_at_unix": 2_000_000_000
        })))
        .mount(&server)
        .await;

    let canonical_x402 = serde_json::json!({
        "x402Version": 2,
        "accepts": [{
            "scheme": "exact",
            "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "amount": "1000000",
            "payTo": "11111111111111111111111111111111",
            "extra": {"decimals": 6}
        }]
    });
    let canonical_x402_hdr = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        serde_json::to_vec(&canonical_x402).unwrap(),
    );
    Mock::given(method("POST"))
        .and(path("/v1/models/swarm/leases"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"mode": "turbo"}),
        ))
        .respond_with(
            ResponseTemplate::new(402)
                .insert_header("payment-required", canonical_x402_hdr.as_str())
                .set_body_json(canonical_x402),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/leases/current"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "lease_id": "11111111-1111-1111-1111-111111111111",
            "tier": "pipe_boost",
            "active": true,
            "max_concurrency": 12,
            "expires_at_unix": 2_000_000_000
        })))
        .mount(&server)
        .await;

    let root = tempfile::tempdir().unwrap();
    let api = server.uri();

    // 1. Pricing works anonymously
    let pricing = ok_result(pipe_bt(
        root.path(),
        &["--control-api-url", &api, "bt", "lease", "pricing"],
    ));
    assert_eq!(pricing["tiers"]["free"]["rpm_limit"], 60);
    assert_eq!(pricing["tiers"]["paid_turbo"]["max_concurrency"], 32);

    // 2. Anonymous PIPE boost with a Solana JSON [u8; 64] keypair file
    let key = SigningKey::from_bytes(&[55u8; 32]);
    let mut sol_kp = Vec::with_capacity(64);
    sol_kp.extend_from_slice(&key.to_bytes());
    sol_kp.extend_from_slice(&key.verifying_key().to_bytes());
    let kp_path = root.path().join("solana-id.json");
    fs::write(&kp_path, serde_json::to_vec(&sol_kp).unwrap()).unwrap();

    let boost = ok_result(pipe_bt(
        root.path(),
        &[
            "--control-api-url",
            &api,
            "bt",
            "lease",
            "boost",
            "--wallet-key",
            kp_path.to_str().unwrap(),
        ],
    ));
    assert_eq!(boost["lease"]["tier"], "pipe_boost");
    assert_eq!(boost["lease"]["max_concurrency"], 12);
    assert!(
        boost["lease"].get("lease_token").is_none(),
        "CLI stdout must redact bearer lease_token (persisted privately in lease.json)"
    );

    // 3. Status inspects both local lease.json and live server /current
    let status = ok_result(pipe_bt(
        root.path(),
        &["--control-api-url", &api, "bt", "lease", "status"],
    ));
    assert_eq!(status["remote"]["active"], true);
    assert_eq!(status["remote"]["tier"], "pipe_boost");
    assert!(
        status["local"].get("lease_token").is_none(),
        "lease status stdout must redact bearer lease_token"
    );

    // 4. --max-spend fails closed BEFORE issuing a Turbo request if estimate exceeds cap
    let blocked = pipe_bt(
        root.path(),
        &[
            "--yes",
            "--control-api-url",
            &api,
            "bt",
            "lease",
            "create",
            "--size",
            "100GB",
            "--max-spend",
            "0.50",
            "--wallet",
            &"aa".repeat(32),
        ],
    );
    assert!(!blocked.status.success());

    // 4b. Paid lease create requires `--yes` under `--no-input` (CLI payment-confirmation invariant)
    let confirm_blocked = pipe_bt(
        root.path(),
        &[
            "--no-input",
            "--control-api-url",
            &api,
            "bt",
            "lease",
            "create",
            "--size",
            "50GB",
            "--max-spend",
            "2.00",
            "--wallet",
            &"aa".repeat(32),
        ],
    );
    assert!(!confirm_blocked.status.success());

    // 5. Anonymous Turbo create returns structured x402 PaymentRequired instructions
    let x402 = ok_result(pipe_bt(
        root.path(),
        &[
            "--yes",
            "--control-api-url",
            &api,
            "bt",
            "lease",
            "create",
            "--size",
            "50GB",
            "--max-spend",
            "2.00",
            "--wallet",
            &"aa".repeat(32),
        ],
    ));
    assert_eq!(x402["status"], "payment_required");
    assert_eq!(x402["x402"]["x402Version"], 2);

    // 6. Clear deletes local lease.json
    let cleared = ok_result(pipe_bt(
        root.path(),
        &["--control-api-url", &api, "bt", "lease", "clear"],
    ));
    assert_eq!(cleared["cleared"], true);
}

#[test]
fn bt_init_persists_preset_and_ipv6_bind_and_pull_quant_selects_matching_gguf() {
    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");

    let init = ok_result(pipe_bt(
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
            "::",
            "--preset",
            "gguf",
            "--standalone",
        ],
    ));
    assert_eq!(init["initialized"], true);
    let saved_cfg: Value =
        serde_json::from_str(&fs::read_to_string(bt_data.join("bt-config.json")).unwrap()).unwrap();
    assert_eq!(saved_cfg["bind_ip"], "::");
    assert_eq!(saved_cfg["format_filter"], serde_json::json!(["gguf"]));

    // Pack a multi-quant repo and pull ONLY `--quant Q4_K_M` over local P2P
    let src = root.path().join("multi-quant");
    fs::create_dir_all(&src).unwrap();
    let q4_bytes = vec![0x44u8; 40 * 1024];
    let q8_bytes = vec![0x88u8; 40 * 1024];
    fs::write(src.join("README.md"), b"# Qwen demo").unwrap();
    fs::write(src.join("Demo-q4_k_m.gguf"), &q4_bytes).unwrap();
    fs::write(src.join("Demo-Q8_0.gguf"), &q8_bytes).unwrap();

    let torrent_path = root.path().join("multi.pipe.torrent");
    let manifest_path = root.path().join("multi.pipe.manifest.json");
    let packed = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pack",
            src.to_str().unwrap(),
            "--name",
            "acme/multi",
            "--out",
            torrent_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
        ],
    ));
    let torrent_name = packed["torrent_name"].as_str().unwrap().to_owned();

    let seed_dir = bt_data.join("data").join(&torrent_name);
    fs::create_dir_all(&seed_dir).unwrap();
    fs::copy(src.join("README.md"), seed_dir.join("README.md")).unwrap();
    fs::copy(
        src.join("Demo-q4_k_m.gguf"),
        seed_dir.join("Demo-q4_k_m.gguf"),
    )
    .unwrap();
    fs::copy(src.join("Demo-Q8_0.gguf"), seed_dir.join("Demo-Q8_0.gguf")).unwrap();

    let mut daemon_child: Child = Command::new(env!("CARGO_BIN_EXE_pipe"))
        .current_dir(root.path())
        .env("PIPE_DISABLE_KEYRING", "1")
        .env("PIPE_BT_DATA_DIR", &bt_data)
        .args([
            "bt",
            "seed",
            "--standalone",
            "--bind",
            "127.0.0.1",
            "--port",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let start = Instant::now();
    let live_status = loop {
        assert!(start.elapsed() < Duration::from_secs(10));
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true {
                break v["result"].clone();
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let seeder_peer = live_status["tcp_addr"].as_str().unwrap().to_owned();
    let _ = ok_result(pipe_bt(
        root.path(),
        &["bt", "pin", torrent_path.to_str().unwrap()],
    ));

    let out_dir = root.path().join("pulled-q4");
    let pulled = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pull",
            torrent_path.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--quant",
            "Q4_K_M",
            "--no-webseed",
            "--peer",
            &seeder_peer,
        ],
    ));
    assert_eq!(
        fs::read(out_dir.join("Demo-q4_k_m.gguf")).unwrap(),
        q4_bytes
    );
    assert_eq!(fs::read(out_dir.join("README.md")).unwrap(), b"# Qwen demo");
    assert!(
        !out_dir.join("Demo-Q8_0.gguf").exists(),
        "unrequested Q8_0 quant must NOT be downloaded when --quant Q4_K_M is specified"
    );
    assert!(
        pulled["next_steps"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("Demo-q4_k_m.gguf")))),
        "next_steps should reference the pulled Q4_K_M gguf: {pulled}"
    );

    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(daemon_child.wait().unwrap().success());
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bt_seed_auto_starts_edge_cdn_serves_signed_solana_rpc_and_disables_in_standalone() {
    use pipe_edge::envelope::{
        classify_and_key_solana_rpc, verify_health_challenge, verify_health_challenge_pq,
        EdgeEnvelope, SolanaRpcClassification, HDR_EDGE_BODY_SHA256, HDR_EDGE_EXPIRES,
        HDR_EDGE_ISSUED, HDR_EDGE_KEY, HDR_EDGE_PQ_PUBKEY, HDR_EDGE_PQ_SIG, HDR_EDGE_PUBKEY,
        HDR_EDGE_ROUTE, HDR_EDGE_SIG, HDR_EDGE_SLOT, HDR_EDGE_WITNESS, HDR_NODE_PQ_PUBKEY,
        HDR_NODE_PQ_SIG, HDR_NODE_PUBKEY, HDR_NODE_SIG, HDR_NODE_TS,
    };
    use pipe_edge::policy::{EdgeOriginRoute, EdgePolicyDocument, EdgeRouteKind, SignedEdgePolicy};
    use std::collections::BTreeMap;

    let server = MockServer::start().await;
    let witness_key = SigningKey::from_bytes(&[77u8; 32]);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let now_unix = chrono::Utc::now().timestamp();
    let now_ms = chrono::Utc::now().timestamp_millis();

    let solana_route = EdgeOriginRoute {
        route_id: "solana-rpc".into(),
        kind: EdgeRouteKind::SolanaJsonRpc,
        upstream_url: format!("{}/rpc", server.uri()),
        path_prefix: String::new(),
        default_ttl_ms: 5_000,
        max_entry_bytes: 4 * 1024 * 1024,
        allow_direct_non_tls: true,
        method_rules: BTreeMap::new(),
    };
    let policy_doc = EdgePolicyDocument {
        schema_version: 1,
        policy_version: 7,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 3600,
        rollout_mode: "allowlist".into(),
        allow_direct_public_solana_reads: true,
        max_cache_fraction_pct: 20,
        max_entry_bytes: 4 * 1024 * 1024,
        origins: vec![solana_route.clone()],
        trust: Default::default(),
    };
    let signed_policy = SignedEdgePolicy::sign(policy_doc, "e2e-witness", &witness_key).unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/models/swarm"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "items": [], "next_cursor": null })),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/models/swarm/heartbeat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/edge/policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&signed_policy))
        .mount(&server)
        .await;

    let req1_body = br#"{"jsonrpc":"2.0","id":1,"method":"getBlock","params":[42]}"#;
    let SolanaRpcClassification::Cacheable { cache_key, .. } =
        classify_and_key_solana_rpc(&solana_route, req1_body)
    else {
        panic!("expected getBlock to be cacheable");
    };
    let rpc_resp_body = br#"{"jsonrpc":"2.0","id":1,"result":{"blockHeight":42,"parentSlot":41}}"#;
    let env = EdgeEnvelope::sign(
        "solana-rpc",
        &cache_key,
        200,
        42,
        now_ms,
        now_ms + 3_600_000,
        rpc_resp_body,
        "e2e-witness",
        &witness_key,
    );

    let env_pq = env
        .pq_signature
        .as_ref()
        .expect("EdgeEnvelope must emit ML-DSA-65");
    Mock::given(method("POST"))
        .and(path("/rpc"))
        .and(wiremock::matchers::header_exists(HDR_NODE_PUBKEY))
        .and(wiremock::matchers::header_exists(HDR_NODE_TS))
        .and(wiremock::matchers::header_exists(HDR_NODE_SIG))
        .and(wiremock::matchers::header_exists(HDR_NODE_PQ_PUBKEY))
        .and(wiremock::matchers::header_exists(HDR_NODE_PQ_SIG))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header(HDR_EDGE_ROUTE, env.route_id.as_str())
                .insert_header(HDR_EDGE_KEY, env.cache_key.as_str())
                .insert_header(HDR_EDGE_SLOT, env.slot.to_string())
                .insert_header(HDR_EDGE_ISSUED, env.issued_ms.to_string())
                .insert_header(HDR_EDGE_EXPIRES, env.expires_ms.to_string())
                .insert_header(HDR_EDGE_BODY_SHA256, env.body_sha256.as_str())
                .insert_header(HDR_EDGE_WITNESS, env.witness_id.as_str())
                .insert_header(HDR_EDGE_PUBKEY, env.public_key_hex.as_str())
                .insert_header(HDR_EDGE_SIG, env.signature_hex.as_str())
                .insert_header(HDR_EDGE_PQ_PUBKEY, env_pq.pubkey_hex.as_str())
                .insert_header(HDR_EDGE_PQ_SIG, env_pq.signature_hex.as_str())
                .set_body_raw(rpc_resp_body.to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let api = server.uri();

    // 1. Launch `pipe bt seed` WITHOUT --standalone: edge CDN plane must start automatically
    let mut daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pipe"))
            .current_dir(root.path())
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_CLI_STATE_DIR", root.path().join("pipe-secrets-state"))
            .env("PIPE_BT_DATA_DIR", &bt_data)
            .args([
                "--control-api-url",
                &api,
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
                "--witness-key",
                &witness_pk,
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
            "timed out waiting for bt seed + edge policy sync"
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

    let edge_port = live_status["edge"]["edge_port"].as_u64().unwrap() as u16;
    assert!(edge_port > 0);
    assert_eq!(live_status["edge"]["policy_version"], 7);
    assert_eq!(live_status["edge"]["routes_count"], 1);
    assert_eq!(
        live_status["workloads"]["enabled"], true,
        "WASM workload supervisor must be enabled automatically when connected to Lattice: {live_status}"
    );
    assert_eq!(live_status["workloads"]["active_count"], 0);
    let node_pubkey = live_status["node_pubkey"].as_str().unwrap().to_owned();
    assert!(!root.path().join("pipe-secrets-state").exists());

    // 2. Verify signed Tier-1 health challenge on /_pipe/edge/health
    pipe_pq::tls::install_default();
    let client = reqwest::Client::new();
    let health_resp = client
        .get(format!(
            "http://127.0.0.1:{edge_port}/_pipe/edge/health?nonce=cli-e2e-42"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 200);
    let health_json: Value = health_resp.json().await.unwrap();
    assert_eq!(health_json["node_pubkey"], node_pubkey);
    assert_eq!(health_json["edge_port"], edge_port);
    verify_health_challenge(
        &node_pubkey,
        "cli-e2e-42",
        edge_port,
        health_json["ts_unix"].as_i64().unwrap(),
        health_json["signature_hex"].as_str().unwrap(),
        chrono::Utc::now().timestamp(),
    )
    .expect("edge health challenge Ed25519 signature must verify");
    verify_health_challenge_pq(
        &node_pubkey,
        health_json["pq_pubkey_hex"].as_str().unwrap(),
        health_json["pq_signature_hex"].as_str().unwrap(),
        "cli-e2e-42",
        edge_port,
        health_json["ts_unix"].as_i64().unwrap(),
        chrono::Utc::now().timestamp(),
    )
    .expect("edge health challenge FIPS 204 ML-DSA-65 signature must verify");

    // 3. Solana RPC getBlock MISS -> HIT with JSON-RPC id rewrite & single upstream fill
    let r1 = client
        .post(format!("http://127.0.0.1:{edge_port}/edge/solana-rpc"))
        .header("content-type", "application/json")
        .body(req1_body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers().get("x-pipe-edge-cache").unwrap(), "MISS");
    let j1: Value = r1.json().await.unwrap();
    assert_eq!(j1["id"], 1);
    assert_eq!(j1["result"]["blockHeight"], 42);

    let r2 = client
        .post(format!("http://127.0.0.1:{edge_port}/edge/solana-rpc"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":"req-two","method":"getBlock","params":[42]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(r2.headers().get("x-pipe-edge-cache").unwrap(), "HIT");
    let j2: Value = r2.json().await.unwrap();
    assert_eq!(j2["id"], "req-two");
    assert_eq!(j2["result"]["blockHeight"], 42);

    // 4. Write method must ALWAYS bypass (422 x-pipe-edge-bypass: method)
    let r3 = client
        .post(format!("http://127.0.0.1:{edge_port}/edge/solana-rpc"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":3,"method":"sendTransaction","params":["AAAA"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 422);
    assert_eq!(r3.headers().get("x-pipe-edge-bypass").unwrap(), "method");

    // 5. Verify daemon heartbeat advertised edge_port to Lattice control plane
    let hb_wait = Instant::now();
    let mut saw_edge_hb = false;
    while hb_wait.elapsed() < Duration::from_secs(5) {
        if let Some(reqs) = server.received_requests().await {
            for r in reqs {
                if r.url.path() == "/v1/models/swarm/heartbeat" {
                    if let Ok(body) = serde_json::from_slice::<Value>(&r.body) {
                        if body["edge_port"] == edge_port
                            && body["node_pubkey"] == node_pubkey
                            && body["pq_signature"]["algorithm"] == "ML-DSA-65"
                        {
                            saw_edge_hb = true;
                            break;
                        }
                    }
                }
            }
        }
        if saw_edge_hb {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        saw_edge_hb,
        "expected SeederDaemon heartbeat to report edge_port={edge_port}"
    );

    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(daemon.0.wait().unwrap().success());

    // 6. Verify `--standalone` automatically disables the Pipe Edge CDN plane
    let mut standalone = ChildGuard(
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
    let st_start = Instant::now();
    let standalone_status = loop {
        assert!(st_start.elapsed() < Duration::from_secs(10));
        let out = pipe_bt(root.path(), &["bt", "status"]);
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            if v["result"]["running"] == true {
                break v["result"].clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        standalone_status["edge"].is_null(),
        "edge CDN plane must be disabled in --standalone mode: {standalone_status}"
    );
    assert!(
        standalone_status["workloads"].is_null(),
        "WASM workload supervisor must be disabled in --standalone mode: {standalone_status}"
    );
    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(standalone.0.wait().unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bt_proxy_cli_serves_jwks_verified_metadata_head_range_and_blocks_dns_rebinding() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root = tempfile::tempdir().unwrap();
    let bt_data = root.path().join("bt-data");
    let proxy_cache = root.path().join("hf-proxy-cache");
    let model_dir = root.path().join("src-proxy-model");
    fs::create_dir_all(&model_dir).unwrap();
    let weights: Vec<u8> = (0..64 * 1024).map(|i| ((i * 17 + 5) % 251) as u8).collect();
    let config_bytes = br#"{"model_type":"qwen2","hidden_size":1024}"#;
    fs::write(model_dir.join("config.json"), config_bytes).unwrap();
    fs::write(model_dir.join("model.gguf"), &weights).unwrap();

    // 1. Pack & witness-sign a real BEP-52 archive (Ed25519 + FIPS 204 ML-DSA-65)
    let witness_key = SigningKey::from_bytes(&[83u8; 32]);
    let witness_pk = hex::encode(witness_key.verifying_key().to_bytes());
    let witness_pq_seed = pipe_pq::mldsa::derive_mldsa_seed(
        pipe_pq::mldsa::BT_WITNESS_MLDSA_DOMAIN,
        &witness_key.to_bytes(),
    );
    let witness_pq_fp = pipe_pq::mldsa::mldsa65_pubkey_sha256(&witness_pq_seed).unwrap();
    let key_path = root.path().join("witness.key");
    fs::write(&key_path, hex::encode(witness_key.to_bytes())).unwrap();

    let torrent_path = root.path().join("hfproxy.pipe.torrent");
    let manifest_path = root.path().join("hfproxy.pipe.manifest.json");
    let packed = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pack",
            model_dir.to_str().unwrap(),
            "--name",
            "acme/hfproxy",
            "--out",
            torrent_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--sign-key",
            key_path.to_str().unwrap(),
            "--witness-id",
            "proxy-e2e-witness",
        ],
    ));
    let ih2 = packed["infohash_v2"].as_str().unwrap().to_owned();
    let ih1 = packed["infohash_v1"].as_str().unwrap().to_owned();
    let torrent_name = packed["torrent_name"].as_str().unwrap().to_owned();
    let total_bytes = packed["total_bytes"].as_u64().unwrap();
    let torrent_bytes = fs::read(&torrent_path).unwrap();
    let manifest_bytes = fs::read(&manifest_path).unwrap();
    let manifest_json: Value = serde_json::from_slice(&manifest_bytes).unwrap();

    // 2. Start a real `pipe bt seed --standalone` seeder and pin the archive
    let seed_dir = bt_data.join("data").join(&torrent_name);
    fs::create_dir_all(&seed_dir).unwrap();
    fs::copy(model_dir.join("config.json"), seed_dir.join("config.json")).unwrap();
    fs::copy(model_dir.join("model.gguf"), seed_dir.join("model.gguf")).unwrap();

    let mut seeder = ChildGuard(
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
    let seeder_status = loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "pipe bt seed did not come online"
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
    let seeder_peer = seeder_status["tcp_addr"].as_str().unwrap().to_owned();
    let _ = ok_result(pipe_bt(
        root.path(),
        &["bt", "pin", torrent_path.to_str().unwrap()],
    ));

    // 3. Mock Lattice swarm catalog + zero-ceremony JWKS endpoint (Ed25519 + ML-DSA-65 pin)
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models/swarm/witness-keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "witnesses": [{
                "witness_id": "proxy-e2e-witness",
                "public_key_hex": witness_pk,
                "pq_algorithm": "ML-DSA-65",
                "pq_pubkey_sha256": witness_pq_fp,
            }]
        })))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models/swarm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "items": [{
                "namespace": "acme",
                "name": "hfproxy",
                "tag": "latest",
                "revision": manifest_json["revision"],
                "torrent_name": torrent_name,
                "infohash_v2": ih2,
                "infohash_v1": ih1,
                "total_bytes": total_bytes,
                "priority_tier": 0,
                "active_seeders": 1,
                "formats": ["gguf"],
                "safety": manifest_json["safety"],
                "torrent_url": format!("/v1/models/swarm/{ih2}.torrent"),
                "manifest_url": format!("/v1/models/swarm/{ih2}.manifest.json"),
                "magnet_uri": format!("magnet:?xt=urn:btmh:1220{ih2}&xt=urn:btih:{ih1}"),
                "webseeds": [],
                "witnesses": manifest_json["witnesses"],
            }]
        })))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/models/swarm/{ih2}.manifest.json")))
        .respond_with(ResponseTemplate::new(200).set_body_raw(manifest_bytes, "application/json"))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/models/swarm/{ih2}.torrent")))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(torrent_bytes, "application/x-bittorrent"),
        )
        .mount(&api)
        .await;

    // 4. Spawn real `pipe bt proxy` process WITHOUT `--witness-key` (tests live JWKS PQ bootstrap)
    let proxy_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    let _proxy = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pipe"))
            .current_dir(root.path())
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_CLI_STATE_DIR", root.path().join("pipe-secrets-state"))
            .env("PIPE_BT_DATA_DIR", &bt_data)
            .args([
                "--control-api-url",
                &api.uri(),
                "bt",
                "proxy",
                "--addr",
                &proxy_addr,
                "--cache-dir",
                proxy_cache.to_str().unwrap(),
                "--no-webseed",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    pipe_pq::tls::install_default();
    let http = reqwest::Client::new();
    let pstart = Instant::now();
    loop {
        assert!(
            pstart.elapsed() < Duration::from_secs(10),
            "pipe bt proxy did not become healthy on {proxy_addr}"
        );
        if let Ok(resp) = http.get(format!("http://{proxy_addr}/health")).send().await {
            if resp.status() == 200 {
                let body: Value = resp.json().await.unwrap();
                assert_eq!(body["ok"], true);
                assert_eq!(body["proxy"], "pipe-bt-hf-endpoint");
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // 5. DNS-rebinding protection (untrusted Host header -> 403) & traversal protection (-> 400)
    {
        let mut s = tokio::net::TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: evil.attacker\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 403"),
            "DNS-rebinding Host header must return 403, got: {text}"
        );
    }
    {
        let mut s = tokio::net::TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(
            b"GET /acme/hfproxy/resolve/main/%2e%2e/secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "encoded traversal path must return 400, got: {text}"
        );
    }

    // 6. HF_ENDPOINT metadata & tree endpoints (JWKS Ed25519 + ML-DSA-65 verified)
    let meta: Value = http
        .get(format!("http://{proxy_addr}/api/models/acme/hfproxy"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["pipe_infohash_v2"], ih2);
    let siblings = meta["siblings"].as_array().unwrap();
    assert!(siblings.iter().any(|s| s["rfilename"] == "model.gguf"));
    assert!(siblings.iter().any(|s| s["rfilename"] == "config.json"));

    let tree: Value = http
        .get(format!(
            "http://{proxy_addr}/api/models/acme/hfproxy/tree/main"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tree.as_array().unwrap().len(), 2);

    // 7. HEAD answers directly from witness-verified manifest WITHOUT downloading weights
    let head_resp = http
        .head(format!(
            "http://{proxy_addr}/acme/hfproxy/resolve/main/model.gguf"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), 200);
    assert_eq!(
        head_resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("65536")
    );
    assert_eq!(
        head_resp
            .headers()
            .get("accept-ranges")
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert!(head_resp.headers().contains_key("etag"));
    assert!(head_resp.bytes().await.unwrap().is_empty());
    assert!(
        !proxy_cache
            .join(&ih2)
            .join(&torrent_name)
            .join("model.gguf")
            .exists(),
        "HEAD must not trigger weight download"
    );
    assert!(
        bt_data.join("trusted-witness-keys.json").is_file(),
        "zero-ceremony JWKS witness keys must be cached locally in data_dir"
    );

    // 8. Pull verified weights P2P from the live `pipe bt seed` process into infohash-scoped proxy cache dir
    let cached_model_dir = proxy_cache.join(&ih2).join(&torrent_name);
    let _ = ok_result(pipe_bt(
        root.path(),
        &[
            "bt",
            "pull",
            torrent_path.to_str().unwrap(),
            "--out",
            cached_model_dir.to_str().unwrap(),
            "--no-webseed",
            "--peer",
            &seeder_peer,
        ],
    ));

    // 9. Verify RFC 9110 Range (206), suffix Range (206), out-of-bounds Range (416), and full GET (200)
    let r_part = http
        .get(format!(
            "http://{proxy_addr}/acme/hfproxy/resolve/main/model.gguf"
        ))
        .header("Range", "bytes=0-1023")
        .send()
        .await
        .unwrap();
    assert_eq!(r_part.status(), 206);
    assert_eq!(
        r_part
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        Some("bytes 0-1023/65536")
    );
    assert_eq!(r_part.bytes().await.unwrap().as_ref(), &weights[0..1024]);

    let r_suffix = http
        .get(format!(
            "http://{proxy_addr}/acme/hfproxy/resolve/main/model.gguf"
        ))
        .header("Range", "bytes=-256")
        .send()
        .await
        .unwrap();
    assert_eq!(r_suffix.status(), 206);
    assert_eq!(
        r_suffix
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        Some("bytes 65280-65535/65536")
    );
    assert_eq!(
        r_suffix.bytes().await.unwrap().as_ref(),
        &weights[weights.len() - 256..]
    );

    let r_oob = http
        .get(format!(
            "http://{proxy_addr}/acme/hfproxy/resolve/main/model.gguf"
        ))
        .header("Range", "bytes=999999-1000000")
        .send()
        .await
        .unwrap();
    assert_eq!(r_oob.status(), 416);
    assert_eq!(
        r_oob
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        Some("bytes */65536")
    );

    let r_full = http
        .get(format!(
            "http://{proxy_addr}/acme/hfproxy/resolve/main/model.gguf"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_full.status(), 200);
    assert_eq!(r_full.bytes().await.unwrap().as_ref(), weights.as_slice());

    let _ = ok_result(pipe_bt(root.path(), &["bt", "stop"]));
    assert!(seeder.0.wait().unwrap().success());
}
