//! End-to-end CLI tests for isolated `pipe privacy` commands with real BN254 Groth16 proofs,
//! Phase-2 ceremony management, strict denomination policy, timing guard, and multi-hop diversity.

use ed25519_dalek::SigningKey;
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::{EdgeServerHandle, EdgeServerOptions};
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

fn run_privacy(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pipe"))
        .env("PIPE_DISABLE_KEYRING", "1")
        .env("PIPE_PRIVACY_DATA_DIR", dir)
        .env("PIPE_PRIVACY_PASSPHRASE", "cli-test-passphrase-99")
        .env("PIPE_CLI_CONFIG", dir.join("nonexistent-config.json"))
        .args(args)
        .output()
        .expect("spawn pipe binary")
}

async fn start_edge(dir: &Path, seed: u8) -> EdgeServerHandle {
    EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        cache_dir: dir.to_path_buf(),
        api_url: "http://127.0.0.1:9".to_string(),
        witness_keys: Vec::new(),
        node_key: Arc::new(SigningKey::from_bytes(&[seed; 32])),
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 64 * 1024 * 1024,
        disk_cache_override_bytes: Some(8 * 1024 * 1024),
        ram_cache_bytes: 2 * 1024 * 1024,
        initial_policy: None,
        allow_loopback_origins: true,
        tls_server_config: None,
        verbose: false,
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_cli_ceremony_real_groth16_and_anonymity_guards() {
    let wallet_dir = tempfile::tempdir().unwrap();
    let ceremony_dir = tempfile::tempdir().unwrap();
    let cdir = ceremony_dir.path().to_str().unwrap();

    // 0. Phase-2 ceremony init -> contribute -> verify
    let c_init = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "ceremony",
            "init",
            "--out-dir",
            cdir,
            "--contributor",
            "gen",
        ],
    );
    assert!(
        c_init.status.success(),
        "ceremony init stderr: {}",
        String::from_utf8_lossy(&c_init.stderr)
    );
    let c_contrib = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "ceremony",
            "contribute",
            "--dir",
            cdir,
            "--contributor",
            "alice",
        ],
    );
    assert!(
        c_contrib.status.success(),
        "ceremony contribute stderr: {}",
        String::from_utf8_lossy(&c_contrib.stderr)
    );
    let c_verify = run_privacy(
        wallet_dir.path(),
        &[
            "--output", "json", "privacy", "ceremony", "verify", "--dir", cdir,
        ],
    );
    assert!(
        c_verify.status.success(),
        "ceremony verify stderr: {}",
        String::from_utf8_lossy(&c_verify.stderr)
    );
    let c_vjson: Value = serde_json::from_slice(&c_verify.stdout).unwrap();
    assert_eq!(c_vjson["result"]["verified"], true);
    assert_eq!(c_vjson["result"]["contributions"], 2);

    // A signed contribution is listed with the key people can compare.
    let ceremony = |args: &[&str]| {
        let out = run_privacy(
            wallet_dir.path(),
            &[&["--output", "json", "privacy", "ceremony"], args].concat(),
        );
        let result: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        (out.status.success(), result, out)
    };
    let key_dir = tempfile::tempdir().unwrap();
    let key = key_dir.path().join("key");
    let key = key.to_str().unwrap();
    let bob = ["contribute", "--dir", cdir, "--contributor", "bob"];
    let (ok, first, out) = ceremony(&[&bob[..], &["--signing-key-file", key]].concat());
    assert!(ok, "{}", String::from_utf8_lossy(&out.stderr));
    let secret = std::fs::read_to_string(key).unwrap();
    assert_eq!(hex::decode(secret.trim()).unwrap().len(), 64);
    let (ok, second, _) = ceremony(&[&bob[..], &["--signing-key-file", key]].concat());
    assert!(ok);
    let public = |v: &Value, i: usize| v["result"]["contributors"][i].clone();
    assert_eq!(public(&first, 1)["ed25519_pubkey"], Value::Null, "alice");
    assert_eq!(public(&first, 2)["name"], "bob");
    let bobs = public(&first, 2)["ed25519_pubkey"].clone();
    assert_eq!(bobs.as_str().unwrap().len(), 64);
    assert_eq!(
        public(&second, 3)["ed25519_pubkey"],
        bobs,
        "the key is kept"
    );

    // For production, everybody compares the key with the public file it should come from. Nobody
    // contributes to one that does not.
    let ptau = key_dir.path().join("ptau");
    pipe_privacy_ring::ceremony::init_phase1_ptau(2, &mut rand::rngs::OsRng, "p1", None)
        .unwrap()
        .0
        .save_to_file(&ptau)
        .unwrap();
    let ptau = ["--ptau-file", ptau.to_str().unwrap()];
    let verify = ["verify", "--dir", cdir, "--require-production"];
    let (ok, _, out) = ceremony(&verify);
    assert!(!ok && String::from_utf8_lossy(&out.stderr).contains("--ptau-file"));
    let before = std::fs::read(ceremony_dir.path().join("ceremony_transcript.json")).unwrap();
    for args in [&verify[..], &bob[..]] {
        let (ok, result, _) = ceremony(&[args, &ptau[..]].concat());
        assert!(!ok);
        assert!(result.to_string().contains("another Phase-1"), "{result}");
    }
    let after = std::fs::read(ceremony_dir.path().join("ceremony_transcript.json")).unwrap();
    assert_eq!(after, before);

    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let d3 = tempfile::tempdir().unwrap();
    let hop1 = start_edge(d1.path(), 0x31).await;
    let hop2 = start_edge(d2.path(), 0x32).await;
    let hop3 = start_edge(d3.path(), 0x33).await;
    let u1 = format!("http://{}", hop1.local_addr());
    let u2 = format!("http://{}", hop2.local_addr());
    let u3 = format!("http://{}", hop3.local_addr());

    // 1. init (isolated PIPEENC2 wallet).
    let init_out = run_privacy(wallet_dir.path(), &["--output", "json", "privacy", "init"]);
    assert!(
        init_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let addr = init_json["result"]["shielded_address"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(addr.starts_with("ppriv2"));
    assert!(init_json["result"]["shielded_address_v1"]
        .as_str()
        .unwrap()
        .starts_with("ppriv1"));
    assert!(!String::from_utf8_lossy(&init_out.stdout).contains("master_seed"));
    assert!(!String::from_utf8_lossy(&init_out.stderr).contains("master_seed"));
    let wallet_bytes = std::fs::read(wallet_dir.path().join("wallet.enc")).unwrap();
    assert_eq!(&wallet_bytes[..8], b"PIPEENC2");
    assert_eq!(wallet_bytes[8], 2);

    // 1a. The seed can be backed up, once per file, and brings back the same wallet.
    let backup = ceremony_dir.path().join("seed-backup");
    let backup = backup.to_str().unwrap();
    let export = ["privacy", "export-seed", "--out", backup];
    let out = run_privacy(wallet_dir.path(), &export);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{err}");
    let seed = std::fs::read_to_string(backup).unwrap();
    assert_eq!(hex::decode(seed.trim()).unwrap().len(), 32);
    assert!(!err.contains(seed.trim()));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(seed.trim()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(backup).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!run_privacy(wallet_dir.path(), &export).status.success());
    assert_eq!(std::fs::read_to_string(backup).unwrap(), seed);
    let restored_dir = tempfile::tempdir().unwrap();
    let args = ["--output", "json", "privacy", "restore", "--edge-url", &u3];
    let out = run_privacy(
        restored_dir.path(),
        &[&args[..], &["--seed-file", backup]].concat(),
    );
    let restored: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(restored["result"]["shielded_address"], addr);

    // 2. shield 256 (power of two) directly to hop3 with real BN254 Groth16 proof.
    let shield_out = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "shield",
            "--amount",
            "256",
            "--edge-url",
            &u3,
            "--submit",
        ],
    );
    assert!(
        shield_out.status.success(),
        "shield stderr: {}",
        String::from_utf8_lossy(&shield_out.stderr)
    );

    // 3. sync via fixed-size note buckets from hop3.
    let sync_out = run_privacy(
        wallet_dir.path(),
        &["--output", "json", "privacy", "sync", "--edge-url", &u3],
    );
    assert!(
        sync_out.status.success(),
        "sync stderr: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&sync_out.stdout).unwrap();
    assert_eq!(sync_json["result"]["discovered_notes"], 1);
    assert_eq!(sync_json["result"]["bucket_digests_verified"], true);
    assert_eq!(sync_json["result"]["nullifier_buckets_verified"], true);
    assert_eq!(sync_json["result"]["hybrid_witness_verified"], true);
    assert_eq!(sync_json["result"]["local_merkle_leaves"], 4);

    // 3a. An edge this wallet has never used is refused while nothing vouches for its tree.
    let stranger = run_privacy(
        wallet_dir.path(),
        &["--output", "json", "privacy", "sync", "--edge-url", &u2],
    );
    assert!(!stranger.status.success());
    let stranger = String::from_utf8_lossy(&stranger.stdout).into_owned();
    assert!(
        stranger.contains("has never used") && stranger.contains("--l1-rpc-url"),
        "{stranger}"
    );

    // 3b. Watch-only IVK export/import: syncs and sees balance, refuses send.
    let ivk_out = run_privacy(
        wallet_dir.path(),
        &["--output", "json", "privacy", "export-ivk"],
    );
    assert!(
        ivk_out.status.success(),
        "export-ivk stderr: {}",
        String::from_utf8_lossy(&ivk_out.stderr)
    );
    let ivk_json: Value = serde_json::from_slice(&ivk_out.stdout).unwrap();
    let ivk_str = ivk_json["result"]["ivk"].as_str().unwrap();
    assert!(ivk_str.starts_with("pivk1"));
    let div_addrs = ivk_json["result"]["diversified_addresses"]
        .as_array()
        .unwrap();
    assert_eq!(div_addrs.len(), 8);
    let mut div_owners = std::collections::BTreeSet::new();
    for da in div_addrs {
        let s = da.as_str().unwrap();
        let raw = bs58::decode(s.strip_prefix("ppriv2").unwrap())
            .into_vec()
            .unwrap();
        assert!(div_owners.insert(raw[0..32].to_vec()));
    }
    assert_eq!(div_owners.len(), 8);
    let watch_dir = tempfile::tempdir().unwrap();
    let imp_out = run_privacy(
        watch_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "import-ivk",
            "--ivk",
            ivk_str,
        ],
    );
    assert!(
        imp_out.status.success(),
        "import-ivk stderr: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    let w_sync = run_privacy(
        watch_dir.path(),
        &["--output", "json", "privacy", "sync", "--edge-url", &u3],
    );
    assert!(w_sync.status.success());
    let w_sync_json: Value = serde_json::from_slice(&w_sync.stdout).unwrap();
    assert_eq!(w_sync_json["result"]["discovered_notes"], 1);
    let w_bal = run_privacy(
        watch_dir.path(),
        &["--output", "json", "privacy", "balance"],
    );
    assert!(w_bal.status.success());
    let w_bal_json: Value = serde_json::from_slice(&w_bal.stdout).unwrap();
    assert_eq!(w_bal_json["result"]["total_atoms"], 256);
    let w_send = run_privacy(
        watch_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "send",
            "--to",
            &addr,
            "--amount",
            "10",
            "--hops",
            "2",
            "--hop-url",
            &u2,
            "--hop-url",
            &u3,
            "--edge-url",
            &u3,
            "--allow-local-mix",
            "--force-immediate-spend",
        ],
    );
    assert!(!w_send.status.success());

    // 4. balance in JSONL mode.
    let bal_out = run_privacy(
        wallet_dir.path(),
        &["--output", "jsonl", "privacy", "balance"],
    );
    assert!(bal_out.status.success());
    let bal_line = String::from_utf8(bal_out.stdout).unwrap();
    assert_eq!(bal_line.lines().count(), 1);
    let bal_json: Value = serde_json::from_str(bal_line.trim()).unwrap();
    assert_eq!(bal_json["result"]["total_atoms"], 256);

    // 5a. Timing-correlation guard MUST block immediate spend by default.
    let blocked_send = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "send",
            "--to",
            &addr,
            "--amount",
            "100",
            "--hops",
            "3",
            "--hop-url",
            &u1,
            "--hop-url",
            &u2,
            "--hop-url",
            &u3,
            "--edge-url",
            &u3,
            "--allow-local-mix",
            "--submit",
        ],
    );
    assert!(!blocked_send.status.success());
    let blocked_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&blocked_send.stdout),
        String::from_utf8_lossy(&blocked_send.stderr)
    );
    assert!(
        blocked_combined.contains("timing-correlation guard"),
        "unexpected blocked_send output: {blocked_combined}"
    );

    // 5b. With --force-immediate-spend --allow-local-mix, 3-hop send succeeds.
    let send_out = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "send",
            "--to",
            &addr,
            "--amount",
            "100",
            "--hops",
            "3",
            "--hop-url",
            &u1,
            "--hop-url",
            &u2,
            "--hop-url",
            &u3,
            "--edge-url",
            &u3,
            "--force-immediate-spend",
            "--allow-local-mix",
            "--submit",
        ],
    );
    assert!(
        send_out.status.success(),
        "send stderr: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    // The wallet had to ask the last hop for its keys just before paying, and says so.
    let asked_the_last_hop = |out: &std::process::Output| {
        String::from_utf8_lossy(&out.stderr).contains("sees this computer's address")
    };
    assert!(asked_the_last_hop(&send_out));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while hop1.privacy_ring_state().unwrap().forwarded_packets_count() < 1
        || hop2.privacy_ring_state().unwrap().forwarded_packets_count() < 1
        || hop3.privacy_ring_state().unwrap().exit_envelopes_count() < 2
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async 3-hop CLI send"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        hop1.privacy_ring_state().unwrap().forwarded_packets_count(),
        1
    );
    assert_eq!(
        hop2.privacy_ring_state().unwrap().forwarded_packets_count(),
        1
    );
    assert_eq!(hop3.privacy_ring_state().unwrap().exit_envelopes_count(), 2);

    // 6a. Non-power-of-two unshield (50) MUST be rejected by default denomination policy.
    let bad_unshield = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "unshield",
            "--to",
            "So11111111111111111111111111111111111111112",
            "--amount",
            "50",
            "--hops",
            "2",
            "--hop-url",
            &u2,
            "--hop-url",
            &u3,
            "--edge-url",
            &u3,
            "--force-immediate-spend",
            "--allow-local-mix",
            "--submit",
        ],
    );
    assert!(!bad_unshield.status.success());
    let bad_unshield_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_unshield.stdout),
        String::from_utf8_lossy(&bad_unshield.stderr)
    );
    assert!(
        bad_unshield_combined.contains("denomination policy"),
        "unexpected bad_unshield output: {bad_unshield_combined}"
    );

    // 6b. Sync again and unshield 64 (power of two) via 2 live mix hops.
    let sync2 = run_privacy(
        wallet_dir.path(),
        &["--output", "json", "privacy", "sync", "--edge-url", &u3],
    );
    assert!(sync2.status.success());
    let unshield_out = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "unshield",
            "--to",
            "So11111111111111111111111111111111111111112",
            "--amount",
            "64",
            "--hops",
            "2",
            "--hop-url",
            &u2,
            "--hop-url",
            &u3,
            "--edge-url",
            &u3,
            "--force-immediate-spend",
            "--allow-local-mix",
            "--submit",
        ],
    );
    assert!(
        unshield_out.status.success(),
        "unshield stderr: {}",
        String::from_utf8_lossy(&unshield_out.stderr)
    );
    // The sync before said that the payment landed, under the name that `send` had given it.
    let result = |out: &std::process::Output| -> Value {
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["result"].clone()
    };
    let settled = &result(&sync2)["settled_spends"][0];
    assert_eq!(settled["payment_id"], result(&send_out)["payment_id"]);
    assert_eq!(settled["payment_id"].as_str().unwrap().len(), 64);
    assert_eq!(settled["landed"], true);
    assert_ne!(result(&unshield_out)["payment_id"], settled["payment_id"]);
    // This time it knows them from the sync before.
    assert!(!asked_the_last_hop(&unshield_out));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while hop3.privacy_ring_state().unwrap().exit_envelopes_count() < 3 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async CLI unshield"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(hop3.privacy_ring_state().unwrap().exit_envelopes_count(), 3);

    // 6c. Multi-operator --witness-quorum-file check fails closed when quorum is unreachable.
    let quorum_path = wallet_dir.path().join("quorum.json");
    let h3_cap = hop3.privacy_ring_state().unwrap().capability();
    let h2_cap = hop2.privacy_ring_state().unwrap().capability();
    std::fs::write(
        &quorum_path,
        serde_json::to_vec(&serde_json::json!({
            "threshold": 2,
            "members": [
                {
                    "id": "hop3",
                    "edge_url": u3,
                    "ed25519_pk_hex": h3_cap.witness_ed25519_pubkey_hex,
                    "mldsa65_pk_hex": h3_cap.witness_mldsa65_pubkey_hex,
                },
                {
                    "id": "hop2",
                    "edge_url": u2,
                    "ed25519_pk_hex": h2_cap.witness_ed25519_pubkey_hex,
                    "mldsa65_pk_hex": h2_cap.witness_mldsa65_pubkey_hex,
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let q_fail = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "sync",
            "--edge-url",
            &u3,
            "--witness-quorum-file",
            quorum_path.to_str().unwrap(),
        ],
    );
    assert!(!q_fail.status.success());
    let q_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&q_fail.stdout),
        String::from_utf8_lossy(&q_fail.stderr)
    );
    assert!(
        q_combined.contains("witness quorum not reached"),
        "expected quorum rejection, got: {q_combined}"
    );

    // 7. Restore Link-or-Wait guard: freshly restored wallet blocks spending until wait_slots pass.
    let restored_dir = tempfile::tempdir().unwrap();
    let restore_out = run_privacy(
        restored_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "restore",
            "--seed-hex",
            &"42".repeat(32),
            "--edge-url",
            &u3,
            "--wait-slots",
            "150",
        ],
    );
    assert!(
        restore_out.status.success(),
        "restore stderr: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let rjson: Value = serde_json::from_slice(&restore_out.stdout).unwrap();
    assert_eq!(rjson["result"]["wait_slots"], 150);
    let blocked_restore_send = run_privacy(
        restored_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "send",
            "--to",
            &addr,
            "--amount",
            "10",
            "--hops",
            "2",
            "--hop-url",
            &u2,
            "--hop-url",
            &u3,
            "--edge-url",
            &u3,
            "--allow-local-mix",
            "--force-immediate-spend",
        ],
    );
    assert!(!blocked_restore_send.status.success());
    let brs_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&blocked_restore_send.stdout),
        String::from_utf8_lossy(&blocked_restore_send.stderr)
    );
    assert!(
        brs_combined.contains("Link-or-Wait"),
        "expected Link-or-Wait guard message, got: {brs_combined}"
    );

    hop1.shutdown();
    hop2.shutdown();
    hop3.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_cli_admin_dry_run_and_direct_l1_shield() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let wallet_dir = tempfile::tempdir().unwrap();

    // 1. `pipe privacy admin init-ring --dry-run` builds 7 valid <= 1232 B Solana txs.
    let init_ring = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "admin",
            "init-ring",
            "--dry-run",
        ],
    );
    assert!(
        init_ring.status.success(),
        "admin init-ring stderr: {}",
        String::from_utf8_lossy(&init_ring.stderr)
    );
    let ir_json: Value = serde_json::from_slice(&init_ring.stdout).unwrap();
    assert_eq!(ir_json["result"]["tx_count"], 7);
    assert_eq!(ir_json["result"]["submitted"], false);
    for sz in ir_json["result"]["tx_sizes"].as_array().unwrap() {
        assert!(sz.as_u64().unwrap() <= 1_232);
    }

    // The devnet key's seed is public: mainnet setup must refuse it, also when given as a file.
    let vk_dir = tempfile::tempdir().unwrap();
    pipe_privacy_ring::ceremony::devnet_ceremony_bundle()
        .save_to_dir(vk_dir.path())
        .unwrap();
    let vk_file = vk_dir.path().join("vk.json");
    for (network, accepted) in [("devnet", true), ("mainnet", false)] {
        let out = run_privacy(
            wallet_dir.path(),
            &[
                "privacy",
                "admin",
                "init-ring",
                "--dry-run",
                "--network",
                network,
                "--vk-file",
                vk_file.to_str().unwrap(),
            ],
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), accepted, "{network}: {err}");
        assert!(accepted || err.contains("forbidden on mainnet"), "{err}");
    }

    // 2. `pipe privacy admin init-vault --dry-run` builds 1 valid <= 1232 B InitializeVault tx.
    let init_vault = run_privacy(
        wallet_dir.path(),
        &[
            "--output",
            "json",
            "privacy",
            "admin",
            "init-vault",
            "--mint",
            "So11111111111111111111111111111111111111112",
            "--max-deposit",
            "1000",
            "--max-total",
            "5000",
            "--dry-run",
        ],
    );
    assert!(
        init_vault.status.success(),
        "admin init-vault stderr: {}",
        String::from_utf8_lossy(&init_vault.stderr)
    );
    let iv_json: Value = serde_json::from_slice(&init_vault.stdout).unwrap();
    assert_eq!(iv_json["result"]["submitted"], false);
    assert!(iv_json["result"]["tx_size"].as_u64().unwrap() <= 1_232);

    // 3. Non-custodial direct L1 shield signs with depositor --payer-keypair and posts to mock RPC.
    let init_w = run_privacy(wallet_dir.path(), &["--output", "json", "privacy", "init"]);
    assert!(init_w.status.success());

    let payer_path = wallet_dir.path().join("payer.json");
    let payer_kp = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut payer_bytes = Vec::with_capacity(64);
    payer_bytes.extend_from_slice(&payer_kp.to_bytes());
    payer_bytes.extend_from_slice(&payer_kp.verifying_key().to_bytes());
    std::fs::write(&payer_path, serde_json::to_vec(&payer_bytes).unwrap()).unwrap();

    let sent_txs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sent_clone = Arc::clone(&sent_txs);
    // The CLI must read the live root from L1; serve the root buffer of an empty ring.
    let mut root_buffer = vec![0u8; pipe_privacy_ring::state::MerkleRootRingBuffer::SERIALIZED_LEN];
    pipe_privacy_ring::state::MerkleRootRingBuffer::init_in_slice(
        &mut root_buffer,
        pipe_privacy_ring::utxo::ZERO_HASHES[pipe_privacy_ring::utxo::MERKLE_DEPTH].to_be_bytes(),
    )
    .unwrap();
    let root_buffer_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &root_buffer);
    let refuse_send = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let refuse_clone = Arc::clone(&refuse_send);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let sc = Arc::clone(&sent_clone);
            let refuse = refuse_clone.load(std::sync::atomic::Ordering::SeqCst);
            let root_b64 = root_buffer_b64.clone();
            tokio::spawn(async move {
                // Read the whole request: headers, then `content-length` bytes of body.
                let mut buf = Vec::new();
                let mut chunk = vec![0u8; 65536];
                loop {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&buf);
                let body_part = req_str.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let v: Value = serde_json::from_str(body_part).unwrap_or(Value::Null);
                let method = v["method"].as_str().unwrap_or("");
                let result = match method {
                    "getSlot" => serde_json::json!(100),
                    "getAccountInfo" => serde_json::json!({ "value": {
                        "data": [root_b64, "base64"],
                        "lamports": 1_000_000,
                        "owner": bs58::encode([0x50u8; 32]).into_string(),
                        "executable": false
                    } }),
                    "getLatestBlockhash" => serde_json::json!({
                        "value": { "blockhash": bs58::encode([0x33u8; 32]).into_string() }
                    }),
                    "getSignatureStatuses" => serde_json::json!({ "value": [
                        { "slot": 100, "confirmationStatus": "confirmed", "err": null }
                    ] }),
                    "sendTransaction" => {
                        let b64 = v["params"][0].as_str().unwrap_or("").to_string();
                        sc.lock().unwrap().push(b64);
                        serde_json::json!("mockDirectShieldSig111")
                    }
                    _ => Value::Null,
                };
                let resp_body = if refuse && method == "sendTransaction" {
                    serde_json::json!({ "jsonrpc": "2.0", "id": 1, "error": {
                        "code": -32002,
                        "message": "Transaction simulation failed: insufficient funds",
                        "data": { "err": { "InstructionError": [2, { "Custom": 1 }] } }
                    } })
                    .to_string()
                } else {
                    serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let rpc_url = format!("http://{rpc_addr}");
    let shield_args = [
        "--output",
        "json",
        "privacy",
        "shield",
        "--amount",
        "64",
        "--mint",
        "So11111111111111111111111111111111111111112",
        "--l1-rpc-url",
        &rpc_url,
        "--payer-keypair",
        payer_path.to_str().unwrap(),
    ];
    let balance = |dir: &Path| -> Value {
        let out = run_privacy(dir, &["--output", "json", "privacy", "balance"]);
        assert!(
            out.status.success(),
            "balance stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let shield_out = run_privacy(wallet_dir.path(), &shield_args);
    assert!(
        shield_out.status.success(),
        "direct L1 shield stderr: {}",
        String::from_utf8_lossy(&shield_out.stderr)
    );
    let s_json: Value = serde_json::from_slice(&shield_out.stdout).unwrap();
    assert_eq!(s_json["result"]["direct_l1"], true);
    assert_eq!(s_json["result"]["submitted"], true);
    assert_eq!(s_json["result"]["l1_signature"], "mockDirectShieldSig111");
    assert_eq!(s_json["result"]["notes_published"], true);
    // The deposit's opening is in the wallet before anything is broadcast, so the note can be
    // found again even if its ciphertext never gets published.
    assert!(s_json["result"]["pending_outputs"].as_u64().unwrap() >= 1);
    assert_eq!(
        balance(wallet_dir.path())["result"]["pending_output_atoms"],
        64
    );
    let captured = sent_txs.lock().unwrap().clone();
    assert_eq!(
        captured.len(),
        1 + 6,
        "the deposit, then its encrypted notes"
    );
    let raw_tx =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &captured[0]).unwrap();
    assert!(raw_tx.len() <= 1_232);
    let decoded = pipe_privacy_ring::solana_l1::decode_legacy_solana_tx(&raw_tx).unwrap();
    assert_eq!(decoded.account_keys[0], payer_kp.verifying_key().to_bytes());
    assert_eq!(
        decoded.instructions[2].data[0],
        pipe_privacy_ring::solana_l1::IX_TAG_TRANSACT_VAULT
    );

    // A refused broadcast fails the command but still leaves the outputs recorded: if the
    // node had in fact forwarded the transaction, the deposit is not lost.
    refuse_send.store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = run_privacy(wallet_dir.path(), &shield_args);
    assert!(
        !refused.status.success(),
        "refused send must fail the command"
    );
    assert_eq!(
        balance(wallet_dir.path())["result"]["pending_output_atoms"],
        128
    );

    server.abort();
}
