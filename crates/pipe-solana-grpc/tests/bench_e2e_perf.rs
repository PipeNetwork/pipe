//! Real end-to-end Solana gRPC Edge Streaming throughput, fan-out, and tail-latency benchmark
//! (`Origin -> pipe-edge PQ TLS 1.3 mTLS + zstd -> pipe-solana-grpc SDK`).
//!
//! Run in release mode with:
//! `cargo test --release --locked -p pipe-solana-grpc --test bench_e2e_perf -- --ignored --nocapture`

use bytes::{Bytes, BytesMut};
use ed25519_dalek::{Signer, SigningKey};
use http::{Request, Response, StatusCode};
use http_body_util::StreamBody;
use hyper::body::Frame;
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::policy::{EdgeOriginRoute, EdgePolicyDocument, EdgeRouteKind, SignedEdgePolicy};
use pipe_edge::stream_router::{
    encode_stream_server_message, CompiledGeyserFilter, ParsedGeyserMeta, SignedFrameMsg,
    StreamServerMessage, StreamSessionGrant as EdgeGrant, PAYLOAD_KIND_GEYSER_UPDATE,
    PAYLOAD_KIND_SHRED,
};
use pipe_edge::{build_auto_node_pq_tls_server_config, EdgeServerHandle, EdgeServerOptions};
use pipe_pq::mldsa::{derive_mldsa_seed, PqDetachedSignature, EDGE_POLICY_MLDSA_DOMAIN};
use pipe_solana_grpc::{
    proto::encode_grpc_frame_maybe_zstd,
    session::{
        EdgeNodeCandidate, PqDetachedSignatureDto, SessionEnrollmentResponse, StreamSessionGrant,
    },
    stream_frame_signing_bytes, EphemeralClientIdentity, GeyserFilter, PipeSolanaStreamClient,
    PipeSolanaStreamConfig, StreamEvent, SubscribeRequest,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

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
    SignedEdgePolicy::sign(doc, "w-bench", witness_key).unwrap()
}

fn mint_grant(
    witness_key: &SigningKey,
    session_id: &str,
    client_pubkey: &str,
    node_pk: &str,
) -> StreamSessionGrant {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let expires_at_ms = now_ms + 30 * 60 * 1000;
    let allowed_feeds = vec![
        "shredstream".into(),
        "trader_signals".into(),
        "geyser_shared".into(),
        "geyser_filtered".into(),
    ];
    let eg = EdgeGrant {
        v: 1,
        session_id: session_id.into(),
        client_pubkey: client_pubkey.into(),
        allowed_nodes: vec![node_pk.into()],
        allowed_feeds: allowed_feeds.clone(),
        max_streams: 64,
        max_bytes: 10 * 1024 * 1024 * 1024,
        dual_stream: false,
        issued_at_ms: now_ms,
        expires_at_ms,
        program_id: None,
        program_sha256: None,
        program_max_cu: None,
        program_max_map_bytes: None,
        program_config_b64: None,
        program_owner_scope: None,
        witness_id: "w-bench".into(),
        public_key_hex: hex::encode(witness_key.verifying_key().to_bytes()),
        signature_hex: String::new(),
        pq_signature: None,
    };
    let msg = eg.canonical_signing_message();
    let sig_hex = hex::encode(witness_key.sign(msg.as_bytes()).to_bytes());
    let pq_seed = derive_mldsa_seed(EDGE_POLICY_MLDSA_DOMAIN, &witness_key.to_bytes());
    let pq = PqDetachedSignature::sign_mldsa65(&pq_seed, msg.as_bytes()).unwrap();
    StreamSessionGrant {
        v: 1,
        session_id: session_id.into(),
        client_pubkey: client_pubkey.into(),
        allowed_nodes: vec![node_pk.into()],
        allowed_feeds,
        max_streams: 64,
        max_bytes: 10 * 1024 * 1024 * 1024,
        dual_stream: false,
        issued_at_ms: now_ms,
        expires_at_ms,
        program_id: None,
        program_sha256: None,
        program_max_cu: None,
        program_max_map_bytes: None,
        program_config_b64: None,
        program_owner_scope: None,
        witness_id: "w-bench".into(),
        public_key_hex: hex::encode(witness_key.verifying_key().to_bytes()),
        signature_hex: sig_hex,
        pq_signature: Some(PqDetachedSignatureDto {
            algorithm: pq.algorithm,
            pubkey_hex: pq.pubkey_hex,
            signature_hex: pq.signature_hex,
        }),
    }
}

fn build_realistic_shred_payload(seed: u64) -> Vec<u8> {
    // 1,228-byte Solana Shred: 64B high-entropy signature + 24B header + semi-compressible tx body.
    let mut out = vec![0u8; 1228];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for (i, b) in out.iter_mut().enumerate() {
        if i < 160 || i % 3 == 0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xff) as u8;
        } else {
            *b = ((i as u64).wrapping_add(seed) & 0x3f) as u8;
        }
    }
    out
}

fn build_yellowstone_tx_payload(target_acct: [u8; 32], extra_seed: u8) -> Vec<u8> {
    fn push_varint(b: &mut Vec<u8>, mut v: u64) {
        loop {
            let c = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                b.push(c);
                break;
            }
            b.push(c | 0x80);
        }
    }
    fn push_ld(b: &mut Vec<u8>, field: u32, data: &[u8]) {
        push_varint(b, ((field as u64) << 3) | 2);
        push_varint(b, data.len() as u64);
        b.extend_from_slice(data);
    }

    let mut msg = Vec::with_capacity(1100);
    for i in 0u8..15 {
        let key = [i.wrapping_add(extra_seed); 32];
        push_ld(&mut msg, 2, &key);
    }
    push_ld(&mut msg, 2, &target_acct);
    let pad = vec![0x5a; 500];
    push_ld(&mut msg, 4, &pad);

    let mut tx = Vec::new();
    push_ld(&mut tx, 2, &msg);
    let mut info = Vec::new();
    push_ld(&mut info, 3, &tx);
    let mut upd_tx = Vec::new();
    push_ld(&mut upd_tx, 1, &info);
    let mut upd = Vec::new();
    push_ld(&mut upd, 4, &upd_tx);
    upd
}

async fn spawn_blast_origin(
    frames: Arc<Vec<Bytes>>,
    start_gate: watch::Receiver<bool>,
    coalesce_bytes: usize,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let fr = Arc::clone(&frames);
            let gate = start_gate.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let fr = Arc::clone(&fr);
                    let mut gate = gate.clone();
                    async move {
                        let (tx, rx) = mpsc::channel::<
                            std::result::Result<Frame<Bytes>, std::convert::Infallible>,
                        >(512);
                        tokio::spawn(async move {
                            let _ = gate.wait_for(|&go| go).await;
                            let mut batch = BytesMut::with_capacity(coalesce_bytes.max(4096));
                            for f in fr.iter() {
                                batch.extend_from_slice(f);
                                if batch.len() >= coalesce_bytes
                                    && tx
                                        .send(Ok(Frame::data(batch.split().freeze())))
                                        .await
                                        .is_err()
                                {
                                    return;
                                }
                            }
                            if !batch.is_empty()
                                && tx
                                    .send(Ok(Frame::data(batch.split().freeze())))
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                        });
                        let body = StreamBody::new(futures_util::stream::unfold(
                            rx,
                            |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                        ));
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .header("grpc-encoding", "zstd")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .initial_stream_window_size(4 * 1024 * 1024)
                    .initial_connection_window_size(16 * 1024 * 1024)
                    .max_frame_size(64 * 1024)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, task)
}

async fn spawn_paced_latency_origin(
    frames: Arc<Vec<Bytes>>,
    start_gate: watch::Receiver<bool>,
    send_times: Arc<Mutex<Vec<Option<Instant>>>>,
    pace_interval: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let fr = Arc::clone(&frames);
            let gate = start_gate.clone();
            let times = Arc::clone(&send_times);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let fr = Arc::clone(&fr);
                    let mut gate = gate.clone();
                    let times = Arc::clone(&times);
                    async move {
                        let (tx, rx) = mpsc::channel::<
                            std::result::Result<Frame<Bytes>, std::convert::Infallible>,
                        >(512);
                        tokio::spawn(async move {
                            let _ = gate.wait_for(|&go| go).await;
                            let mut ticker = tokio::time::interval(pace_interval);
                            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            for (idx, f) in fr.iter().enumerate() {
                                ticker.tick().await;
                                {
                                    let mut guard = times.lock().unwrap();
                                    if idx < guard.len() {
                                        guard[idx] = Some(Instant::now());
                                    }
                                }
                                if tx.send(Ok(Frame::data(f.clone()))).await.is_err() {
                                    return;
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
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .header("grpc-encoding", "zstd")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .initial_stream_window_size(4 * 1024 * 1024)
                    .initial_connection_window_size(16 * 1024 * 1024)
                    .max_frame_size(64 * 1024)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "performance benchmark; run with --release -- --ignored --nocapture"]
async fn bench_e2e_solana_edge_streaming_throughput_and_fanout() {
    let witness_key = SigningKey::from_bytes(&[0x91; 32]);
    let origin_key = SigningKey::from_bytes(&[0x92; 32]);
    let origin_pk = hex::encode(origin_key.verifying_key().to_bytes());
    let node_key = SigningKey::from_bytes(&[0x93; 32]);
    let node_pk = hex::encode(node_key.verifying_key().to_bytes());

    // Micro-benchmark 0: CompiledGeyserFilter matching 500 watched accounts across 10,000 tx updates!
    let hot_acct = [0xEEu8; 32];
    let cold_acct = [0x11u8; 32];
    let hot_b58 = bs58::encode(hot_acct).into_string();
    let payload_hot = build_yellowstone_tx_payload(hot_acct, 1);
    let payload_cold = build_yellowstone_tx_payload(cold_acct, 2);
    let mut accounts_500 = Vec::with_capacity(500);
    for k in 0u16..499 {
        let mut pk = [0x33u8; 32];
        pk[0] = (k & 0xff) as u8;
        pk[1] = (k >> 8) as u8;
        accounts_500.push(bs58::encode(pk).into_string());
    }
    accounts_500.push(hot_b58);
    let compiled = CompiledGeyserFilter::compile(&pipe_edge::stream_router::GeyserFilter {
        accounts: accounts_500.clone(),
        transactions: true,
        commitment: "processed".into(),
        ..Default::default()
    });
    let f_start = Instant::now();
    let mut matched = 0usize;
    for i in 0..10_000usize {
        let p = if i % 2 == 0 {
            &payload_hot
        } else {
            &payload_cold
        };
        if compiled.matches_payload(p) {
            matched += 1;
        }
    }
    let f_ns = f_start.elapsed().as_nanos() as f64 / 10_000.0;
    assert_eq!(matched, 5_000);
    eprintln!(
        "BENCH_MICRO_GEYSER_FILTER_500ACCTS (parse+match): {:.0} ns/frame ({:.0} frames/s per core)",
        f_ns,
        1e9 / f_ns
    );

    let parsed_hot = ParsedGeyserMeta::parse(&payload_hot);
    let parsed_cold = ParsedGeyserMeta::parse(&payload_cold);
    let p_start = Instant::now();
    let mut matched_p = 0usize;
    for i in 0..100_000usize {
        let m = if i % 2 == 0 {
            &parsed_hot
        } else {
            &parsed_cold
        };
        if compiled.matches_parsed(m) {
            matched_p += 1;
        }
    }
    let p_ns = p_start.elapsed().as_nanos() as f64 / 100_000.0;
    assert_eq!(matched_p, 50_000);
    eprintln!(
        "BENCH_MICRO_GEYSER_FILTER_500ACCTS (parse-once fan-out): {:.0} ns/frame ({:.0} frames/s per core)",
        p_ns,
        1e9 / p_ns
    );

    // Pre-sign 4,000 realistic 1,228-byte Solana Shred frames
    const SHRED_COUNT: usize = 4_000;
    let mut shred_frames = Vec::with_capacity(SHRED_COUNT);
    for seq in 1..=(SHRED_COUNT as u64) {
        let slot = 410_000_000 + seq / 64;
        let payload = build_realistic_shred_payload(seq);
        let origin_ts_ms = chrono::Utc::now().timestamp_millis();
        let sign_bytes = stream_frame_signing_bytes(
            "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries",
            slot,
            seq,
            origin_ts_ms,
            PAYLOAD_KIND_SHRED,
            &payload,
        );
        let sig = origin_key.sign(&sign_bytes).to_bytes().to_vec();
        let msg = StreamServerMessage::Frame(SignedFrameMsg {
            feed_id: "solana-shreds:/shredstream.ShredstreamProxy/SubscribeEntries".into(),
            slot,
            seq_no: seq,
            origin_ts_ms,
            payload_kind: PAYLOAD_KIND_SHRED,
            payload,
            origin_pubkey: origin_pk.clone(),
            origin_sig: sig,
            flags: 0,
        });
        shred_frames
            .push(encode_grpc_frame_maybe_zstd(&encode_stream_server_message(&msg), true).unwrap());
    }

    const GEYSER_COUNT: usize = 2_000;
    let mut geyser_frames = Vec::with_capacity(GEYSER_COUNT);
    for seq in 1..=(GEYSER_COUNT as u64) {
        let slot = 410_000_000 + seq / 64;
        let payload = if seq % 2 == 0 {
            &payload_hot
        } else {
            &payload_cold
        };
        let origin_ts_ms = chrono::Utc::now().timestamp_millis();
        let sign_bytes = stream_frame_signing_bytes(
            "solana-geyser:/geyser.Geyser/Subscribe",
            slot,
            seq,
            origin_ts_ms,
            PAYLOAD_KIND_GEYSER_UPDATE,
            payload,
        );
        let sig = origin_key.sign(&sign_bytes).to_bytes().to_vec();
        let msg = StreamServerMessage::Frame(SignedFrameMsg {
            feed_id: "solana-geyser:/geyser.Geyser/Subscribe".into(),
            slot,
            seq_no: seq,
            origin_ts_ms,
            payload_kind: PAYLOAD_KIND_GEYSER_UPDATE,
            payload: payload.clone(),
            origin_pubkey: origin_pk.clone(),
            origin_sig: sig,
            flags: 0,
        });
        geyser_frames
            .push(encode_grpc_frame_maybe_zstd(&encode_stream_server_message(&msg), true).unwrap());
    }

    const LATENCY_COUNT: usize = 500;
    let latency_frames: Vec<Bytes> = shred_frames.iter().take(LATENCY_COUNT).cloned().collect();
    let latency_send_times = Arc::new(Mutex::new(vec![None; LATENCY_COUNT]));

    let (shred_gate_1, shred_rx_1) = watch::channel(false);
    let (shred_gate_16, shred_rx_16) = watch::channel(false);
    let (geyser_gate_16, geyser_rx_16) = watch::channel(false);
    let (lat_gate, lat_rx) = watch::channel(false);
    let (shred_orig_1, _t0) =
        spawn_blast_origin(Arc::new(shred_frames.clone()), shred_rx_1, 32 * 1024).await;
    let (shred_orig_16, _t1) =
        spawn_blast_origin(Arc::new(shred_frames), shred_rx_16, 32 * 1024).await;
    let (geyser_orig_16, _t2) =
        spawn_blast_origin(Arc::new(geyser_frames), geyser_rx_16, 32 * 1024).await;
    let (lat_orig, _t3) = spawn_paced_latency_origin(
        Arc::new(latency_frames),
        lat_rx,
        Arc::clone(&latency_send_times),
        Duration::from_micros(500),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let policy = make_signed_policy(
        &witness_key,
        vec![
            EdgeOriginRoute {
                route_id: "solana-shreds-1".into(),
                kind: EdgeRouteKind::GrpcStream,
                upstream_url: format!("http://{shred_orig_1}"),
                path_prefix: "/shredstream.Single/".into(),
                default_ttl_ms: 1000,
                max_entry_bytes: 16 * 1024 * 1024,
                allow_direct_non_tls: false,
                method_rules: BTreeMap::new(),
            },
            EdgeOriginRoute {
                route_id: "solana-shreds".into(),
                kind: EdgeRouteKind::GrpcStream,
                upstream_url: format!("http://{shred_orig_16}"),
                path_prefix: "/shredstream.ShredstreamProxy/".into(),
                default_ttl_ms: 1000,
                max_entry_bytes: 16 * 1024 * 1024,
                allow_direct_non_tls: false,
                method_rules: BTreeMap::new(),
            },
            EdgeOriginRoute {
                route_id: "solana-geyser".into(),
                kind: EdgeRouteKind::GrpcStream,
                upstream_url: format!("http://{geyser_orig_16}"),
                path_prefix: "/geyser.Geyser/".into(),
                default_ttl_ms: 1000,
                max_entry_bytes: 16 * 1024 * 1024,
                allow_direct_non_tls: false,
                method_rules: BTreeMap::new(),
            },
            EdgeOriginRoute {
                route_id: "solana-latency".into(),
                kind: EdgeRouteKind::GrpcStream,
                upstream_url: format!("http://{lat_orig}"),
                path_prefix: "/shredstream.Latency/".into(),
                default_ttl_ms: 1000,
                max_entry_bytes: 16 * 1024 * 1024,
                allow_direct_non_tls: false,
                method_rules: BTreeMap::new(),
            },
        ],
    );
    let edge = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cache_dir: tmp.path().to_path_buf(),
        api_url: String::new(),
        witness_keys: vec![hex::encode(witness_key.verifying_key().to_bytes())],
        node_key: Arc::new(node_key.clone()),
        upload_limiter: Arc::new(RateLimiter::new(0)),
        total_storage_budget_bytes: 256 * 1024 * 1024,
        disk_cache_override_bytes: Some(32 * 1024 * 1024),
        ram_cache_bytes: 16 * 1024 * 1024,
        initial_policy: Some(policy),
        allow_loopback_origins: true,
        tls_server_config: Some(build_auto_node_pq_tls_server_config(&node_key).unwrap()),
        verbose: false,
    })
    .await
    .unwrap();
    let edge_port = edge.local_addr().port();

    // Benchmark 1: Single subscriber unthrottled blast (4,000 realistic 1,228B Shreds, ZERO drops!)
    {
        let ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
        let grant = mint_grant(&witness_key, "bench_single", ident.pubkey_hex(), &node_pk);
        let session = SessionEnrollmentResponse {
            grant,
            nodes: vec![EdgeNodeCandidate {
                node_pubkey: node_pk.clone(),
                region: "us-east".into(),
                edge_ip: "127.0.0.1".into(),
                edge_port,
                rtt_ms: Some(1),
                upstream_pop: "https://ny.solanacdn.com".into(),
            }],
            gateway_fallback_url: None,
            trusted_origin_pubkeys: vec![origin_pk.clone()],
        };
        let cli = PipeSolanaStreamClient::from_preenrolled(
            PipeSolanaStreamConfig::new(""),
            ident,
            session,
        );
        let mut req = SubscribeRequest::shredstream();
        req.upstream_path = "/shredstream.Single/SubscribeEntries".into();
        let mut h = cli.subscribe(req).await.unwrap();
        let start = Instant::now();
        let _ = shred_gate_1.send(true);
        let mut count = 0usize;
        while let Some(ev) = h.next().await {
            if let StreamEvent::Frame { .. } = ev {
                count += 1;
                if count == SHRED_COUNT {
                    break;
                }
            }
        }
        let elapsed = start.elapsed();
        h.close().await;
        assert_eq!(
            count, SHRED_COUNT,
            "BENCH_SHRED_1X must deliver 100% with zero drops"
        );
        eprintln!(
            "BENCH_SHRED_1X: frames={count}/{SHRED_COUNT} elapsed={:.3}s fps={:.0} payload={:.1} MiB/s",
            elapsed.as_secs_f64(),
            count as f64 / elapsed.as_secs_f64(),
            (count * 1228) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
        );
    }

    // Benchmark 2: 16 concurrent ShredStream subscribers (1 -> 16 fan-out, 64,000 frames, ZERO drops!)
    {
        const SUBS: usize = 16;
        let mut handles = Vec::with_capacity(SUBS);
        for i in 0..SUBS {
            let ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
            let grant = mint_grant(
                &witness_key,
                &format!("bench_shred_{i}"),
                ident.pubkey_hex(),
                &node_pk,
            );
            let session = SessionEnrollmentResponse {
                grant,
                nodes: vec![EdgeNodeCandidate {
                    node_pubkey: node_pk.clone(),
                    region: "us-east".into(),
                    edge_ip: "127.0.0.1".into(),
                    edge_port,
                    rtt_ms: Some(1),
                    upstream_pop: "https://ny.solanacdn.com".into(),
                }],
                gateway_fallback_url: None,
                trusted_origin_pubkeys: vec![origin_pk.clone()],
            };
            let cli = PipeSolanaStreamClient::from_preenrolled(
                PipeSolanaStreamConfig::new(""),
                ident,
                session,
            );
            handles.push(
                cli.subscribe(SubscribeRequest::shredstream())
                    .await
                    .unwrap(),
            );
        }
        let start = Instant::now();
        let _ = shred_gate_16.send(true);
        let mut tasks = Vec::with_capacity(SUBS);
        for mut h in handles {
            tasks.push(tokio::spawn(async move {
                let mut count = 0usize;
                while let Some(ev) = h.next().await {
                    if let StreamEvent::Frame { .. } = ev {
                        count += 1;
                        if count == SHRED_COUNT {
                            break;
                        }
                    }
                }
                h.close().await;
                count
            }));
        }
        let mut total_frames = 0usize;
        for t in tasks {
            total_frames += t.await.unwrap();
        }
        let elapsed = start.elapsed();
        assert_eq!(
            total_frames,
            SUBS * SHRED_COUNT,
            "BENCH_SHRED_16X must deliver 100% with zero drops"
        );
        eprintln!(
            "BENCH_SHRED_16X: total_frames={total_frames}/{} elapsed={:.3}s agg_fps={:.0} agg_payload={:.1} MiB/s",
            SUBS * SHRED_COUNT,
            elapsed.as_secs_f64(),
            total_frames as f64 / elapsed.as_secs_f64(),
            (total_frames * 1228) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
        );
    }

    // Benchmark 3: 16 concurrent Yellowstone Geyser filtered subscribers (500 watched accounts each, ZERO drops!)
    {
        const SUBS: usize = 16;
        let mut handles = Vec::with_capacity(SUBS);
        for i in 0..SUBS {
            let ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
            let grant = mint_grant(
                &witness_key,
                &format!("bench_geyser_{i}"),
                ident.pubkey_hex(),
                &node_pk,
            );
            let session = SessionEnrollmentResponse {
                grant,
                nodes: vec![EdgeNodeCandidate {
                    node_pubkey: node_pk.clone(),
                    region: "us-east".into(),
                    edge_ip: "127.0.0.1".into(),
                    edge_port,
                    rtt_ms: Some(1),
                    upstream_pop: "https://ny.solanacdn.com".into(),
                }],
                gateway_fallback_url: None,
                trusted_origin_pubkeys: vec![origin_pk.clone()],
            };
            let cli = PipeSolanaStreamClient::from_preenrolled(
                PipeSolanaStreamConfig::new(""),
                ident,
                session,
            );
            handles.push(
                cli.subscribe(SubscribeRequest::geyser_filtered(GeyserFilter {
                    accounts: accounts_500.clone(),
                    transactions: true,
                    commitment: "processed".into(),
                    ..Default::default()
                }))
                .await
                .unwrap(),
            );
        }
        let start = Instant::now();
        let _ = geyser_gate_16.send(true);
        let mut tasks = Vec::with_capacity(SUBS);
        for mut h in handles {
            tasks.push(tokio::spawn(async move {
                let mut count = 0usize;
                while let Some(ev) = h.next().await {
                    if let StreamEvent::Frame { .. } = ev {
                        count += 1;
                        if count == GEYSER_COUNT / 2 {
                            break;
                        }
                    }
                }
                h.close().await;
                count
            }));
        }
        let mut total_frames = 0usize;
        for t in tasks {
            total_frames += t.await.unwrap();
        }
        let elapsed = start.elapsed();
        assert_eq!(
            total_frames,
            SUBS * (GEYSER_COUNT / 2),
            "BENCH_GEYSER_FILTERED_16X_500ACCTS must deliver 100% with zero drops"
        );
        eprintln!(
            "BENCH_GEYSER_FILTERED_16X_500ACCTS: matched_frames={total_frames}/{} elapsed={:.3}s agg_fps={:.0}",
            SUBS * (GEYSER_COUNT / 2),
            elapsed.as_secs_f64(),
            total_frames as f64 / elapsed.as_secs_f64(),
        );
    }

    // Benchmark 4: Live end-to-end single-frame latency (Origin -> pipe-edge PQ TLS 1.3 mTLS + zstd -> SDK verified)
    {
        let ident = Arc::new(EphemeralClientIdentity::generate().unwrap());
        let grant = mint_grant(&witness_key, "bench_lat", ident.pubkey_hex(), &node_pk);
        let session = SessionEnrollmentResponse {
            grant,
            nodes: vec![EdgeNodeCandidate {
                node_pubkey: node_pk.clone(),
                region: "us-east".into(),
                edge_ip: "127.0.0.1".into(),
                edge_port,
                rtt_ms: Some(1),
                upstream_pop: "https://ny.solanacdn.com".into(),
            }],
            gateway_fallback_url: None,
            trusted_origin_pubkeys: vec![origin_pk.clone()],
        };
        let cli = PipeSolanaStreamClient::from_preenrolled(
            PipeSolanaStreamConfig::new(""),
            ident,
            session,
        );
        let mut req = SubscribeRequest::shredstream();
        req.upstream_path = "/shredstream.Latency/SubscribeEntries".into();
        let mut h = cli.subscribe(req).await.unwrap();
        let _ = lat_gate.send(true);

        let mut samples_us = Vec::with_capacity(LATENCY_COUNT);
        while let Some(ev) = h.next().await {
            if let StreamEvent::Frame { frame, .. } = ev {
                let recv_at = Instant::now();
                let idx = (frame.seq_no as usize).saturating_sub(1);
                if let Some(sent_at) = latency_send_times
                    .lock()
                    .unwrap()
                    .get(idx)
                    .copied()
                    .flatten()
                {
                    samples_us.push(recv_at.saturating_duration_since(sent_at).as_micros() as u64);
                }
                if samples_us.len() == LATENCY_COUNT {
                    break;
                }
            }
        }
        h.close().await;
        assert_eq!(samples_us.len(), LATENCY_COUNT);
        // Drop first 20 warm-up frames before computing steady-state p50 / p95 / p99.
        let mut steady = samples_us[20..].to_vec();
        steady.sort_unstable();
        let n = steady.len();
        let min_us = steady[0];
        let p50_us = steady[n * 50 / 100];
        let p95_us = steady[n * 95 / 100];
        let p99_us = steady[n * 99 / 100];
        let max_us = steady[n - 1];
        eprintln!(
            "BENCH_E2E_LATENCY_US (Origin -> PQ TLS 1.3 mTLS + zstd -> SDK Ed25519 verified, n={n}): min={min_us}us p50={p50_us}us p95={p95_us}us p99={p99_us}us max={max_us}us"
        );
    }

    edge.shutdown();
}
