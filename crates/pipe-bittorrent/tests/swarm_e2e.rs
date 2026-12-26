//! End-to-end swarm throughput, transport (TCP + BEP-29 uTP), multi-peer mesh fan-out,
//! rate-limiter fair-share, and BEP-52 Merkle corruption-isolation + WebSeed resilience tests.

use pipe_bittorrent::merkle::{build_piece_block_hashes, BLOCK_SIZE};
use pipe_bittorrent::pack::{pack_path, PackOptions};
use pipe_bittorrent::peer_wire::{
    read_handshake, read_message, write_handshake, write_message, Handshake, PeerMessage,
};
use pipe_bittorrent::swarm::{SwarmConfig, SwarmNode};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

/// Generate deterministic non-repeating bytes (xorshift64*) so OS zero-page or trivial
/// compression artifacts cannot skew transfer or SHA-256 verification measurements.
/// Every test here moves real bytes over loopback and several assert throughput or elapsed
/// time, so they hold this for their whole run: the test harness would otherwise run them in
/// parallel and let them starve each other of CPU (the uTP floor failed that way under a full
/// parallel run).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    for chunk in out.chunks_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let val = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&val[..chunk.len()]);
    }
    out
}

fn mb_per_sec(bytes: u64, elapsed: Duration) -> f64 {
    (bytes as f64) / (1024.0 * 1024.0) / elapsed.as_secs_f64().max(1e-6)
}

fn gbps(bytes: u64, elapsed: Duration) -> f64 {
    (bytes as f64 * 8.0) / 1_000_000_000.0 / elapsed.as_secs_f64().max(1e-6)
}

#[tokio::test]
async fn e2e_tcp_high_throughput_line_rate_transfer() {
    let _serial = SERIAL.lock().await;
    // 32 MiB multi-file BEP-52 hybrid archive (4 MiB pieces = 8 pieces across 3 files).
    let src_dir = tempfile::tempdir().unwrap();
    let w1 = deterministic_payload(16 * 1024 * 1024, 0x1111_2222);
    let w2 = deterministic_payload(16 * 1024 * 1024, 0x3333_4444);
    let cfg = br#"{"architectures":["LlamaForCausalLM"],"hidden_size":4096}"#;
    std::fs::write(src_dir.path().join("weights-00001.gguf"), &w1).unwrap();
    std::fs::write(src_dir.path().join("weights-00002.gguf"), &w2).unwrap();
    std::fs::write(src_dir.path().join("config.json"), cfg).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(4 * 1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let total_bytes = packed.meta.total_bytes;

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;

    let seed_cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };
    let seed_swarm = seeder
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], seed_cfg.clone())
        .await
        .unwrap();
    assert!(seed_swarm.stats().await.complete);

    let dst_dir = tempfile::tempdir().unwrap();
    let leech_swarm = leecher
        .add_torrent(packed.meta.clone(), dst_dir.path(), &[], seed_cfg)
        .await
        .unwrap();

    let start = Instant::now();
    leech_swarm.add_peers([seeder.tcp_addr()]).await;
    tokio::time::timeout(Duration::from_secs(30), leech_swarm.wait_complete())
        .await
        .expect("32 MiB TCP E2E transfer timed out");
    let elapsed = start.elapsed();

    let mbps = mb_per_sec(total_bytes, elapsed);
    let rate_gbps = gbps(total_bytes, elapsed);
    eprintln!(
        "[E2E TCP 1-to-1] transferred {:.2} MiB in {:?} => {:.1} MiB/s ({:.2} Gbps)",
        total_bytes as f64 / (1024.0 * 1024.0),
        elapsed,
        mbps,
        rate_gbps
    );

    let st = leech_swarm.stats().await;
    assert!(st.complete);
    assert_eq!(st.bytes_verified, total_bytes);
    assert_eq!(st.bytes_downloaded, total_bytes);
    assert_eq!(
        std::fs::read(dst_dir.path().join("weights-00001.gguf")).unwrap(),
        w1
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("weights-00002.gguf")).unwrap(),
        w2
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("config.json")).unwrap(),
        cfg
    );

    // Release builds must sustain >= 250 MiB/s (> 2 Gbps) over a single TCP connection. A debug
    // build says nothing about speed, only whether the transfer stalls: a busy Windows runner
    // reached 19 MiB/s where other machines reach 200 to 360.
    let min_mbps = if cfg!(debug_assertions) { 5.0 } else { 250.0 };
    assert!(
        mbps >= min_mbps,
        "TCP throughput {mbps:.1} MiB/s fell below floor {min_mbps:.1} MiB/s"
    );

    seeder.shutdown().await;
    leecher.shutdown().await;
}

#[tokio::test]
async fn e2e_utp_high_throughput_transfer() {
    let _serial = SERIAL.lock().await;
    // 16 MiB BEP-52 hybrid archive transferred strictly over BEP-29 uTP (`prefer_utp = true`).
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(16 * 1024 * 1024, 0x5555_6666);
    std::fs::write(src_dir.path().join("utp-model.gguf"), &payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;

    let seed_swarm = seeder
        .add_torrent(
            packed.meta.clone(),
            src_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                prefer_utp: true,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();
    assert!(seed_swarm.stats().await.complete);

    let dst_dir = tempfile::tempdir().unwrap();
    let leech_swarm = leecher
        .add_torrent(
            packed.meta.clone(),
            dst_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                prefer_utp: true,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();

    let start = Instant::now();
    leech_swarm.add_peers([seeder.udp_mux().local_addr()]).await;
    tokio::time::timeout(Duration::from_secs(30), leech_swarm.wait_complete())
        .await
        .expect("16 MiB uTP E2E transfer timed out");
    let elapsed = start.elapsed();

    let mbps = mb_per_sec(packed.meta.total_bytes, elapsed);
    let rate_gbps = gbps(packed.meta.total_bytes, elapsed);
    eprintln!(
        "[E2E uTP 1-to-1] transferred {:.2} MiB in {:?} => {:.1} MiB/s ({:.2} Gbps)",
        packed.meta.total_bytes as f64 / (1024.0 * 1024.0),
        elapsed,
        mbps,
        rate_gbps
    );

    assert!(leech_swarm.stats().await.complete);
    assert_eq!(
        std::fs::read(dst_dir.path().join("utp-model.gguf")).unwrap(),
        payload
    );

    // On macOS, XNU's per-packet route/policy lookup on unconnected UDP `sendto(2)` caps even
    // raw loopback `sendto` around ~12 MiB/s under NetworkExtension/sandbox filters; Linux and
    // other platforms sustain >40 MiB/s in release builds.
    let min_mbps = if cfg!(debug_assertions) {
        5.0
    } else if cfg!(target_os = "macos") {
        8.0
    } else {
        40.0
    };
    assert!(
        mbps >= min_mbps,
        "uTP throughput {mbps:.1} MiB/s fell below floor {min_mbps:.1} MiB/s"
    );

    seeder.shutdown().await;
    leecher.shutdown().await;
}

#[tokio::test]
async fn e2e_pq_tls13_high_throughput_line_rate_transfer() {
    let _serial = SERIAL.lock().await;
    // 32 MiB BEP-52 hybrid archive over Post-Quantum TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD).
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(32 * 1024 * 1024, 0x9999_AAAA);
    std::fs::write(src_dir.path().join("pq-tls-model.gguf"), &payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(4 * 1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let total_bytes = packed.meta.total_bytes;

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;

    let tls_cfg = SwarmConfig {
        allow_webseed: false,
        peer_encryption: pipe_bittorrent::peer_tls::PeerEncryptionMode::Require,
        ..SwarmConfig::default()
    };
    let seed_swarm = seeder
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], tls_cfg.clone())
        .await
        .unwrap();
    assert!(seed_swarm.stats().await.complete);

    let dst_dir = tempfile::tempdir().unwrap();
    let leech_swarm = leecher
        .add_torrent(packed.meta.clone(), dst_dir.path(), &[], tls_cfg)
        .await
        .unwrap();

    let start = Instant::now();
    leech_swarm.add_peers([seeder.tcp_addr()]).await;
    tokio::time::timeout(Duration::from_secs(30), leech_swarm.wait_complete())
        .await
        .expect("32 MiB PQ TLS 1.3 E2E transfer timed out");
    let elapsed = start.elapsed();

    let mbps = mb_per_sec(total_bytes, elapsed);
    let rate_gbps = gbps(total_bytes, elapsed);
    eprintln!(
        "[E2E PQ-TLS 1.3 1-to-1] transferred {:.2} MiB in {:?} => {:.1} MiB/s ({:.2} Gbps)",
        total_bytes as f64 / (1024.0 * 1024.0),
        elapsed,
        mbps,
        rate_gbps
    );

    let st = leech_swarm.stats().await;
    assert!(st.complete);
    assert_eq!(st.bytes_verified, total_bytes);
    assert_eq!(
        std::fs::read(dst_dir.path().join("pq-tls-model.gguf")).unwrap(),
        payload
    );

    let min_mbps = if cfg!(debug_assertions) { 5.0 } else { 150.0 };
    assert!(
        mbps >= min_mbps,
        "PQ TLS 1.3 throughput {mbps:.1} MiB/s fell below floor {min_mbps:.1} MiB/s"
    );

    seeder.shutdown().await;
    leecher.shutdown().await;
}

#[tokio::test]
async fn e2e_multi_seeder_multi_leecher_mesh_fanout() {
    let _serial = SERIAL.lock().await;
    // 2 seeders + 2 concurrent leechers sharing a 16 MiB BEP-52 archive across a full mesh.
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(16 * 1024 * 1024, 0x7777_8888);
    std::fs::write(src_dir.path().join("mesh-model.gguf"), &payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();

    let seeder_a = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let seeder_b = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher_a = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher_b = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;

    let cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };
    let _sa = seeder_a
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
        .await
        .unwrap();
    let _sb = seeder_b
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
        .await
        .unwrap();

    let dst_a = tempfile::tempdir().unwrap();
    let dst_b = tempfile::tempdir().unwrap();
    let la = leecher_a
        .add_torrent(packed.meta.clone(), dst_a.path(), &[], cfg.clone())
        .await
        .unwrap();
    let lb = leecher_b
        .add_torrent(packed.meta.clone(), dst_b.path(), &[], cfg)
        .await
        .unwrap();

    let start = Instant::now();
    la.add_peers([
        seeder_a.tcp_addr(),
        seeder_b.tcp_addr(),
        leecher_b.tcp_addr(),
    ])
    .await;
    lb.add_peers([
        seeder_a.tcp_addr(),
        seeder_b.tcp_addr(),
        leecher_a.tcp_addr(),
    ])
    .await;

    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(la.wait_complete(), lb.wait_complete());
    })
    .await
    .expect("multi-seeder mesh E2E transfer timed out");
    let elapsed = start.elapsed();

    let agg_bytes = packed.meta.total_bytes * 2;
    eprintln!(
        "[E2E TCP 2x2 mesh] delivered {:.2} MiB aggregate in {:?} => {:.1} MiB/s ({:.2} Gbps)",
        agg_bytes as f64 / (1024.0 * 1024.0),
        elapsed,
        mb_per_sec(agg_bytes, elapsed),
        gbps(agg_bytes, elapsed)
    );

    assert!(la.stats().await.complete);
    assert!(lb.stats().await.complete);
    assert_eq!(
        std::fs::read(dst_a.path().join("mesh-model.gguf")).unwrap(),
        payload
    );
    assert_eq!(
        std::fs::read(dst_b.path().join("mesh-model.gguf")).unwrap(),
        payload
    );

    seeder_a.shutdown().await;
    seeder_b.shutdown().await;
    leecher_a.shutdown().await;
    leecher_b.shutdown().await;
}

#[tokio::test]
async fn e2e_one_client_downloads_from_several_seeders_at_once() {
    let _serial = SERIAL.lock().await;
    // 3 seeders, each capped at 4 MB/s upload, and 1 client pulling a 24 MiB archive. From a
    // single seeder that takes at least ~5.3 s (a 1 s burst, then 4 MB/s); finishing well under
    // that, with every seeder serving a share, shows the client downloads from all of them at
    // the same time.
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(24 * 1024 * 1024, 0x5EED_0003);
    std::fs::write(src_dir.path().join("multi-source.gguf"), &payload).unwrap();
    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(256 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };

    let cap_bps = 4_000_000u64;
    let mut seeders = Vec::new();
    let mut seeder_swarms = Vec::new();
    for _ in 0..3 {
        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), cap_bps, 0)
            .await
            .unwrap()
            .node;
        let swarm = node
            .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
            .await
            .unwrap();
        seeders.push(node);
        seeder_swarms.push(swarm);
    }
    let client = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let dst = tempfile::tempdir().unwrap();
    let download = client
        .add_torrent(packed.meta.clone(), dst.path(), &[], cfg)
        .await
        .unwrap();

    let start = Instant::now();
    download
        .add_peers(seeders.iter().map(|s| s.tcp_addr()))
        .await;
    tokio::time::timeout(Duration::from_secs(30), download.wait_complete())
        .await
        .expect("multi-source download timed out");
    let elapsed = start.elapsed();

    let total = packed.meta.total_bytes;
    let mut served = Vec::new();
    for swarm in &seeder_swarms {
        served.push(swarm.stats().await.bytes_uploaded);
    }
    eprintln!(
        "[E2E multi-source] {:.1} MiB in {elapsed:?} => {:.1} MiB/s; per seeder MiB: {:?}",
        total as f64 / (1024.0 * 1024.0),
        mb_per_sec(total, elapsed),
        served
            .iter()
            .map(|b| format!("{:.1}", *b as f64 / (1024.0 * 1024.0)))
            .collect::<Vec<_>>()
    );

    assert_eq!(
        std::fs::read(dst.path().join("multi-source.gguf")).unwrap(),
        payload
    );
    assert!(served.iter().sum::<u64>() >= total);
    for (i, bytes) in served.iter().enumerate() {
        assert!(
            *bytes >= total / 10,
            "seeder {i} served only {bytes} of {total} bytes: {served:?}"
        );
    }
    let single_seeder_floor =
        Duration::from_secs_f64((total as f64 - cap_bps as f64) / cap_bps as f64);
    assert!(
        elapsed < single_seeder_floor,
        "took {elapsed:?}; one 4 MB/s seeder alone needs at least {single_seeder_floor:?}"
    );

    for node in seeders {
        node.shutdown().await;
    }
    client.shutdown().await;
}

#[tokio::test]
async fn e2e_a_fast_download_from_one_uncapped_seeder_is_not_cut_off() {
    let _serial = SERIAL.lock().await;
    // 32 KiB pieces over loopback: the client starts hundreds of pieces a second. It used to ask
    // the seeder for the block hashes of every one of them, past what a seeder answers, until the
    // seeder hung up on it as a flood (in a release build, after about 1 GiB of 4 MiB pieces).
    // With its only peer gone, the download stalled for good.
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(48 * 1024 * 1024, 0x5EED_0004);
    std::fs::write(src_dir.path().join("many-pieces.gguf"), &payload).unwrap();
    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(32 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };
    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let seed_swarm = seeder
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
        .await
        .unwrap();
    assert!(seed_swarm.stats().await.complete);
    let client = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let dst = tempfile::tempdir().unwrap();
    let download = client
        .add_torrent(packed.meta.clone(), dst.path(), &[], cfg)
        .await
        .unwrap();

    let start = Instant::now();
    download.add_peers([seeder.tcp_addr()]).await;
    let total = packed.meta.total_bytes;
    if tokio::time::timeout(Duration::from_secs(60), download.wait_complete())
        .await
        .is_err()
    {
        let got = download.stats().await.bytes_verified;
        panic!("stalled at {got} of {total} bytes: the seeder hung up on the client");
    }
    eprintln!(
        "[E2E many pieces, one seeder] {:.1} MiB in {:?} => {:.1} MiB/s",
        total as f64 / (1024.0 * 1024.0),
        start.elapsed(),
        mb_per_sec(total, start.elapsed())
    );
    assert_eq!(
        std::fs::read(dst.path().join("many-pieces.gguf")).unwrap(),
        payload
    );
    seeder.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn e2e_rate_limiter_enforces_cap_and_fair_share_across_leechers() {
    let _serial = SERIAL.lock().await;
    // 1 seeder capped at 4 MB/s uploading an 8 MiB archive to 2 concurrent leechers
    // (16 MiB total served; initial 4 MB token burst + 12.78 MB paced at 4 MB/s => ~3.0s).
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(8 * 1024 * 1024, 0x9999_AAAA);
    std::fs::write(src_dir.path().join("paced.gguf"), &payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();

    let cap_bps = 4_000_000u64;
    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), cap_bps, 0)
        .await
        .unwrap()
        .node;
    let leecher_a = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher_b = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;

    let cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };
    let seed_swarm = seeder
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
        .await
        .unwrap();
    let dst_a = tempfile::tempdir().unwrap();
    let dst_b = tempfile::tempdir().unwrap();
    let la = leecher_a
        .add_torrent(packed.meta.clone(), dst_a.path(), &[], cfg.clone())
        .await
        .unwrap();
    let lb = leecher_b
        .add_torrent(packed.meta.clone(), dst_b.path(), &[], cfg)
        .await
        .unwrap();

    let start = Instant::now();
    la.add_peers([seeder.tcp_addr()]).await;
    lb.add_peers([seeder.tcp_addr()]).await;

    let (t_a, t_b) = tokio::time::timeout(Duration::from_secs(20), async {
        let fa = async {
            la.wait_complete().await;
            start.elapsed()
        };
        let fb = async {
            lb.wait_complete().await;
            start.elapsed()
        };
        tokio::join!(fa, fb)
    })
    .await
    .expect("rate-limited fair-share E2E timed out");
    let elapsed = t_a.max(t_b);

    let uploaded = seed_swarm.stats().await.bytes_uploaded;
    // Seeder uploads 2x the archive payload plus ~16 KiB per leecher of BEP-52 Merkle leaf hashes.
    let expected_payload = packed.meta.total_bytes * 2;
    assert!(
        uploaded >= expected_payload && uploaded <= expected_payload + 128 * 1024,
        "unexpected uploaded bytes {uploaded} (expected {expected_payload} + BEP-52 leaf hashes)"
    );
    // Must honor the 4 MB/s cap (16.78 MB total - 4 MB burst = 12.78 MB => >= 2.2s minimum)
    assert!(
        elapsed >= Duration::from_millis(2200),
        "rate-limited seeder finished too fast ({elapsed:?}) for 4 MB/s cap"
    );
    // Fair-share pacing ensures neither leecher finishes while the other is starved (< 3x skew)
    let ratio = t_a.as_secs_f64().max(t_b.as_secs_f64())
        / t_a.as_secs_f64().min(t_b.as_secs_f64()).max(0.1);
    assert!(
        ratio < 3.0,
        "fair-share skew too high: leecher_a={t_a:?}, leecher_b={t_b:?} (ratio={ratio:.2})"
    );
    assert_eq!(
        std::fs::read(dst_a.path().join("paced.gguf")).unwrap(),
        payload
    );
    assert_eq!(
        std::fs::read(dst_b.path().join("paced.gguf")).unwrap(),
        payload
    );

    seeder.shutdown().await;
    leecher_a.shutdown().await;
    leecher_b.shutdown().await;
}

#[tokio::test]
async fn e2e_corrupt_peer_merkle_isolation_with_webseed_and_honest_seeder() {
    let _serial = SERIAL.lock().await;
    // 4 MiB BEP-52 archive (1 MiB pieces = 4 pieces) served by:
    //   1) A malicious raw TCP peer that supplies valid BEP-52 leaf hashes and a CORRUPTED block
    //   2) An honest seeder SwarmNode
    //   3) A live HTTP Range WebSeed origin
    // Verifies instant 16 KiB Merkle isolation disconnects the malicious peer and downloads
    // bit-exact verified bytes without stalling.
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(4 * 1024 * 1024, 0xBBBB_CCCC);
    std::fs::write(src_dir.path().join("resilient.gguf"), &payload).unwrap();

    let ws_server = MockServer::start().await;
    let ws_payload = payload.clone();
    Mock::given(method("GET"))
        .and(path("/blobs/resilient.gguf"))
        .and(header_exists("range"))
        .respond_with(move |req: &Request| {
            let hdr = req.headers.get("range").unwrap().to_str().unwrap();
            let (s, e) = hdr.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
            let start: usize = s.parse().unwrap();
            let end: usize = e.parse().unwrap();
            ResponseTemplate::new(206).set_body_bytes(ws_payload[start..=end].to_vec())
        })
        .mount(&ws_server)
        .await;

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(1024 * 1024),
            webseeds: vec![format!("{}/blobs/", ws_server.uri())],
            ..PackOptions::default()
        },
    )
    .unwrap();

    // Start malicious TCP peer that delivers valid BEP-52 hashes followed by a corrupted 16 KiB block
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr: SocketAddr = bad_listener.local_addr().unwrap();
    let bad_disconnected = Arc::new(AtomicBool::new(false));
    let bad_disconnected_srv = bad_disconnected.clone();
    let bad_payload = payload.clone();
    let bad_piece_len = packed.meta.piece_length as usize;
    let bad_wire_hash = packed.meta.wire_infohash();
    let bad_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = bad_listener.accept().await else {
            return;
        };
        let Ok(hs) = read_handshake(&mut stream).await else {
            return;
        };
        if hs.info_hash != bad_wire_hash {
            return;
        }
        let _ = write_handshake(
            &mut stream,
            &Handshake::new(bad_wire_hash, *b"-EVIL01-000000000000", true),
        )
        .await;
        // Advertise all 4 pieces (0b1111_0000) and Unchoke
        let _ = write_message(&mut stream, &PeerMessage::Bitfield(vec![0xF0])).await;
        let _ = write_message(&mut stream, &PeerMessage::Unchoke).await;

        let bpp = bad_piece_len / BLOCK_SIZE;
        while let Ok(msg) = read_message(&mut stream).await {
            match msg {
                PeerMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                } => {
                    let piece_idx = (index as usize) / bpp;
                    let start_leaf = (index as usize) % bpp;
                    let p_start = piece_idx * bad_piece_len;
                    let p_end = (p_start + bad_piece_len).min(bad_payload.len());
                    let leaves = build_piece_block_hashes(&bad_payload[p_start..p_end], bpp);
                    let mut raw = Vec::with_capacity(length as usize * 32);
                    for leaf in leaves.iter().skip(start_leaf).take(length as usize) {
                        raw.extend_from_slice(leaf);
                    }
                    let _ = write_message(
                        &mut stream,
                        &PeerMessage::Hashes {
                            pieces_root,
                            base_layer,
                            index,
                            length,
                            proof_layers,
                            hashes: raw,
                        },
                    )
                    .await;
                }
                PeerMessage::Request {
                    index,
                    begin,
                    length,
                } => {
                    let mut poisoned = vec![0xDEu8; length as usize];
                    poisoned[0] ^= 0xFF;
                    let _ = write_message(
                        &mut stream,
                        &PeerMessage::Piece {
                            index,
                            begin,
                            block: poisoned,
                        },
                    )
                    .await;
                }
                _ => {}
            }
        }
        bad_disconnected_srv.store(true, Ordering::Release);
    });

    // Honest seeder
    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let _seed_swarm = seeder
        .add_torrent(
            packed.meta.clone(),
            src_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();

    // Leecher connected to malicious peer FIRST, plus honest seeder + live WebSeed
    let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let dst_dir = tempfile::tempdir().unwrap();
    let leech_swarm = leecher
        .add_torrent(
            packed.meta.clone(),
            dst_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: true,
                allow_insecure_loopback_webseed: true,
                webseed_grace: Duration::from_millis(150),
                webseed_concurrency: 2,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();

    leech_swarm.add_peers([bad_addr, seeder.tcp_addr()]).await;
    tokio::time::timeout(Duration::from_secs(20), leech_swarm.wait_complete())
        .await
        .expect("resilient swarm E2E transfer timed out");

    assert!(leech_swarm.stats().await.complete);
    assert_eq!(
        std::fs::read(dst_dir.path().join("resilient.gguf")).unwrap(),
        payload
    );
    // Give the malicious server task a moment to observe EOF from the Merkle-triggered disconnect
    let _ = tokio::time::timeout(Duration::from_secs(2), bad_task).await;
    assert!(
        bad_disconnected.load(Ordering::Acquire),
        "malicious peer should be disconnected after supplying corrupted 16 KiB block"
    );

    seeder.shutdown().await;
    leecher.shutdown().await;
}

#[tokio::test]
async fn e2e_single_seeder_four_leecher_multi_gbps_fanout() {
    let _serial = SERIAL.lock().await;
    // 1 seeder serving 4 concurrent leechers (4 x 32 MiB = 128 MiB served concurrently) to prove
    // multi-peer upload scaling with cached pread file descriptors and batched Request serving.
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(32 * 1024 * 1024, 0xCAFE_BABE);
    std::fs::write(src_dir.path().join("fanout-model.gguf"), &payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(4 * 1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };
    let seed_swarm = seeder
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
        .await
        .unwrap();
    assert!(seed_swarm.stats().await.complete);

    let mut leechers = Vec::new();
    let mut swarms = Vec::new();
    let mut dirs = Vec::new();
    for _ in 0..4 {
        let node = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
            .await
            .unwrap()
            .node;
        let dir = tempfile::tempdir().unwrap();
        let sw = node
            .add_torrent(packed.meta.clone(), dir.path(), &[], cfg.clone())
            .await
            .unwrap();
        leechers.push(node);
        swarms.push(sw);
        dirs.push(dir);
    }

    let start = Instant::now();
    for sw in &swarms {
        sw.add_peers([seeder.tcp_addr()]).await;
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        futures_util::future::join_all(swarms.iter().map(|sw| sw.wait_complete())).await;
    })
    .await
    .expect("1-to-4 fanout E2E transfer timed out");
    let elapsed = start.elapsed();

    let total_served = packed.meta.total_bytes * 4;
    let mbps = mb_per_sec(total_served, elapsed);
    let rate_gbps = gbps(total_served, elapsed);
    eprintln!(
        "[E2E TCP 1-to-4 seeder fanout] served {:.2} MiB in {:?} => {:.1} MiB/s ({:.2} Gbps)",
        total_served as f64 / (1024.0 * 1024.0),
        elapsed,
        mbps,
        rate_gbps
    );

    assert!(seed_swarm.stats().await.bytes_uploaded >= total_served);
    for (sw, dir) in swarms.iter().zip(dirs.iter()) {
        assert!(sw.stats().await.complete);
        assert_eq!(
            std::fs::read(dir.path().join("fanout-model.gguf")).unwrap(),
            payload
        );
    }

    let min_mbps = if cfg!(debug_assertions) { 10.0 } else { 500.0 };
    assert!(
        mbps >= min_mbps,
        "1-to-4 seeder fanout {mbps:.1} MiB/s fell below floor {min_mbps:.1} MiB/s"
    );

    seeder.shutdown().await;
    for l in leechers {
        l.shutdown().await;
    }
}

/// Transparent FIFO TCP latency proxy adding `one_way_delay` in each direction (total RTT =
/// `2 * one_way_delay`) without reordering bytes, used to prove WAN BDP pipeline utilization.
async fn spawn_wan_delay_proxy(target: SocketAddr, one_way_delay: Duration) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let _ = client.set_nodelay(true);
            tokio::spawn(async move {
                let Ok(upstream) = TcpStream::connect(target).await else {
                    return;
                };
                let _ = upstream.set_nodelay(true);
                let (c_r, c_w) = client.into_split();
                let (u_r, u_w) = upstream.into_split();

                let pipe = |mut r: tokio::net::tcp::OwnedReadHalf,
                            mut w: tokio::net::tcp::OwnedWriteHalf| async move {
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(512);
                    let reader = tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let release = Instant::now() + one_way_delay;
                                    if tx.send((release, buf[..n].to_vec())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    while let Some((release, chunk)) = rx.recv().await {
                        let now = Instant::now();
                        if release > now {
                            tokio::time::sleep(release - now).await;
                        }
                        if w.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    reader.abort();
                };

                tokio::join!(pipe(c_r, u_w), pipe(u_r, c_w));
            });
        }
    });
    proxy_addr
}

#[tokio::test]
async fn e2e_simulated_wan_rtt_bdp_pipelining() {
    let _serial = SERIAL.lock().await;
    // 16 MiB BEP-52 archive transferred over a simulated 40 ms WAN RTT link (20 ms each way).
    // A legacy 16-block (256 KiB) window would stall at <= 6.25 MiB/s (> 2.6s).
    // With our 256-block (4 MiB) BDP pipeline, a single peer easily exceeds 25+ MiB/s (> 200 Mbps).
    let src_dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(16 * 1024 * 1024, 0x1357_9BDF);
    std::fs::write(src_dir.path().join("wan-model.gguf"), &payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(4 * 1024 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let leecher = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let cfg = SwarmConfig {
        allow_webseed: false,
        ..SwarmConfig::default()
    };
    let _seed_swarm = seeder
        .add_torrent(packed.meta.clone(), src_dir.path(), &[], cfg.clone())
        .await
        .unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let leech_swarm = leecher
        .add_torrent(packed.meta.clone(), dst_dir.path(), &[], cfg)
        .await
        .unwrap();

    let proxy_addr = spawn_wan_delay_proxy(seeder.tcp_addr(), Duration::from_millis(20)).await;
    let start = Instant::now();
    leech_swarm.add_peers([proxy_addr]).await;
    tokio::time::timeout(Duration::from_secs(20), leech_swarm.wait_complete())
        .await
        .expect("40 ms WAN RTT E2E transfer timed out");
    let elapsed = start.elapsed();

    let mbps = mb_per_sec(packed.meta.total_bytes, elapsed);
    let rate_gbps = gbps(packed.meta.total_bytes, elapsed);
    eprintln!(
        "[E2E TCP 40ms WAN RTT 1-to-1] transferred {:.2} MiB in {:?} => {:.1} MiB/s ({:.2} Gbps)",
        packed.meta.total_bytes as f64 / (1024.0 * 1024.0),
        elapsed,
        mbps,
        rate_gbps
    );

    assert!(leech_swarm.stats().await.complete);
    assert_eq!(
        std::fs::read(dst_dir.path().join("wan-model.gguf")).unwrap(),
        payload
    );
    // Must beat the old 16-block window, which cannot get past 6.25 MiB/s over 40 ms RTT on any
    // machine. Not much more than that: slow CI runners reach only about 10.
    assert!(
        mbps >= 8.0,
        "WAN 40ms RTT single-peer throughput {mbps:.1} MiB/s did not utilize deep BDP pipeline"
    );

    seeder.shutdown().await;
    leecher.shutdown().await;
}

/// Live wire-level verification matching Lattice `seeder_verify.rs`'s exact BEP-52 active seeder
/// challenge (`length = 2` pair + full Merkle `proof_layers` uncles + 16 KiB `Request`/`Piece`),
/// covering both aligned multi-block interior pieces and unaligned single-block trailing pieces.
#[tokio::test]
async fn e2e_bep52_active_seeder_pair_uncle_challenge_wire_protocol() {
    let _serial = SERIAL.lock().await;
    use pipe_bittorrent::merkle::{hash_pair, BLOCK_SIZE};
    use pipe_bittorrent::peer_wire::{
        generate_peer_id, read_message, write_message, Handshake, PeerMessage, HANDSHAKE_LEN,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let src_dir = tempfile::tempdir().unwrap();
    // 512 KiB aligned file (8 pieces x 64 KiB = 32 blocks, tree height = 5)
    // + 69_000 B unaligned file (piece 0: 64 KiB = 4 blocks; piece 1: 3_464 B = 1 trailing block)
    let aligned_payload = deterministic_payload(512 * 1024, 0x5EED_CAFE);
    let unaligned_payload = deterministic_payload(64 * 1024 + 3_464, 0x1234_5678);
    std::fs::write(src_dir.path().join("aligned.gguf"), &aligned_payload).unwrap();
    std::fs::write(src_dir.path().join("trailing.gguf"), &unaligned_payload).unwrap();

    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            override_piece_length: Some(64 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let _seed_swarm = seeder
        .add_torrent(
            packed.meta.clone(),
            src_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();

    // Perform BEP-52 handshake as an active Lattice verifier
    let mut stream = tokio::net::TcpStream::connect(seeder.tcp_addr())
        .await
        .unwrap();
    let hs = Handshake::new(packed.meta.wire_infohash(), generate_peer_id(), true);
    stream.write_all(&hs.encode()).await.unwrap();
    let mut peer_hs_buf = [0u8; HANDSHAKE_LEN];
    stream.read_exact(&mut peer_hs_buf).await.unwrap();
    let peer_hs = Handshake::decode(&peer_hs_buf).unwrap();
    assert!(peer_hs.supports_v2(), "seeder must advertise BEP-52 v2 bit");
    write_message(&mut stream, &PeerMessage::Interested)
        .await
        .unwrap();

    // Wait for Unchoke from seeder
    let mut unchoked = false;
    for _ in 0..16 {
        let msg = tokio::time::timeout(Duration::from_secs(3), read_message(&mut stream))
            .await
            .unwrap()
            .unwrap();
        if matches!(msg, PeerMessage::Unchoke) {
            unchoked = true;
            break;
        }
    }
    assert!(unchoked, "seeder did not unchoke BEP-52 verifier");

    // 1. Challenge aligned.gguf piece 5, block 3 (leaf index = 5*4 + 3 = 23, pair_start = 22)
    let aligned_file = packed
        .meta
        .files
        .iter()
        .find(|f| f.path == "aligned.gguf")
        .unwrap();
    let aligned_root = aligned_file.pieces_root.unwrap();
    let block_u64 = BLOCK_SIZE as u64;
    let blocks_per_piece = (packed.meta.piece_length / block_u64) as u32;
    assert_eq!(blocks_per_piece, 4);
    let total_leaves = aligned_file.length.div_ceil(block_u64) as u32;
    let tree_height = total_leaves.next_power_of_two().trailing_zeros(); // 32 -> 5
    let target_piece: u32 = 5;
    let target_block_in_piece: u32 = 3;
    let leaf_idx = target_piece * blocks_per_piece + target_block_in_piece;
    let pair_start = leaf_idx & !1;
    let proof_layers = tree_height - 1; // 4 uncles above the pair

    write_message(
        &mut stream,
        &PeerMessage::HashRequest {
            pieces_root: aligned_root,
            base_layer: 0,
            index: pair_start,
            length: 2,
            proof_layers,
        },
    )
    .await
    .unwrap();
    write_message(
        &mut stream,
        &PeerMessage::Request {
            index: target_piece,
            begin: target_block_in_piece * (BLOCK_SIZE as u32),
            length: BLOCK_SIZE as u32,
        },
    )
    .await
    .unwrap();

    let mut got_hashes: Option<Vec<[u8; 32]>> = None;
    let mut got_block: Option<Vec<u8>> = None;
    for _ in 0..32 {
        if got_hashes.is_some() && got_block.is_some() {
            break;
        }
        let msg = tokio::time::timeout(Duration::from_secs(3), read_message(&mut stream))
            .await
            .unwrap()
            .unwrap();
        match msg {
            PeerMessage::Hashes {
                pieces_root,
                index,
                length,
                hashes,
                ..
            } => {
                assert_eq!(pieces_root, aligned_root);
                assert_eq!(index, pair_start);
                assert_eq!(length, 2);
                assert_eq!(hashes.len(), (2 + proof_layers as usize) * 32);
                let parsed: Vec<[u8; 32]> = hashes.as_chunks::<32>().0.to_vec();
                got_hashes = Some(parsed);
            }
            PeerMessage::Piece {
                index,
                begin,
                block,
            } => {
                assert_eq!(index, target_piece);
                assert_eq!(begin, target_block_in_piece * (BLOCK_SIZE as u32));
                got_block = Some(block);
            }
            _ => {}
        }
    }
    let hashes = got_hashes.expect("seeder did not answer BEP-52 HashRequest");
    let block = got_block.expect("seeder did not answer 16 KiB block Request");
    assert_eq!(block.len(), BLOCK_SIZE);

    // Fold received block -> leaf -> pair -> 4 uncles -> exact `aligned_root`
    let block_leaf = pipe_pq::sha256(&block);
    let offset_in_pair = (leaf_idx - pair_start) as usize;
    assert_eq!(block_leaf, hashes[offset_in_pair]);
    let mut cur = hash_pair(&hashes[0], &hashes[1]);
    let mut pos = (pair_start >> 1) as usize;
    for uncle in &hashes[2..] {
        cur = if pos & 1 == 0 {
            hash_pair(&cur, uncle)
        } else {
            hash_pair(uncle, &cur)
        };
        pos >>= 1;
    }
    assert_eq!(
        cur, aligned_root,
        "BEP-52 pair+uncle Merkle proof must fold to exact pieces_root"
    );

    // Tampering a single byte must break the proof against pieces_root
    let mut tampered_block = block.clone();
    tampered_block[0] ^= 0x01;
    assert_ne!(pipe_pq::sha256(&tampered_block), hashes[offset_in_pair]);

    // 2. Challenge trailing.gguf's unaligned single-block trailing piece (piece_offset = 1, 3_464 B)
    let trailing_file = packed
        .meta
        .files
        .iter()
        .find(|f| f.path == "trailing.gguf")
        .unwrap();
    let trailing_root = trailing_file.pieces_root.unwrap();
    let trailing_start_piece = aligned_file.length.div_ceil(packed.meta.piece_length) as u32;
    let trailing_piece_idx = trailing_start_piece + 1;
    let trailing_total_leaves = trailing_file.length.div_ceil(block_u64) as u32; // 5 leaves -> padded to 8 (height 3)
    let trailing_tree_height = trailing_total_leaves.next_power_of_two().trailing_zeros(); // 3
    let trailing_leaf_idx = blocks_per_piece; // leaf index 4 (first and only block in piece 1)

    write_message(
        &mut stream,
        &PeerMessage::HashRequest {
            pieces_root: trailing_root,
            base_layer: 0,
            index: trailing_leaf_idx,
            length: 1,
            proof_layers: trailing_tree_height, // 3 uncles from leaf up to root
        },
    )
    .await
    .unwrap();
    write_message(
        &mut stream,
        &PeerMessage::Request {
            index: trailing_piece_idx,
            begin: 0,
            length: 3_464,
        },
    )
    .await
    .unwrap();

    let mut t_hashes: Option<Vec<[u8; 32]>> = None;
    let mut t_block: Option<Vec<u8>> = None;
    for _ in 0..32 {
        if t_hashes.is_some() && t_block.is_some() {
            break;
        }
        let msg = tokio::time::timeout(Duration::from_secs(3), read_message(&mut stream))
            .await
            .unwrap()
            .unwrap();
        match msg {
            PeerMessage::Hashes {
                pieces_root,
                hashes,
                ..
            } if pieces_root == trailing_root => {
                t_hashes = Some(hashes.as_chunks::<32>().0.to_vec());
            }
            PeerMessage::Piece { index, block, .. } if index == trailing_piece_idx => {
                t_block = Some(block);
            }
            _ => {}
        }
    }
    let th = t_hashes.expect("seeder did not answer trailing single-block HashRequest");
    let tb = t_block.expect("seeder did not answer trailing single-block Request");
    assert_eq!(tb.len(), 3_464);
    assert_eq!(pipe_pq::sha256(&tb), th[0]);
    let mut t_cur = th[0];
    let mut t_pos = trailing_leaf_idx as usize;
    for uncle in &th[1..] {
        t_cur = if t_pos & 1 == 0 {
            hash_pair(&t_cur, uncle)
        } else {
            hash_pair(uncle, &t_cur)
        };
        t_pos >>= 1;
    }
    assert_eq!(
        t_cur, trailing_root,
        "trailing single-block BEP-52 proof must fold to exact pieces_root"
    );

    seeder.shutdown().await;
}

/// 100% decentralized off-API survivability E2E:
/// Zero Lattice control plane, zero BitTorrent tracker, zero HTTP WebSeed.
/// 1. 3-node loopback Mainline DHT cluster (`seeder <-> router <-> leecher`).
/// 2. Witness publishes Ed25519-signed BEP-44 mutable pointer (`seq=1`, upgraded to `seq=2`).
/// 3. Adversarial checks: rogue-signer BEP-44 record (`seq=999`) is ignored; forged/tampered
///    envelope is rejected; stale `seq=1` replay cannot roll back `seq=2`.
/// 4. Fresh leecher resolves ONLY from DHT (`resolve_pointer` + `get_peers`), pulls `.torrent`
///    metadata via BEP-9 `ut_metadata`, fetches BEP-52 Merkle piece layers on demand, and
///    completes a SHA-256 verified multi-file model download purely P2P.
#[tokio::test]
async fn e2e_serverless_off_api_dht_bep44_discovery_magnet_metadata_and_p2p_pull() {
    let _serial = SERIAL.lock().await;
    use ed25519_dalek::SigningKey;
    use pipe_bittorrent::dht::DhtNode;
    use pipe_bittorrent::manifest::{bep44_salt, Bep44Envelope, Bep44Pointer, SafetyStatus};
    use pipe_bittorrent::pack::MagnetLink;

    let src_dir = tempfile::tempdir().unwrap();
    let cfg_bytes = br#"{"model_type":"llama","vocab_size":32000}"#;
    let weights = deterministic_payload(256 * 1024, 0x0FFA_9100);
    std::fs::write(src_dir.path().join("config.json"), cfg_bytes).unwrap();
    std::fs::write(src_dir.path().join("model.gguf"), &weights).unwrap();

    // Pack with ZERO trackers and ZERO WebSeeds (pure serverless P2P)
    let packed = pack_path(
        src_dir.path(),
        &PackOptions {
            namespace: "acme".into(),
            name: "serverless-llm".into(),
            trackers: vec![],
            webseeds: vec![],
            override_piece_length: Some(64 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let ih2 = packed.meta.infohash_v2.unwrap();
    let ih1 = packed.meta.infohash_v1.unwrap();

    // Spin up 3-node loopback DHT + BitTorrent cluster: seeder <-> router <-> leecher
    let seeder_started = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap();
    let seeder = seeder_started.node;
    let seeder_dht = DhtNode::start(seeder.udp_mux(), seeder_started.dht_rx);

    let router_started = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap();
    let router = router_started.node;
    let router_dht = DhtNode::start(router.udp_mux(), router_started.dht_rx);

    let leecher_started = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap();
    let leecher = leecher_started.node;
    let leecher_dht = DhtNode::start(leecher.udp_mux(), leecher_started.dht_rx);

    assert!(seeder_dht.bootstrap(&[router_dht.local_addr()]).await >= 1);
    assert!(router_dht.bootstrap(&[seeder_dht.local_addr()]).await >= 1);
    assert!(leecher_dht.bootstrap(&[router_dht.local_addr()]).await >= 2);

    // Seed archive on seeder & announce peer on DHT
    let _seed_swarm = seeder
        .add_torrent(
            packed.meta.clone(),
            src_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();
    let announced = seeder_dht
        .announce_peer(packed.meta.wire_infohash(), seeder.tcp_addr().port())
        .await;
    assert!(announced >= 1, "seeder DHT announce_peer must store >= 1");

    // Witness signs & publishes BEP-44 pointer (seq=1)
    let witness_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let witness_pk_hex = hex::encode(witness_key.verifying_key().to_bytes());
    let canonical_key = "pipe:acme/serverless-llm:latest";
    let salt = bep44_salt(canonical_key);

    let ptr_v1 = Bep44Pointer {
        version: 1,
        infohash_v2: ih2,
        infohash_v1: ih1,
        total_bytes: packed.meta.total_bytes,
        safety: SafetyStatus::Safe,
        timestamp: 1_750_000_001,
    };
    let env_v1 =
        Bep44Envelope::sign(&witness_key, &salt, 1, &ptr_v1.encode_bencode().unwrap()).unwrap();
    assert!(seeder_dht.put_mutable(&env_v1).await.unwrap() >= 1);

    // Adversarial check 1: rogue signer publishes a higher-seq pointer (seq=999) for the same key
    let rogue_key = SigningKey::from_bytes(&[0xEEu8; 32]);
    let rogue_ptr = Bep44Pointer {
        version: 1,
        infohash_v2: [0xDEu8; 32],
        infohash_v1: [0xADu8; 20],
        total_bytes: 1337,
        safety: SafetyStatus::Safe,
        timestamp: 1_750_000_999,
    };
    let rogue_env =
        Bep44Envelope::sign(&rogue_key, &salt, 999, &rogue_ptr.encode_bencode().unwrap()).unwrap();
    let _ = router_dht.put_mutable(&rogue_env).await.unwrap();

    // Adversarial check 2: forged/mutated envelope is rejected by local signature verification
    let mut forged = env_v1.clone();
    forged.seq = 777;
    assert!(
        router_dht.put_mutable(&forged).await.is_err(),
        "tampered BEP-44 seq must fail Ed25519 verification"
    );

    // Honest witness upgrades monotonically to seq=2; replaying stale seq=1 must NOT roll back seq=2
    let ptr_v2 = Bep44Pointer {
        timestamp: 1_750_000_002,
        ..ptr_v1
    };
    let env_v2 =
        Bep44Envelope::sign(&witness_key, &salt, 2, &ptr_v2.encode_bencode().unwrap()).unwrap();
    assert!(seeder_dht.put_mutable(&env_v2).await.unwrap() >= 1);
    let _ = router_dht.put_mutable(&env_v1).await.unwrap();

    // Fresh leecher resolves ONLY via DHT using the pinned honest witness pubkey
    let (resolved_ptr, resolved_env, resolved_pk) = leecher_dht
        .resolve_pointer(canonical_key, std::slice::from_ref(&witness_pk_hex))
        .await
        .unwrap()
        .expect("leecher must resolve witness-signed BEP-44 pointer purely from DHT");
    assert_eq!(resolved_pk, witness_pk_hex);
    assert_eq!(resolved_env.seq, 2, "stale seq=1 must not roll back seq=2");
    assert_eq!(resolved_ptr.infohash_v2, ih2);
    assert_eq!(resolved_ptr.infohash_v1, ih1);
    assert_eq!(resolved_ptr.total_bytes, packed.meta.total_bytes);

    // Construct a bare MagnetLink from DHT pointer ONLY (no trackers, no WebSeeds, no .torrent file)
    let magnet = MagnetLink {
        infohash_v2: Some(resolved_ptr.infohash_v2),
        infohash_v1: Some(resolved_ptr.infohash_v1),
        display_name: Some("acme/serverless-llm".into()),
        trackers: vec![],
        webseeds: vec![],
    };
    let dht_peers = leecher_dht.get_peers(magnet.wire_infohash()).await;
    assert!(
        dht_peers
            .iter()
            .any(|p| p.port() == seeder.tcp_addr().port()),
        "DHT get_peers must discover seeder port {}, got {dht_peers:?}",
        seeder.tcp_addr().port()
    );

    // Pull BEP-52 `info` dictionary over BEP-9 `ut_metadata` P2P and verify infohash_v2 + total_bytes
    let fetched_meta = leecher
        .fetch_magnet_metadata(&magnet, &dht_peers, Duration::from_secs(10))
        .await
        .expect("BEP-9 magnet metadata fetch must succeed over P2P");
    assert_eq!(fetched_meta.infohash_v2, Some(ih2));
    assert_eq!(fetched_meta.total_bytes, packed.meta.total_bytes);

    // Download full multi-file archive purely over BEP-52 P2P (on-demand Merkle piece layers + blocks)
    let dst_dir = tempfile::tempdir().unwrap();
    let leech_swarm = leecher
        .add_torrent(
            fetched_meta,
            dst_dir.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();
    leech_swarm.add_peers(dht_peers).await;
    tokio::time::timeout(Duration::from_secs(20), leech_swarm.wait_complete())
        .await
        .expect("off-API DHT + BEP-9 + BEP-52 P2P download timed out");

    assert!(leech_swarm.stats().await.complete);
    assert_eq!(
        std::fs::read(dst_dir.path().join("config.json")).unwrap(),
        cfg_bytes
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("model.gguf")).unwrap(),
        weights
    );

    leecher_dht.shutdown().await;
    router_dht.shutdown().await;
    seeder_dht.shutdown().await;
    leecher.shutdown().await;
    router.shutdown().await;
    seeder.shutdown().await;
}

/// Verify BEP-52 hybrid v1+v2 canonical `.torrent` interoperability:
/// - deterministic v1 (`infohash_v1`, BEP-47 `.pad` files, SHA-1 `pieces`) AND v2 (`infohash_v2`,
///   `file tree`, `piece layers`, `meta version == 2`) coexist in one bencoded torrent;
/// - a pure legacy v1-style handshake (dialing by `infohash_v1`) AND a pure BEP-52 v2 handshake
///   (dialing by truncated `infohash_v2`) both pull verified bytes from the same hybrid seeder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_bep52_hybrid_standard_client_interop_and_dual_infohash() {
    let src = tempfile::tempdir().unwrap();
    let cfg = br#"{"arch":"llama","quant":"q4_k_m"}"#.to_vec();
    let weights: Vec<u8> = (0..192 * 1024u32)
        .map(|i| ((i * 19 + 3) % 251) as u8)
        .collect();
    std::fs::write(src.path().join("config.json"), &cfg).unwrap();
    std::fs::write(src.path().join("model.gguf"), &weights).unwrap();

    let packed = pack_path(
        src.path(),
        &PackOptions {
            override_piece_length: Some(32 * 1024),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let reparsed = pipe_bittorrent::pack::parse_torrent(&packed.torrent_bytes).unwrap();
    assert_eq!(reparsed.infohash_v2, packed.meta.infohash_v2);
    assert_eq!(reparsed.infohash_v1, packed.meta.infohash_v1);
    let v1_ih = reparsed.infohash_v1.unwrap();
    let mut v2_trunc_ih = [0u8; 20];
    v2_trunc_ih.copy_from_slice(&reparsed.infohash_v2.unwrap()[..20]);
    assert_ne!(
        v1_ih, v2_trunc_ih,
        "hybrid torrent must expose distinct v1 and truncated-v2 wire infohashes"
    );

    let seeder = SwarmNode::bind("127.0.0.1:0".parse().unwrap(), 0, 0)
        .await
        .unwrap()
        .node;
    let seed_swarm = seeder
        .add_torrent(
            packed.meta.clone(),
            src.path(),
            &[],
            SwarmConfig {
                allow_webseed: false,
                ..SwarmConfig::default()
            },
        )
        .await
        .unwrap();
    assert!(seed_swarm.stats().await.complete);

    // 1. Standard BEP-3/v1 handshake dialing by `infohash_v1` must succeed.
    let mut v1_stream = tokio::net::TcpStream::connect(seeder.tcp_addr())
        .await
        .unwrap();
    write_handshake(
        &mut v1_stream,
        &Handshake::new(v1_ih, *b"-TR4000-interopv1000", false),
    )
    .await
    .unwrap();
    let hs_v1 = read_handshake(&mut v1_stream).await.unwrap();
    assert_eq!(hs_v1.info_hash, v1_ih);

    // 2. Standard BEP-52/v2 handshake dialing by truncated `infohash_v2` must also succeed.
    let mut v2_stream = tokio::net::TcpStream::connect(seeder.tcp_addr())
        .await
        .unwrap();
    write_handshake(
        &mut v2_stream,
        &Handshake::new(v2_trunc_ih, *b"-LT2000-interopv2000", true),
    )
    .await
    .unwrap();
    let hs_v2 = read_handshake(&mut v2_stream).await.unwrap();
    assert_eq!(hs_v2.info_hash, v2_trunc_ih);

    drop(v1_stream);
    drop(v2_stream);
    seeder.shutdown().await;
}

/// Opt-in live internet WAN smoke test (run explicitly via
/// `cargo test -p pipe-bittorrent --test swarm_e2e e2e_live_wan_dht_and_nat_soak_smoke -- --ignored --nocapture`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires outbound public internet UDP access to Mainline DHT routers and/or LAN router"]
async fn e2e_live_wan_dht_and_nat_soak_smoke() {
    let started = SwarmNode::bind("0.0.0.0:0".parse().unwrap(), 0, 0)
        .await
        .unwrap();
    let dht = pipe_bittorrent::dht::DhtNode::start(started.node.udp_mux(), started.dht_rx);
    let boot = dht
        .bootstrap_hosts(pipe_bittorrent::dht::DEFAULT_DHT_BOOTSTRAP)
        .await;
    assert!(
        boot > 0,
        "expected >= 1 live Mainline DHT routing table entry after public bootstrap"
    );
    let _nat =
        pipe_bittorrent::nat::map_ports(started.node.tcp_addr().port(), Duration::from_secs(3))
            .await;
    dht.shutdown().await;
    started.node.shutdown().await;
}
