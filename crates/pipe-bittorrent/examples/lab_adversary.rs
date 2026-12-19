//! A dishonest seeder for the swarm cluster lab (`lattice/.../models/tests/cluster_lab.rs`).
//! Never point it at a production control plane.
//!
//! ```text
//! lab_adversary claim --api URL --data-dir DIR --ih2 HEX --total BYTES --port PORT
//!     Heartbeats claiming the archive (complete, every byte verified, uploads made) without
//!     holding any of it. PORT is reported as its listening port: a closed port, or another
//!     node's (a challenge then reaches that node, which proves its own identity, not this one).
//!
//! lab_adversary relay --api URL --data-dir DIR --ih2 HEX --total BYTES --listen ADDR
//!                     --upstream ADDR [--dumb] [--garble]
//!     The same heartbeats, plus a BitTorrent relay at ADDR: each incoming connection is relayed
//!     message by message to the honest seeder at UPSTREAM, except the `pipe_id` identity proof,
//!     which this node answers with its own key. --dumb relays the proof too (a plain port
//!     forward). --garble corrupts block payloads relayed to the peer (a seeder serving wrong
//!     data).
//!
//! Common: --interval SECS (heartbeats, default 15), --upload-delta BYTES (claimed per heartbeat,
//! default 64 MiB), --no-heartbeat (only relay). Prints one line per heartbeat outcome and per
//! relayed proof.
//! ```

use pipe_bittorrent::catalog::{CatalogClient, HeartbeatSwarmReport};
use pipe_bittorrent::config::load_or_create_node_key;
use pipe_bittorrent::peer_wire::{
    decode_seeder_proof_request, parse_ext_handshake, sign_seeder_proof, HANDSHAKE_LEN,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const MSG_PIECE: u8 = 7;
const MSG_EXTENDED: u8 = 20;
const MAX_FRAME: usize = 1 << 20;

struct Args {
    mode: String,
    api: String,
    data_dir: PathBuf,
    ih2: String,
    total: u64,
    port: u16,
    listen: Option<SocketAddr>,
    upstream: Option<SocketAddr>,
    garble: bool,
    dumb: bool,
    heartbeat: bool,
    interval: u64,
    upload_delta: u64,
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let mode = it.next().unwrap_or_default();
    let mut a = Args {
        mode,
        api: String::new(),
        data_dir: PathBuf::new(),
        ih2: String::new(),
        total: 0,
        port: 0,
        listen: None,
        upstream: None,
        garble: false,
        dumb: false,
        heartbeat: true,
        interval: 15,
        upload_delta: 64 << 20,
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--api" => a.api = val(),
            "--data-dir" => a.data_dir = val().into(),
            "--ih2" => a.ih2 = val().to_ascii_lowercase(),
            "--total" => a.total = val().parse().expect("--total"),
            "--port" => a.port = val().parse().expect("--port"),
            "--listen" => a.listen = Some(val().parse().expect("--listen")),
            "--upstream" => a.upstream = Some(val().parse().expect("--upstream")),
            "--garble" => a.garble = true,
            "--dumb" => a.dumb = true,
            "--no-heartbeat" => a.heartbeat = false,
            "--interval" => a.interval = val().parse().expect("--interval"),
            "--upload-delta" => a.upload_delta = val().parse().expect("--upload-delta"),
            other => panic!("unknown flag {other}"),
        }
    }
    assert!(
        matches!(a.mode.as_str(), "claim" | "relay"),
        "usage: lab_adversary claim|relay --api URL --data-dir DIR --ih2 HEX --total BYTES ..."
    );
    assert!(
        !a.api.is_empty() && !a.ih2.is_empty() && a.total > 0,
        "--api, --ih2, --total"
    );
    if a.mode == "relay" {
        let listen = a.listen.expect("relay needs --listen");
        a.upstream.expect("relay needs --upstream");
        a.port = listen.port();
    }
    a
}

#[tokio::main]
async fn main() {
    let args = parse_args();
    let key = Arc::new(load_or_create_node_key(&args.data_dir).expect("node key"));
    println!(
        "adversary {} node_pubkey={}",
        args.mode,
        hex::encode(key.verifying_key().to_bytes())
    );
    if args.mode == "relay" {
        let listener = TcpListener::bind(args.listen.unwrap())
            .await
            .expect("bind relay");
        let port = listener.local_addr().unwrap().port();
        println!(
            "relay listening on {} -> {}",
            listener.local_addr().unwrap(),
            args.upstream.unwrap()
        );
        let (key, ih2, upstream, garble, dumb) = (
            key.clone(),
            args.ih2.clone(),
            args.upstream.unwrap(),
            args.garble,
            args.dumb,
        );
        tokio::spawn(async move {
            loop {
                let Ok((down, from)) = listener.accept().await else {
                    continue;
                };
                let (key, ih2) = (key.clone(), ih2.clone());
                tokio::spawn(async move {
                    if let Err(e) = relay(down, upstream, &key, &ih2, garble, dumb).await {
                        println!("relay from {from} ended: {e}");
                    }
                });
            }
        });
        let _ = port;
    }
    if !args.heartbeat {
        std::future::pending::<()>().await;
    }
    let client = CatalogClient::new(args.api.clone()).expect("catalog client");
    loop {
        let report = HeartbeatSwarmReport {
            infohash_v2: args.ih2.clone(),
            complete: true,
            bytes_verified: args.total,
            bytes_uploaded_delta: args.upload_delta,
        };
        let res = client
            .send_heartbeat_with_telemetry_and_workloads(
                &key,
                "lab",
                args.total * 4,
                args.total,
                125_000_000,
                args.port,
                0,
                None,
                vec![report],
                None,
                Vec::new(),
                true,
            )
            .await;
        match res {
            Ok(reply) => println!("heartbeat accepted: {reply:?}"),
            Err(e) => println!("heartbeat refused: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}

async fn read_frame(r: &mut OwnedReadHalf) -> std::io::Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::other(format!("frame of {len} bytes")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_frame(w: &Mutex<OwnedWriteHalf>, payload: &[u8]) -> std::io::Result<()> {
    let mut w = w.lock().await;
    w.write_u32(payload.len() as u32).await?;
    w.write_all(payload).await
}

/// Relay one peer connection to `upstream`, answering `pipe_id` proofs with `key`.
async fn relay(
    down: TcpStream,
    upstream: SocketAddr,
    key: &ed25519_dalek::SigningKey,
    ih2: &str,
    garble: bool,
    dumb: bool,
) -> std::io::Result<()> {
    let up = TcpStream::connect(upstream).await?;
    let (mut dr, dw) = down.into_split();
    let (mut ur, uw) = up.into_split();
    let dw = Arc::new(Mutex::new(dw));
    let uw = Arc::new(Mutex::new(uw));

    // Handshakes pass through unchanged.
    let mut hs = [0u8; HANDSHAKE_LEN];
    dr.read_exact(&mut hs).await?;
    uw.lock().await.write_all(&hs).await?;
    ur.read_exact(&mut hs).await?;
    dw.lock().await.write_all(&hs).await?;

    // Extension ids: the one upstream advertised (the peer sends proof requests with it) and
    // the one the peer advertised (the proof answer goes back with it).
    let upstream_pipe_id = Arc::new(std::sync::Mutex::new(None::<u8>));
    let peer_pipe_id = Arc::new(std::sync::Mutex::new(None::<u8>));

    let up_to_down = {
        let (dw, upstream_pipe_id) = (dw.clone(), upstream_pipe_id.clone());
        async move {
            loop {
                let mut frame = read_frame(&mut ur).await?;
                if frame.len() >= 2 && frame[0] == MSG_EXTENDED && frame[1] == 0 {
                    if let Ok(h) = parse_ext_handshake(&frame[2..]) {
                        *upstream_pipe_id.lock().unwrap() = h.pipe_id;
                    }
                }
                if garble && frame.len() > 9 && frame[0] == MSG_PIECE {
                    for b in &mut frame[9..] {
                        *b ^= 0x5a;
                    }
                }
                write_frame(&dw, &frame).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        }
    };
    let down_to_up = {
        let (dw, uw) = (dw.clone(), uw.clone());
        let (upstream_pipe_id, peer_pipe_id) = (upstream_pipe_id.clone(), peer_pipe_id.clone());
        async move {
            loop {
                let frame = read_frame(&mut dr).await?;
                if frame.len() >= 2 && frame[0] == MSG_EXTENDED {
                    if frame[1] == 0 {
                        if let Ok(h) = parse_ext_handshake(&frame[2..]) {
                            *peer_pipe_id.lock().unwrap() = h.pipe_id;
                        }
                    } else if !dumb && Some(frame[1]) == *upstream_pipe_id.lock().unwrap() {
                        if let Some(nonce) = decode_seeder_proof_request(&frame[2..]) {
                            let answer_id = (*peer_pipe_id.lock().unwrap()).unwrap_or(0);
                            if let Some(proof) = sign_seeder_proof(key, ih2, &nonce) {
                                let mut reply = vec![MSG_EXTENDED, answer_id];
                                reply.extend_from_slice(&proof);
                                write_frame(&dw, &reply).await?;
                                println!("relay answered a pipe_id proof with its own key");
                                continue;
                            }
                        }
                    }
                }
                write_frame(&uw, &frame).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        }
    };
    tokio::select! {
        r = up_to_down => r,
        r = down_to_up => r,
    }
}
