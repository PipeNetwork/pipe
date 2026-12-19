//! KRPC DHT datagrams (BEP-5 / BEP-32 / BEP-42 / BEP-44) through a live `DhtNode`.
//!
//! The datagram is injected into the node's packet channel exactly where `UdpMux` would deliver
//! it, so it goes through `bencode::decode_lenient`, `handle_packet` and `handle_query` (ping,
//! find_node, get_peers, announce_peer, get, put, errors and stray responses). A fresh node is
//! started per input so runs are reproducible.
//!
//! Input: byte 0 picks the sender address (IPv4 / IPv6 / IPv4-mapped loopback; loopback keeps
//! replies on this machine and is exempt from the per-IP query limiter), the rest is the
//! datagram. A malformed barrier datagram is queued after it; once the node has pulled the
//! barrier, the fuzzed datagram has been fully handled, so a hang inside a handler surfaces as a
//! libFuzzer timeout.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::dht::DhtNode;
use pipe_bittorrent::udp_mux::UdpMux;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use tokio::sync::mpsc;

const CHANNEL_CAP: usize = 8;

fn shared_mux() -> Arc<UdpMux> {
    static MUX: OnceLock<Arc<UdpMux>> = OnceLock::new();
    MUX.get_or_init(|| {
        pipe_fuzz::runtime().block_on(async {
            let ch = UdpMux::bind("127.0.0.1:0".parse().unwrap())
                .await
                .expect("bind loopback UDP socket");
            ch.mux
        })
    })
    .clone()
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, datagram)) = data.split_first() else {
        return;
    };
    let from: SocketAddr = match sel % 3 {
        0 => SocketAddr::from(([127, 0, 0, 1], 9)),
        1 => "[::1]:9".parse().unwrap(),
        _ => "[::ffff:127.0.0.1]:9".parse().unwrap(),
    };
    let mux = shared_mux();
    pipe_fuzz::runtime().block_on(async move {
        let (tx, rx) = mpsc::channel(CHANNEL_CAP);
        let node = DhtNode::start(mux, rx);
        tx.send((from, datagram.to_vec())).await.unwrap();
        tx.send((from, b"!".to_vec())).await.unwrap();
        while tx.capacity() < CHANNEL_CAP {
            tokio::task::yield_now().await;
        }
        node.shutdown().await;
    });
});
