//! Pure-Rust BitTorrent engine (`pipe-bt-v1`) for public open-weight models.

pub mod bencode;
pub mod budget;
pub mod catalog;
pub mod config;
pub mod cross_seed;
pub mod daemon;
pub mod dht;
pub mod error;
pub mod hf_proxy;
pub mod index_hf;
pub mod ipc;
pub mod lpd;
pub mod manifest;
pub mod merkle;
pub mod nat;
pub mod origin_trust;
pub mod pack;
pub mod peer_tls;
pub mod peer_wire;
pub mod rate_limit;
pub mod rollback;
pub mod storage;
pub mod stun;
pub mod swarm;
pub mod telemetry;
pub mod tracker;
pub mod udp_mux;
pub mod utp;
pub mod webrtc;
pub mod webseed;

pub use error::{BtError, Result};
