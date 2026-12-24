//! One Edge PoP on loopback, for `scripts/test-privacy-localnet.sh`. Configured by the
//! `PIPE_PRIVACY_*` environment variables.
//!
//!     privacy_edge PORT CACHE_DIR

use ed25519_dalek::SigningKey;
use pipe_bittorrent::rate_limit::RateLimiter;
use pipe_edge::{EdgeServerHandle, EdgeServerOptions};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|p| p.parse().ok()).expect("PORT");
    let cache_dir = std::path::PathBuf::from(args.next().expect("CACHE_DIR"));
    let mut seed = [0x42; 32];
    seed[..2].copy_from_slice(&port.to_be_bytes());
    let _edge = EdgeServerHandle::start(EdgeServerOptions {
        bind_addr: ([127, 0, 0, 1], port).into(),
        cache_dir,
        api_url: "http://127.0.0.1:9".to_string(),
        witness_keys: Vec::new(),
        node_key: Arc::new(SigningKey::from_bytes(&seed)),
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
    .expect("start edge");
    println!("listening on 127.0.0.1:{port}");
    std::future::pending::<()>().await
}
