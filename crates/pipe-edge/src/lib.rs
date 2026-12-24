//! Pure-Rust Pipe Edge CDN plane (`pipe-edge`) embedded inside `pipe bt seed`.
//!
//! Shares the node's single Ed25519 identity, upload bandwidth limiter, and disk budget
//! (automatically capped at <=20% for edge caching) to serve:
//! - Public REST `GET`/`HEAD` API responses (singleflight coalesced)
//! - Solana JSON-RPC finalized & short-TTL reads (strictly bypassing writes/private calls)
//! - HTTP/2 (`h2c`) unary gRPC read caching and 1-to-N server-streaming gRPC fan-out

pub mod cache;
pub mod envelope;
pub mod error;
pub mod gateway_auth;
pub mod grpc_fanout;
pub mod policy;
pub mod privacy;
pub mod privacy_l1;
pub mod server;
pub mod stream_router;

pub use error::{EdgeError, Result};
pub use server::{
    build_auto_node_pq_tls_server_config, build_pq_tls_server_config,
    build_pq_tls_server_config_with_node_fallback, load_pq_tls_server_config,
    load_pq_tls_server_config_with_node_fallback, require_edge_tls, EdgeServerHandle,
    EdgeServerOptions, EdgeServerStatus,
};
