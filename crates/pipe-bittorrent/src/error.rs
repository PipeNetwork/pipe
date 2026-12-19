//! Structured errors for the Pipe BitTorrent engine.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, BtError>;

#[derive(Debug, Error)]
pub enum BtError {
    #[error("bencode error: {0}")]
    Bencode(String),

    #[error("invalid torrent metadata: {0}")]
    InvalidTorrent(String),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("integrity verification failed: {0}")]
    Integrity(String),

    #[error("witness signature verification failed: {0}")]
    Witness(String),

    #[error("unsafe model format blocked: {0}")]
    UnsafeFormat(String),

    #[error("storage budget or free-space constraint violated: {0}")]
    Budget(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("tracker error: {0}")]
    Tracker(String),

    #[error("DHT error: {0}")]
    Dht(String),

    #[error("WebSeed error: {0}")]
    WebSeed(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    /// The control plane refused a heartbeat; `detail` is its explanation (": ..." or empty) and
    /// `retry_after_secs` its `Retry-After`, the least time to wait before the next one.
    #[error("heartbeat rejected ({status}){detail}")]
    HeartbeatRejected {
        status: String,
        detail: String,
        retry_after_secs: Option<u64>,
    },

    #[error("network error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("{0}")]
    Other(String),
}
