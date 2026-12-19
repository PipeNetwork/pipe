//! Typed errors for the Pipe Edge CDN plane.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, EdgeError>;

#[derive(Debug, Error)]
pub enum EdgeError {
    #[error("edge policy error: {0}")]
    Policy(String),
    #[error("edge envelope verification failed: {0}")]
    Envelope(String),
    #[error("edge request rejected: {0}")]
    Rejected(String),
    #[error("edge bypass (uncacheable origin response): {0}")]
    Bypass(String),
    #[error("edge upstream error: {0}")]
    Upstream(String),
    #[error("edge cache error: {0}")]
    Cache(String),
    #[error("edge TLS error: {0}")]
    Tls(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
}
