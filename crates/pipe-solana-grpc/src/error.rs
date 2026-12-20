use thiserror::Error;

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("TLS handshake or node pinning failed: {0}")]
    Tls(String),

    #[error("wire protocol error: {0}")]
    Protocol(String),

    #[error("cryptographic integrity failure (possible rogue node): {0}")]
    Integrity(String),

    #[error("censorship or sequence gap detected: {0}")]
    Censorship(String),

    #[error("network or transport error: {0}")]
    Network(String),

    #[error("stream closed: {0}")]
    Closed(String),
}

pub type Result<T> = std::result::Result<T, StreamError>;
