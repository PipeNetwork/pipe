use thiserror::Error;

pub type Result<T> = std::result::Result<T, SbpfError>;

#[derive(Debug, Error)]
pub enum SbpfError {
    #[error("invalid program ELF: {0}")]
    InvalidElf(String),
    #[error("ELF size {actual} exceeds maximum {max} bytes")]
    ElfTooLarge { actual: usize, max: usize },
    #[error("invalid input envelope: {0}")]
    InvalidInput(String),
    #[error("program verification failed: {0}")]
    VerificationFailed(String),
    #[error("compute unit limit exceeded (limit {limit})")]
    CuLimitExceeded { limit: u64 },
    #[error("execution timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },
    #[error("execution trapped: {0}")]
    Trap(String),
    #[error("concurrency limit reached ({limit})")]
    Overloaded { limit: usize },
    #[error("blob fetch failed: {0}")]
    BlobFetch(String),
    #[error("blob sha256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },
    #[error("invalid sha256 digest: {0}")]
    InvalidDigest(String),
}
