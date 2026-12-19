//! Error types for `pipe-wasm`.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, WasmError>;

#[derive(Debug, Error)]
pub enum WasmError {
    #[error("workload signature or verification failed: {0}")]
    Verification(String),
    #[error("workload policy or capability rejected: {0}")]
    Policy(String),
    #[error("wasmtime execution error: {0}")]
    Runtime(String),
    #[error("network or artifact fetch error: {0}")]
    Network(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
