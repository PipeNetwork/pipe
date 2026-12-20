//! Isolated userspace sBPF (`solana-sbpf`) runtime for paid customer programs (`pipe-sbpf-v1`).
//!
//! Strictly separated from internal `pipe-wasm`:
//! - Separate crate, separate memory/CU budgets, separate syscall ABI (`pipe-sbpf-v1`).
//! - Zero access to `shred_store`, `bt_bridge`, cluster KV, node signing keys, or host FS.
//! - No outbound network access in v1.

pub mod abi;
pub mod error;
pub mod limits;
pub mod loader;
pub mod map;
pub mod runtime;
pub mod syscalls;
pub mod verifier;

#[cfg(test)]
mod tests;

pub use abi::{
    encode_http_input, encode_stream_input, sanitize_response_headers, HttpInputMeta, HttpOutput,
    StreamInputMeta, StreamVerdict, TriggerKind, ABI_VERSION, INPUT_HEADER_LEN, INPUT_MAGIC,
    TRIGGER_HTTP, TRIGGER_SOLANA_STREAM,
};
pub use error::{Result, SbpfError};
pub use limits::{
    NodeSbpfBudget, SbpfLimits, DEFAULT_HTTP_WALL_TIMEOUT_MS, DEFAULT_STREAM_FRAME_CU,
    DEFAULT_STREAM_WALL_TIMEOUT_MS, MAX_CONFIG_BYTES, MAX_DEBUG_LOGS, MAX_ELF_BYTES,
    MAX_EMIT_BYTES, MAX_HTTP_BODY_BYTES, MAX_HTTP_CU, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADER_COUNT,
    MAX_LOG_LINE_BYTES, MAX_MAP_KEY_BYTES, MAX_MAP_VALUE_BYTES, MAX_NODE_COMPILED_CACHE_BYTES,
    MAX_NODE_CONCURRENT_INVOKES, MAX_NODE_MAP_BYTES, MAX_PROGRAM_MAP_BYTES, MAX_STREAM_FRAME_CU,
    MAX_STREAM_PAYLOAD_BYTES,
};
pub use loader::{LazyElfLoader, LazyElfLoaderOptions};
pub use map::ProgramMapStore;
pub use runtime::{HttpExecResult, SbpfRuntime, SbpfRuntimeStatus, StreamExecResult};
pub use syscalls::{ALLOWED_SYSCALL_NAMES, MAX_SYSCALL_COUNT};
pub use verifier::{verify_sbpf_elf, VerifiedElfInfo};
