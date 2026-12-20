use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_ELF_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_CONFIG_BYTES: usize = 8 * 1024; // 8 KiB (fits inside 16 KiB H2/grant headers when base64-encoded)
pub const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_HTTP_HEADER_COUNT: usize = 32;
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024; // 16 KiB aggregate
pub const MAX_STREAM_PAYLOAD_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_EMIT_BYTES: usize = 256 * 1024; // 256 KiB per emitted frame

pub const MAX_HTTP_CU: u64 = 5_000_000;
pub const DEFAULT_HTTP_CU: u64 = 1_000_000;
pub const DEFAULT_HTTP_WALL_TIMEOUT_MS: u64 = 250;

pub const MAX_STREAM_FRAME_CU: u64 = 1_000_000;
pub const DEFAULT_STREAM_FRAME_CU: u64 = 500_000;
pub const DEFAULT_STREAM_WALL_TIMEOUT_MS: u64 = 25;

pub const MAX_PROGRAM_MAP_BYTES: usize = 8 * 1024 * 1024; // 8 MiB (rpc_scale)
pub const DEFAULT_PROGRAM_MAP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB (rpc_builder)
pub const MAX_MAP_KEY_BYTES: usize = 256;
pub const MAX_MAP_VALUE_BYTES: usize = 64 * 1024; // 64 KiB
pub const MAX_MAP_ENTRIES_PER_PROGRAM: usize = 4096;

pub const MAX_DEBUG_LOGS: usize = 32;
pub const MAX_LOG_LINE_BYTES: usize = 512;

pub const MAX_NODE_COMPILED_CACHE_BYTES: usize = 128 * 1024 * 1024; // 128 MiB
pub const MAX_NODE_DISK_CACHE_BYTES: usize = 256 * 1024 * 1024; // 256 MiB
pub const MAX_NODE_MAP_BYTES: usize = 128 * 1024 * 1024; // 128 MiB
pub const MAX_NODE_CONCURRENT_INVOKES: usize = 32;

pub const DEFAULT_STACK_FRAME_SIZE: usize = 4_096;
pub const DEFAULT_MAX_CALL_DEPTH: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SbpfLimits {
    pub max_cu: u64,
    pub wall_timeout_ms: u64,
    pub max_map_bytes: usize,
    pub max_output_bytes: usize,
    pub capture_logs: bool,
}

impl SbpfLimits {
    pub fn for_http(max_cu: u64, max_map_bytes: usize, capture_logs: bool) -> Self {
        Self {
            max_cu: max_cu.clamp(1, MAX_HTTP_CU),
            wall_timeout_ms: DEFAULT_HTTP_WALL_TIMEOUT_MS,
            max_map_bytes: max_map_bytes.min(MAX_PROGRAM_MAP_BYTES),
            max_output_bytes: MAX_HTTP_BODY_BYTES,
            capture_logs,
        }
    }

    pub fn for_stream(max_cu: u64, max_map_bytes: usize, capture_logs: bool) -> Self {
        Self {
            max_cu: max_cu.clamp(1, MAX_STREAM_FRAME_CU),
            wall_timeout_ms: DEFAULT_STREAM_WALL_TIMEOUT_MS,
            max_map_bytes: max_map_bytes.min(MAX_PROGRAM_MAP_BYTES),
            max_output_bytes: MAX_EMIT_BYTES,
            capture_logs,
        }
    }

    pub fn wall_timeout(&self) -> Duration {
        Duration::from_millis(self.wall_timeout_ms.max(1))
    }
}

/// Node-wide aggregate resource ceilings for customer sBPF execution.
#[derive(Clone, Debug)]
pub struct NodeSbpfBudget {
    pub max_compiled_cache_bytes: usize,
    pub max_total_map_bytes: usize,
    pub max_concurrent_invokes: usize,
    pub max_http_cu: u64,
    pub max_stream_frame_cu: u64,
    map_used_bytes: Arc<AtomicUsize>,
}

impl Default for NodeSbpfBudget {
    fn default() -> Self {
        Self {
            max_compiled_cache_bytes: MAX_NODE_COMPILED_CACHE_BYTES,
            max_total_map_bytes: MAX_NODE_MAP_BYTES,
            max_concurrent_invokes: MAX_NODE_CONCURRENT_INVOKES,
            max_http_cu: MAX_HTTP_CU,
            max_stream_frame_cu: MAX_STREAM_FRAME_CU,
            map_used_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl NodeSbpfBudget {
    pub fn with_caps(
        max_compiled_cache_bytes: usize,
        max_total_map_bytes: usize,
        max_concurrent_invokes: usize,
    ) -> Self {
        Self {
            max_compiled_cache_bytes,
            max_total_map_bytes,
            max_concurrent_invokes: max_concurrent_invokes.max(1),
            ..Self::default()
        }
    }

    pub fn map_used_bytes(&self) -> usize {
        self.map_used_bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn try_reserve_map_bytes(&self, bytes: usize) -> bool {
        let mut cur = self.map_used_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.max_total_map_bytes {
                return false;
            }
            match self.map_used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn release_map_bytes(&self, bytes: usize) {
        let mut cur = self.map_used_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.map_used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}
