use crate::abi::{
    encode_http_input, encode_stream_input, HttpInputMeta, HttpOutput, StreamInputMeta,
    StreamVerdict,
};
use crate::error::{Result, SbpfError};
use crate::limits::{NodeSbpfBudget, SbpfLimits, DEFAULT_STACK_FRAME_SIZE, MAX_ELF_BYTES};
use crate::map::ProgramMapStore;
use crate::syscalls::{build_loader, PipeContextObject};
use crate::verifier::verify_sbpf_elf;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use solana_sbpf::{
    ebpf,
    elf::Executable,
    error::ProgramResult,
    memory_region::{MemoryMapping, MemoryRegion},
    program::BuiltinProgram,
    verifier::RequisiteVerifier,
    vm::{CallFrame, EbpfVm, ExecutionMode},
};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Semaphore;

const DEFAULT_HEAP_BYTES: usize = 256 * 1024; // 256 KiB per-invocation scratch heap

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SbpfRuntimeStatus {
    pub sbpf_v1: bool,
    pub cached_modules: usize,
    pub cached_bytes: usize,
    pub max_compiled_cache_bytes: usize,
    pub map_used_bytes: usize,
    pub max_total_map_bytes: usize,
    pub max_concurrent_invokes: usize,
}

#[derive(Clone, Debug)]
pub struct HttpExecResult {
    pub output: HttpOutput,
    pub cu_used: u64,
    pub return_code: u64,
    pub logs: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct StreamExecResult {
    pub verdict: StreamVerdict,
    pub cu_used: u64,
    pub logs: Vec<String>,
}

struct CachedModule {
    executable: Arc<Executable<PipeContextObject>>,
    size_bytes: usize,
}

struct ModuleCache {
    entries: HashMap<String, CachedModule>,
    lru: VecDeque<String>,
    used_bytes: usize,
    max_bytes: usize,
}

impl ModuleCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru: VecDeque::new(),
            used_bytes: 0,
            max_bytes,
        }
    }

    fn get(&mut self, sha256: &str) -> Option<Arc<Executable<PipeContextObject>>> {
        let exe = self.entries.get(sha256)?.executable.clone();
        if let Some(pos) = self.lru.iter().position(|k| k == sha256) {
            self.lru.remove(pos);
        }
        self.lru.push_back(sha256.to_owned());
        Some(exe)
    }

    fn insert(
        &mut self,
        sha256: String,
        executable: Arc<Executable<PipeContextObject>>,
        size_bytes: usize,
    ) {
        if size_bytes > self.max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&sha256) {
            self.used_bytes = self.used_bytes.saturating_sub(old.size_bytes);
            if let Some(pos) = self.lru.iter().position(|k| k == &sha256) {
                self.lru.remove(pos);
            }
        }
        while self.used_bytes.saturating_add(size_bytes) > self.max_bytes {
            let Some(oldest) = self.lru.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.size_bytes);
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(size_bytes);
        self.lru.push_back(sha256.clone());
        self.entries.insert(
            sha256,
            CachedModule {
                executable,
                size_bytes,
            },
        );
    }
}

/// Thread-safe userspace sBPF runtime shared across `pipe-edge` HTTP and `StreamRouter` handlers.
pub struct SbpfRuntime {
    loader: Arc<BuiltinProgram<PipeContextObject>>,
    budget: NodeSbpfBudget,
    map_store: Arc<ProgramMapStore>,
    cache: Mutex<ModuleCache>,
    concurrency: Arc<Semaphore>,
}

impl SbpfRuntime {
    pub fn new(budget: NodeSbpfBudget) -> Result<Self> {
        let loader = build_loader()
            .map_err(|e| SbpfError::VerificationFailed(format!("init loader: {e}")))?;
        let map_store = Arc::new(ProgramMapStore::new(budget.clone()));
        let concurrency = Arc::new(Semaphore::new(budget.max_concurrent_invokes));
        let max_cache = budget.max_compiled_cache_bytes;
        Ok(Self {
            loader,
            budget,
            map_store,
            cache: Mutex::new(ModuleCache::new(max_cache)),
            concurrency,
        })
    }

    pub fn budget(&self) -> &NodeSbpfBudget {
        &self.budget
    }

    pub fn map_store(&self) -> Arc<ProgramMapStore> {
        self.map_store.clone()
    }

    pub fn status(&self) -> SbpfRuntimeStatus {
        let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        SbpfRuntimeStatus {
            sbpf_v1: true,
            cached_modules: guard.entries.len(),
            cached_bytes: guard.used_bytes,
            max_compiled_cache_bytes: guard.max_bytes,
            map_used_bytes: self.map_store.used_bytes(),
            max_total_map_bytes: self.budget.max_total_map_bytes,
            max_concurrent_invokes: self.budget.max_concurrent_invokes,
        }
    }

    pub fn has_module(&self, sha256: &str) -> bool {
        let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.contains_key(sha256)
    }

    /// Verify and insert an sBPF ELF into the LRU cache. Returns its lowercase hex SHA-256.
    pub fn load_module(&self, elf: &[u8]) -> Result<String> {
        let info = verify_sbpf_elf(elf, MAX_ELF_BYTES)?;
        let exe = Executable::load(elf, self.loader.clone())
            .map_err(|e| SbpfError::InvalidElf(format!("{e}")))?;
        exe.verify::<RequisiteVerifier>()
            .map_err(|e| SbpfError::VerificationFailed(format!("{e}")))?;
        let approx_size = elf.len().saturating_mul(2).max(4096);
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(info.sha256.clone(), Arc::new(exe), approx_size);
        Ok(info.sha256)
    }

    /// Load an ELF only if its SHA-256 matches `expected_sha256`.
    pub fn load_module_verified(&self, expected_sha256: &str, elf: &[u8]) -> Result<()> {
        let actual = hex::encode(Sha256::digest(elf));
        if actual != expected_sha256.to_ascii_lowercase() {
            return Err(SbpfError::Sha256Mismatch {
                expected: expected_sha256.to_owned(),
                actual,
            });
        }
        self.load_module(elf)?;
        Ok(())
    }

    fn get_module(&self, sha256: &str) -> Result<Arc<Executable<PipeContextObject>>> {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&sha256.to_ascii_lowercase())
            .ok_or_else(|| SbpfError::BlobFetch(format!("module {sha256} not loaded")))
    }

    pub fn execute_http_sync(
        &self,
        sha256: &str,
        scope_key: &str,
        config: &[u8],
        meta: &HttpInputMeta<'_>,
        body: &[u8],
        limits: &SbpfLimits,
    ) -> Result<HttpExecResult> {
        let input = encode_http_input(config, meta, body, 0)?;
        let exe = self.get_module(sha256)?;
        let exec = self.run_raw(exe, scope_key, &input, limits)?;
        let (cu_used, logs, output_bytes, status, headers, ret) = exec;
        Ok(HttpExecResult {
            output: HttpOutput {
                status,
                headers,
                body: Bytes::from(output_bytes),
            },
            cu_used,
            return_code: ret,
            logs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_http(
        self: &Arc<Self>,
        sha256: String,
        scope_key: String,
        config: Vec<u8>,
        method: String,
        path: String,
        query: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        limits: SbpfLimits,
    ) -> Result<HttpExecResult> {
        let _permit =
            self.concurrency
                .clone()
                .try_acquire_owned()
                .map_err(|_| SbpfError::Overloaded {
                    limit: self.budget.max_concurrent_invokes,
                })?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let meta = HttpInputMeta {
                method: &method,
                path: &path,
                query: &query,
                headers: &headers,
            };
            this.execute_http_sync(&sha256, &scope_key, &config, &meta, &body, &limits)
        })
        .await
        .map_err(|e| SbpfError::Trap(format!("worker join error: {e}")))?
    }

    pub fn execute_stream_frame_sync(
        &self,
        sha256: &str,
        scope_key: &str,
        config: &[u8],
        meta: &StreamInputMeta<'_>,
        payload: &[u8],
        limits: &SbpfLimits,
    ) -> Result<StreamExecResult> {
        let input = encode_stream_input(config, meta, payload, 0)?;
        let exe = self.get_module(sha256)?;
        let (cu_used, logs, output_bytes, _status, _headers, ret) =
            self.run_raw(exe, scope_key, &input, limits)?;
        let verdict = match ret {
            0 => StreamVerdict::Pass,
            1 => StreamVerdict::Drop,
            2 => StreamVerdict::Emit(Bytes::from(output_bytes)),
            other => StreamVerdict::Error(other),
        };
        Ok(StreamExecResult {
            verdict,
            cu_used,
            logs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_stream_frame(
        self: &Arc<Self>,
        sha256: String,
        scope_key: String,
        config: Vec<u8>,
        slot: u64,
        seq_no: u64,
        origin_ts_ms: i64,
        payload_kind: u32,
        frame_flags: u32,
        feed_id: String,
        payload: Vec<u8>,
        limits: SbpfLimits,
    ) -> Result<StreamExecResult> {
        let _permit =
            self.concurrency
                .clone()
                .try_acquire_owned()
                .map_err(|_| SbpfError::Overloaded {
                    limit: self.budget.max_concurrent_invokes,
                })?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let meta = StreamInputMeta {
                slot,
                seq_no,
                origin_ts_ms,
                payload_kind,
                frame_flags,
                feed_id: &feed_id,
            };
            this.execute_stream_frame_sync(&sha256, &scope_key, &config, &meta, &payload, &limits)
        })
        .await
        .map_err(|e| SbpfError::Trap(format!("worker join error: {e}")))?
    }

    #[allow(clippy::type_complexity)]
    fn run_raw(
        &self,
        exe: Arc<Executable<PipeContextObject>>,
        scope_key: &str,
        input: &[u8],
        limits: &SbpfLimits,
    ) -> Result<(u64, Vec<String>, Vec<u8>, u16, Vec<(String, String)>, u64)> {
        let config = exe.get_config();
        let sbpf_version = exe.get_sbpf_version();
        let stack_len = config.stack_size().max(DEFAULT_STACK_FRAME_SIZE);
        let mut stack = vec![0u8; stack_len];
        let mut heap = vec![0u8; DEFAULT_HEAP_BYTES];
        let input_buf = input.to_vec();

        let [ro_region, bytecode_region] = exe.get_ro_regions();
        let regions = vec![
            ro_region,
            bytecode_region,
            MemoryRegion::new(stack.as_mut_slice() as *mut [u8], ebpf::MM_STACK_START),
            MemoryRegion::new(heap.as_mut_slice() as *mut [u8], ebpf::MM_HEAP_START),
            MemoryRegion::new(input_buf.as_slice() as *const [u8], ebpf::MM_INPUT_START),
        ];

        let mapping = unsafe { MemoryMapping::from_regions(regions, config, sbpf_version) }
            .map_err(|e| SbpfError::Trap(format!("memory mapping: {e}")))?;

        let deadline = Instant::now() + limits.wall_timeout();
        let mut ctx = PipeContextObject::new(
            limits.max_cu,
            deadline,
            mapping,
            self.map_store.clone(),
            scope_key.to_owned(),
            limits.max_map_bytes,
            limits.max_output_bytes,
            limits.capture_logs,
        );

        let mut vm = EbpfVm::new(self.loader.clone(), sbpf_version, &mut ctx, stack_len);
        // Set r1 = MM_INPUT_START, r2 = input.len()
        vm.registers[1] = ebpf::MM_INPUT_START;
        vm.registers[2] = input_buf.len() as u64;

        let mut mode = ExecutionMode::Interpreted;
        let mut call_frames = vec![CallFrame::default(); config.max_call_depth];
        let (_insn_count, result) = vm.execute_program(&exe, &mut mode, &mut call_frames);

        // Make sure vm borrows are released before reading ctx.
        drop(vm);

        if ctx.timed_out {
            return Err(SbpfError::Timeout {
                timeout_ms: limits.wall_timeout_ms,
            });
        }

        let cu_used = ctx.cu_used();
        match result {
            ProgramResult::Ok(code) => Ok((
                cu_used,
                ctx.logs,
                ctx.output,
                ctx.http_status,
                ctx.http_headers,
                code,
            )),
            ProgramResult::Err(err) => {
                let msg = format!("{err}");
                if ctx.remaining_cu_is_exhausted()
                    || msg.contains("compute unit limit")
                    || msg.contains("ExceededMaxInstructions")
                {
                    Err(SbpfError::CuLimitExceeded {
                        limit: limits.max_cu,
                    })
                } else {
                    Err(SbpfError::Trap(msg))
                }
            }
        }
    }
}

impl PipeContextObject {
    pub(crate) fn remaining_cu_is_exhausted(&self) -> bool {
        solana_sbpf::vm::ContextObject::get_remaining(self) == 0
    }
}
