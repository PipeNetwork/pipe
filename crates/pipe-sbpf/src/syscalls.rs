use crate::abi::parse_http_meta_output;
use crate::limits::{
    MAX_DEBUG_LOGS, MAX_HTTP_HEADER_BYTES, MAX_LOG_LINE_BYTES, MAX_MAP_KEY_BYTES,
    MAX_MAP_VALUE_BYTES,
};
use crate::map::ProgramMapStore;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use sha2::{Digest as _, Sha256};
use solana_sbpf::{
    declare_builtin_function,
    ebpf::hash_symbol_name,
    error::EbpfError,
    memory_region::{AccessType, MemoryMapping},
    program::{BuiltinProgram, SBPFVersion},
    vm::{Config, ContextObject},
};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const MAX_SYSCALL_COUNT: usize = 16;

/// Exact `pipe-sbpf-v1` syscall allowlist. No host FS, no networking, no `pipe-wasm` access.
pub const ALLOWED_SYSCALL_NAMES: [&str; MAX_SYSCALL_COUNT] = [
    "pipe_set_output",
    "pipe_set_http_meta",
    "pipe_map_get",
    "pipe_map_put",
    "pipe_map_del",
    "pipe_now_ms",
    "pipe_log",
    "pipe_sha256",
    "pipe_blake3",
    "pipe_ed25519_verify",
    "abort",
    "sol_panic_",
    "sol_memcpy_",
    "sol_memmove_",
    "sol_memset_",
    "sol_memcmp_",
];

pub fn allowed_syscall_hashes() -> &'static HashSet<u32> {
    static SET: OnceLock<HashSet<u32>> = OnceLock::new();
    SET.get_or_init(|| {
        ALLOWED_SYSCALL_NAMES
            .iter()
            .map(|n| hash_symbol_name(n.as_bytes()))
            .collect()
    })
}

/// Deterministic base CU costs for syscalls.
const CU_BASE: u64 = 100;
const CU_SHA256_BASE: u64 = 85;
const CU_BLAKE3_BASE: u64 = 65;
const CU_ED25519_VERIFY: u64 = 2_000;
const CU_MAP_GET_BASE: u64 = 150;
const CU_MAP_PUT_BASE: u64 = 250;
const CU_MAP_DEL_BASE: u64 = 100;

/// Per-invocation VM context passed into every `pipe-sbpf-v1` syscall.
pub struct PipeContextObject {
    remaining_cu: u64,
    initial_cu: u64,
    deadline: Instant,
    pub timed_out: bool,
    pub mapping: MemoryMapping,
    pub map_store: Arc<ProgramMapStore>,
    pub scope_key: String,
    pub max_map_bytes: usize,
    pub max_output_bytes: usize,
    pub capture_logs: bool,
    pub output: Vec<u8>,
    pub http_status: u16,
    pub http_headers: Vec<(String, String)>,
    pub logs: Vec<String>,
    pub now_ms: i64,
}

impl PipeContextObject {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_cu: u64,
        deadline: Instant,
        mapping: MemoryMapping,
        map_store: Arc<ProgramMapStore>,
        scope_key: String,
        max_map_bytes: usize,
        max_output_bytes: usize,
        capture_logs: bool,
    ) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        Self {
            remaining_cu: max_cu,
            initial_cu: max_cu,
            deadline,
            timed_out: false,
            mapping,
            map_store,
            scope_key,
            max_map_bytes,
            max_output_bytes,
            capture_logs,
            output: Vec::new(),
            http_status: 200,
            http_headers: Vec::new(),
            logs: Vec::new(),
            now_ms,
        }
    }

    pub fn cu_used(&self) -> u64 {
        self.initial_cu.saturating_sub(self.remaining_cu)
    }

    fn charge(&mut self, cost: u64) -> Result<(), Box<dyn std::error::Error>> {
        if Instant::now() >= self.deadline {
            self.timed_out = true;
            self.remaining_cu = 0;
            return Err("execution deadline exceeded".into());
        }
        if self.remaining_cu < cost {
            self.remaining_cu = 0;
            return Err("compute unit limit exceeded".into());
        }
        self.remaining_cu -= cost;
        Ok(())
    }

    fn read_bytes(
        &mut self,
        vm_addr: u64,
        len: u64,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let buf = Result::from(self.mapping.map(AccessType::Load, vm_addr, len))?;
        let slice = unsafe { &*buf.ptr() };
        Ok(slice.to_vec())
    }

    fn write_bytes(&mut self, vm_addr: u64, data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        if data.is_empty() {
            return Ok(());
        }
        let buf = Result::from(
            self.mapping
                .map(AccessType::Store, vm_addr, data.len() as u64),
        )?;
        let dst = unsafe { &mut *buf.ptr_mut() };
        dst.copy_from_slice(data);
        Ok(())
    }
}

impl ContextObject for PipeContextObject {
    fn consume(&mut self, amount: u64) {
        if Instant::now() >= self.deadline {
            self.timed_out = true;
            self.remaining_cu = 0;
            return;
        }
        self.remaining_cu = self.remaining_cu.saturating_sub(amount);
    }

    fn get_remaining(&self) -> u64 {
        self.remaining_cu
    }

    fn active_mapping(&mut self) -> &mut MemoryMapping {
        &mut self.mapping
    }
}

declare_builtin_function!(
    SysSetOutput,
    fn rust(
        ctx: &mut PipeContextObject,
        ptr: u64,
        len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_BASE.saturating_add(len / 8))?;
        if len as usize > ctx.max_output_bytes {
            return Ok(1);
        }
        let data = ctx.read_bytes(ptr, len)?;
        ctx.output = data;
        Ok(0)
    }
);

declare_builtin_function!(
    SysSetHttpMeta,
    fn rust(
        ctx: &mut PipeContextObject,
        ptr: u64,
        len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_BASE.saturating_add(len / 8))?;
        if len as usize > MAX_HTTP_HEADER_BYTES + 256 {
            return Ok(1);
        }
        let raw = ctx.read_bytes(ptr, len)?;
        let Some((status, headers)) = parse_http_meta_output(&raw) else {
            return Ok(1);
        };
        ctx.http_status = status;
        ctx.http_headers = headers;
        Ok(0)
    }
);

declare_builtin_function!(
    SysMapGet,
    fn rust(
        ctx: &mut PipeContextObject,
        k_ptr: u64,
        k_len: u64,
        out_ptr: u64,
        out_cap: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_MAP_GET_BASE.saturating_add(k_len))?;
        if k_len == 0 || k_len as usize > MAX_MAP_KEY_BYTES {
            return Ok(u64::MAX);
        }
        let key = ctx.read_bytes(k_ptr, k_len)?;
        let Some(val) = ctx.map_store.get(&ctx.scope_key, &key) else {
            return Ok(u64::MAX);
        };
        ctx.charge((val.len() as u64) / 8)?;
        if val.len() > out_cap as usize {
            return Ok(u64::MAX);
        }
        ctx.write_bytes(out_ptr, &val)?;
        Ok(val.len() as u64)
    }
);

declare_builtin_function!(
    SysMapPut,
    fn rust(
        ctx: &mut PipeContextObject,
        k_ptr: u64,
        k_len: u64,
        v_ptr: u64,
        v_len: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(
            CU_MAP_PUT_BASE
                .saturating_add(k_len)
                .saturating_add(v_len / 4),
        )?;
        if k_len == 0 || k_len as usize > MAX_MAP_KEY_BYTES || v_len as usize > MAX_MAP_VALUE_BYTES
        {
            return Ok(1);
        }
        let key = ctx.read_bytes(k_ptr, k_len)?;
        let val = ctx.read_bytes(v_ptr, v_len)?;
        let ok = ctx
            .map_store
            .put(&ctx.scope_key, &key, &val, ctx.max_map_bytes);
        Ok(if ok { 0 } else { 1 })
    }
);

declare_builtin_function!(
    SysMapDel,
    fn rust(
        ctx: &mut PipeContextObject,
        k_ptr: u64,
        k_len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_MAP_DEL_BASE.saturating_add(k_len))?;
        if k_len == 0 || k_len as usize > MAX_MAP_KEY_BYTES {
            return Ok(1);
        }
        let key = ctx.read_bytes(k_ptr, k_len)?;
        Ok(if ctx.map_store.del(&ctx.scope_key, &key) {
            0
        } else {
            1
        })
    }
);

declare_builtin_function!(
    SysNowMs,
    fn rust(
        ctx: &mut PipeContextObject,
        _a1: u64,
        _a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_BASE)?;
        Ok(ctx.now_ms as u64)
    }
);

declare_builtin_function!(
    SysLog,
    fn rust(
        ctx: &mut PipeContextObject,
        ptr: u64,
        len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let clamped = len.min(MAX_LOG_LINE_BYTES as u64);
        ctx.charge(CU_BASE.saturating_add(clamped))?;
        if ctx.capture_logs && ctx.logs.len() < MAX_DEBUG_LOGS {
            let bytes = ctx.read_bytes(ptr, clamped)?;
            ctx.logs.push(String::from_utf8_lossy(&bytes).into_owned());
        }
        Ok(0)
    }
);

declare_builtin_function!(
    SysSha256,
    fn rust(
        ctx: &mut PipeContextObject,
        in_ptr: u64,
        in_len: u64,
        out_ptr: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_SHA256_BASE.saturating_add(in_len / 4))?;
        let input = ctx.read_bytes(in_ptr, in_len)?;
        let digest = Sha256::digest(&input);
        ctx.write_bytes(out_ptr, &digest)?;
        Ok(0)
    }
);

declare_builtin_function!(
    SysBlake3,
    fn rust(
        ctx: &mut PipeContextObject,
        in_ptr: u64,
        in_len: u64,
        out_ptr: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_BLAKE3_BASE.saturating_add(in_len / 8))?;
        let input = ctx.read_bytes(in_ptr, in_len)?;
        let digest = blake3::hash(&input);
        ctx.write_bytes(out_ptr, digest.as_bytes())?;
        Ok(0)
    }
);

declare_builtin_function!(
    SysEd25519Verify,
    fn rust(
        ctx: &mut PipeContextObject,
        pk_ptr: u64,
        sig_ptr: u64,
        msg_ptr: u64,
        msg_len: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(CU_ED25519_VERIFY.saturating_add(msg_len / 4))?;
        let pk_bytes = ctx.read_bytes(pk_ptr, 32)?;
        let sig_bytes = ctx.read_bytes(sig_ptr, 64)?;
        let msg = ctx.read_bytes(msg_ptr, msg_len)?;
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return Ok(1);
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return Ok(1);
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return Ok(1);
        };
        let sig = Signature::from_bytes(&sig_arr);
        Ok(if vk.verify(&msg, &sig).is_ok() { 0 } else { 1 })
    }
);

declare_builtin_function!(
    SysAbort,
    fn rust(
        _ctx: &mut PipeContextObject,
        _a1: u64,
        _a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        Err("program called abort()".into())
    }
);

declare_builtin_function!(
    SysPanic,
    fn rust(
        ctx: &mut PipeContextObject,
        file_ptr: u64,
        file_len: u64,
        line: u64,
        col: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let clamped = file_len.min(MAX_LOG_LINE_BYTES as u64);
        if ctx.capture_logs && ctx.logs.len() < MAX_DEBUG_LOGS {
            if let Ok(bytes) = ctx.read_bytes(file_ptr, clamped) {
                let s = String::from_utf8_lossy(&bytes);
                ctx.logs.push(format!("panic at {s}:{line}:{col}"));
            }
        }
        Err(format!("program panicked at line {line}:{col}").into())
    }
);

declare_builtin_function!(
    SysMemcpy,
    fn rust(
        ctx: &mut PipeContextObject,
        dst_addr: u64,
        src_addr: u64,
        n: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(10u64.saturating_add(n / 8))?;
        if n == 0 {
            return Ok(0);
        }
        let src = ctx.read_bytes(src_addr, n)?;
        ctx.write_bytes(dst_addr, &src)?;
        Ok(0)
    }
);

declare_builtin_function!(
    SysMemmove,
    fn rust(
        ctx: &mut PipeContextObject,
        dst_addr: u64,
        src_addr: u64,
        n: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(10u64.saturating_add(n / 8))?;
        if n == 0 {
            return Ok(0);
        }
        let src = ctx.read_bytes(src_addr, n)?;
        ctx.write_bytes(dst_addr, &src)?;
        Ok(0)
    }
);

declare_builtin_function!(
    SysMemset,
    fn rust(
        ctx: &mut PipeContextObject,
        dst_addr: u64,
        val: u64,
        n: u64,
        _a4: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(10u64.saturating_add(n / 8))?;
        if n == 0 {
            return Ok(0);
        }
        let buf = Result::from(ctx.mapping.map(AccessType::Store, dst_addr, n))?;
        let dst = unsafe { &mut *buf.ptr_mut() };
        dst.fill(val as u8);
        Ok(0)
    }
);

declare_builtin_function!(
    SysMemcmp,
    fn rust(
        ctx: &mut PipeContextObject,
        s1_addr: u64,
        s2_addr: u64,
        n: u64,
        res_addr: u64,
        _a5: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        ctx.charge(10u64.saturating_add(n / 8))?;
        let s1 = ctx.read_bytes(s1_addr, n)?;
        let s2 = ctx.read_bytes(s2_addr, n)?;
        let mut diff: i32 = 0;
        for (a, b) in s1.iter().zip(s2.iter()) {
            if a != b {
                diff = (*a as i32) - (*b as i32);
                break;
            }
        }
        ctx.write_bytes(res_addr, &diff.to_le_bytes())?;
        Ok(0)
    }
);

/// Build the strict `pipe-sbpf-v1` loader config (interpreter-only, strict ELF/syscall checks).
pub fn build_sbpf_config() -> Config {
    Config {
        max_call_depth: crate::limits::DEFAULT_MAX_CALL_DEPTH,
        stack_frame_size: crate::limits::DEFAULT_STACK_FRAME_SIZE,
        instruction_meter_checkpoint_distance: 1000,
        enable_symbol_and_section_labels: false,
        reject_broken_elfs: true,
        reject_unregistered_static_syscalls: true,
        noop_instruction_rate: 0,
        aligned_memory_mapping: false,
        enabled_sbpf_versions: SBPFVersion::V0..=SBPFVersion::V3,
        ..Config::default()
    }
}

/// Build the shared `BuiltinProgram` exposing strictly the `pipe-sbpf-v1` syscall allowlist.
pub fn build_loader() -> Result<Arc<BuiltinProgram<PipeContextObject>>, EbpfError> {
    let mut loader = BuiltinProgram::new_loader(build_sbpf_config());
    loader.register_definition::<SysSetOutput>("pipe_set_output")?;
    loader.register_definition::<SysSetHttpMeta>("pipe_set_http_meta")?;
    loader.register_definition::<SysMapGet>("pipe_map_get")?;
    loader.register_definition::<SysMapPut>("pipe_map_put")?;
    loader.register_definition::<SysMapDel>("pipe_map_del")?;
    loader.register_definition::<SysNowMs>("pipe_now_ms")?;
    loader.register_definition::<SysLog>("pipe_log")?;
    loader.register_definition::<SysSha256>("pipe_sha256")?;
    loader.register_definition::<SysBlake3>("pipe_blake3")?;
    loader.register_definition::<SysEd25519Verify>("pipe_ed25519_verify")?;
    loader.register_definition::<SysAbort>("abort")?;
    loader.register_definition::<SysPanic>("sol_panic_")?;
    loader.register_definition::<SysMemcpy>("sol_memcpy_")?;
    loader.register_definition::<SysMemmove>("sol_memmove_")?;
    loader.register_definition::<SysMemset>("sol_memset_")?;
    loader.register_definition::<SysMemcmp>("sol_memcmp_")?;
    Ok(Arc::new(loader))
}
