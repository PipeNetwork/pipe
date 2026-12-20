//! Minimal `#![no_std]` SDK for writing Pipe Network customer sBPF programs (`pipe-sbpf-v1`).
//!
//! Build with `cargo build-sbf` (or any target emitting Solana sBPF ELF `.so` binaries),
//! then deploy via `pipe programs deploy <NAME> --trigger http|stream --elf <file.so>`.
#![no_std]

pub const INPUT_MAGIC: u32 = 0x5049_5045;
pub const ABI_VERSION: u32 = 1;
pub const TRIGGER_HTTP: u32 = 1;
pub const TRIGGER_SOLANA_STREAM: u32 = 2;
pub const INPUT_HEADER_LEN: usize = 32;

/// Stream frame verdicts returned from the program entrypoint (`u64`).
pub const VERDICT_PASS: u64 = 0;
pub const VERDICT_DROP: u64 = 1;
pub const VERDICT_EMIT: u64 = 2;

extern "C" {
    pub fn pipe_set_output(ptr: *const u8, len: u64) -> u64;
    pub fn pipe_set_http_meta(ptr: *const u8, len: u64) -> u64;
    pub fn pipe_map_get(k_ptr: *const u8, k_len: u64, out_ptr: *mut u8, out_cap: u64) -> u64;
    pub fn pipe_map_put(k_ptr: *const u8, k_len: u64, v_ptr: *const u8, v_len: u64) -> u64;
    pub fn pipe_map_del(k_ptr: *const u8, k_len: u64) -> u64;
    pub fn pipe_now_ms() -> u64;
    pub fn pipe_log(ptr: *const u8, len: u64) -> u64;
    pub fn pipe_sha256(in_ptr: *const u8, in_len: u64, out32_ptr: *mut u8) -> u64;
    pub fn pipe_blake3(in_ptr: *const u8, in_len: u64, out32_ptr: *mut u8) -> u64;
    pub fn pipe_ed25519_verify(
        pk32_ptr: *const u8,
        sig64_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: u64,
    ) -> u64;
}

/// Parsed view over the `pipe-sbpf-v1` input envelope mapped at `r1` (`len = r2`).
pub struct Envelope<'a> {
    pub trigger_kind: u32,
    pub flags: u32,
    pub config: &'a [u8],
    pub meta: &'a [u8],
    pub payload: &'a [u8],
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

impl<'a> Envelope<'a> {
    /// Parse the canonical envelope from raw input slice.
    pub fn parse(input: &'a [u8]) -> Option<Self> {
        if input.len() < INPUT_HEADER_LEN {
            return None;
        }
        if read_u32_le(input, 0) != INPUT_MAGIC || read_u32_le(input, 4) != ABI_VERSION {
            return None;
        }
        let trigger_kind = read_u32_le(input, 8);
        let flags = read_u32_le(input, 12);
        let config_len = read_u32_le(input, 16) as usize;
        let meta_len = read_u32_le(input, 20) as usize;
        let payload_len = read_u32_le(input, 24) as usize;

        let config_start = INPUT_HEADER_LEN;
        let meta_start = config_start.checked_add(config_len)?;
        let payload_start = meta_start.checked_add(meta_len)?;
        let end = payload_start.checked_add(payload_len)?;
        if end > input.len() {
            return None;
        }
        Some(Self {
            trigger_kind,
            flags,
            config: &input[config_start..meta_start],
            meta: &input[meta_start..payload_start],
            payload: &input[payload_start..end],
        })
    }
}

#[inline]
pub fn set_output(bytes: &[u8]) -> bool {
    unsafe { pipe_set_output(bytes.as_ptr(), bytes.len() as u64) == 0 }
}

#[inline]
pub fn log(msg: &str) {
    unsafe {
        let _ = pipe_log(msg.as_ptr(), msg.len() as u64);
    }
}

#[inline]
pub fn now_ms() -> i64 {
    unsafe { pipe_now_ms() as i64 }
}

#[inline]
pub fn map_put(key: &[u8], value: &[u8]) -> bool {
    unsafe { pipe_map_put(key.as_ptr(), key.len() as u64, value.as_ptr(), value.len() as u64) == 0 }
}

#[inline]
pub fn map_get<'a>(key: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    let n = unsafe { pipe_map_get(key.as_ptr(), key.len() as u64, out.as_mut_ptr(), out.len() as u64) };
    if n == u64::MAX || (n as usize) > out.len() {
        None
    } else {
        Some(&out[..n as usize])
    }
}

#[inline]
pub fn map_del(key: &[u8]) -> bool {
    unsafe { pipe_map_del(key.as_ptr(), key.len() as u64) == 0 }
}

#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe {
        let _ = pipe_sha256(data.as_ptr(), data.len() as u64, out.as_mut_ptr());
    }
    out
}

#[inline]
pub fn blake3(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe {
        let _ = pipe_blake3(data.as_ptr(), data.len() as u64, out.as_mut_ptr());
    }
    out
}

#[inline]
pub fn ed25519_verify(pubkey: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
    unsafe {
        pipe_ed25519_verify(pubkey.as_ptr(), sig.as_ptr(), msg.as_ptr(), msg.len() as u64) == 0
    }
}
