//! Example Solana stream filter using `pipe-ebpf-sdk`.
//!
//! Drops payloads beginning with `0x00`; emits a 32-byte SHA-256 digest when
//! `payload[0] == b'!'`; otherwise passes the original `SignedFrame` untouched.
#![no_std]
#![no_main]

use pipe_ebpf_sdk::{set_output, sha256, Envelope, VERDICT_DROP, VERDICT_EMIT, VERDICT_PASS};

#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *const u8, input_len: u64) -> u64 {
    let slice = core::slice::from_raw_parts(input, input_len as usize);
    let Some(env) = Envelope::parse(slice) else {
        return VERDICT_PASS;
    };
    match env.payload.first().copied() {
        Some(0x00) => VERDICT_DROP,
        Some(b'!') => {
            let digest = sha256(env.payload);
            let _ = set_output(&digest);
            VERDICT_EMIT
        }
        _ => VERDICT_PASS,
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
