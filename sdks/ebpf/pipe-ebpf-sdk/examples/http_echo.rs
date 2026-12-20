//! Example HTTP echo program using `pipe-ebpf-sdk`.
//!
//! Compile for Solana sBPF (`cargo build-sbf`) or use `pipe programs deploy --lean`.
#![no_std]
#![no_main]

use pipe_ebpf_sdk::{set_output, Envelope};

#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *const u8, input_len: u64) -> u64 {
    let slice = core::slice::from_raw_parts(input, input_len as usize);
    let Some(env) = Envelope::parse(slice) else {
        return 1;
    };
    let _ = set_output(env.payload);
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
