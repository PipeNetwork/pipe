//! Solana syscalls for SBPF v3, the only version mainnet still accepts in deployments (SIMD-0500).
//!
//! Programs before v3 named their syscalls and the loader linked them. In v3 a syscall is a call to
//! a fixed number: the murmur3 hash of its name.

/// The number of the syscall `name`: murmur3 (32 bits, seed 0).
pub const fn syscall_number(name: &str) -> u32 {
    let bytes = name.as_bytes();
    let mut hash = 0u32;
    let mut i = 0;
    while i < bytes.len() {
        let mut word = 0u32;
        let mut n = 0;
        while n < 4 && i + n < bytes.len() {
            word |= (bytes[i + n] as u32) << (8 * n);
            n += 1;
        }
        hash ^= word
            .wrapping_mul(0xcc9e_2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b87_3593);
        if n == 4 {
            hash = hash
                .rotate_left(13)
                .wrapping_mul(5)
                .wrapping_add(0xe654_6b64);
        }
        i += n;
    }
    hash ^= bytes.len() as u32;
    hash = (hash ^ (hash >> 16)).wrapping_mul(0x85eb_ca6b);
    hash = (hash ^ (hash >> 13)).wrapping_mul(0xc2b2_ae35);
    hash ^ (hash >> 16)
}

/// Declare syscalls the way an `extern "C"` block would.
#[cfg(target_os = "solana")]
#[macro_export]
macro_rules! solana_syscalls {
    ($(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty;)*) => {$(
        #[inline(always)]
        unsafe fn $name($($arg: $ty),*) -> $ret {
            // An enum, so that the number is computed at compile time and the call is direct.
            #[repr(usize)]
            enum Number {
                Value = $crate::syscalls::syscall_number(stringify!($name)) as usize,
            }
            let syscall: extern "C" fn($($ty),*) -> $ret = core::mem::transmute(Number::Value);
            syscall($($arg),*)
        }
    )*};
}

#[cfg(test)]
mod tests {
    use super::syscall_number;

    /// Numbers from Solana's own tests and documentation.
    #[test]
    fn syscall_numbers_match_the_runtime() {
        assert_eq!(syscall_number("abort"), 0xb6fc_1a11);
        assert_eq!(syscall_number("sol_panic_"), 0x6860_93bb);
        assert_eq!(syscall_number("sol_log_"), 0x2075_59bd);
        assert_eq!(syscall_number("sol_invoke_signed_c"), 0xa22b_9c85);
    }
}
