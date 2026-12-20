//! Post-quantum cryptographic primitives shared across Pipe CLI, `pipe-bittorrent`,
//! `pipe-edge`, and `pipe-transports`.
//!
//! - [`tls`]: `aws-lc-rs`-backed `rustls` `CryptoProvider` strictly preferring hybrid
//!   post-quantum key exchange (`X25519MLKEM768`, `SECP256R1MLKEM768`) and 256-bit-only
//!   AEAD cipher suites (`AES-256-GCM`, `ChaCha20-Poly1305`) with all `AES-128` removed.
//! - [`mldsa`]: NIST FIPS 204 `ML-DSA-65` and `ML-DSA-87` detached signatures and
//!   deterministic domain-separated seed derivation bit-for-bit compatible with Lattice's
//!   `lattice-control-plane-api::pq_sig`.

pub mod mldsa;
pub mod tls;

/// Hardware-accelerated SHA-256 via `aws-lc-rs` (ARMv8 Crypto Extensions / x86 SHA-NI & AVX2).
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Hardware-accelerated 3-part SHA-512 via `aws-lc-rs` (ARMv8 SHA-512 / x86 AVX2), used for
/// Ed25519 `H(R || A || M)` batch verification without intermediate concatenation buffers.
#[inline]
pub fn sha512_3(a: &[u8], b: &[u8], c: &[u8]) -> [u8; 64] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA512);
    ctx.update(a);
    ctx.update(b);
    ctx.update(c);
    let digest = ctx.finish();
    let mut out = [0u8; 64];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Hardware-accelerated streaming SHA-256 hasher via `aws-lc-rs`.
pub struct Sha256Hasher {
    ctx: aws_lc_rs::digest::Context,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    #[inline]
    pub fn new() -> Self {
        Self {
            ctx: aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    #[inline]
    pub fn finalize(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}
