//! Exact BN254 scalar field (`Fr`, modulus `p`) and base field (`Fq`, modulus `q`)
//! arithmetic with canonical 32-byte big-endian encoding matching Lean 4 `AnonRing.Field`
//! and Solana's `alt_bn128` syscall ABI bit-for-bit.

use core::fmt;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// BN254 scalar field modulus `p = r` (254-bit prime, little-endian `[u64; 4]`).
/// `21888242871839275222246405745257275088548364400416034343698204186575808495617`
pub const FR_MODULUS_LIMBS: [u64; 4] = [
    0x43e1f593f0000001,
    0x2833e84879b97091,
    0xb85045b68181585d,
    0x30644e72e131a029,
];

/// BN254 scalar field modulus `p = r` in canonical 32-byte big-endian format.
pub const FR_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// BN254 base field modulus `q` (for G1/G2 curve coordinates in `alt_bn128` verifier).
/// `21888242871839275222246405745257275088696311157297823662689037894645226208583`
pub const FQ_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

/// `p - 2` in little-endian limbs for Fermat inversion `a^(p-2) mod p`.
const FR_MODULUS_MINUS_2: [u64; 4] = [
    0x43e1f593efffffff,
    0x2833e84879b97091,
    0xb85045b68181585d,
    0x30644e72e131a029,
];

/// `R^2 mod p` where `R = 2^256`, for exact Montgomery multiplication.
const FR_R2: [u64; 4] = [
    0x1bb8e645ae216da7,
    0x53fe3ab1e35c59e3,
    0x8c49833d53bb8085,
    0x0216d0b17f4e44a5,
];

/// `-p^(-1) mod 2^64`.
const FR_INV: u64 = 0xc2e1f593efffffff;

/// Strictly compare two 32-byte big-endian unsigned integers in constant time: returns `true` iff `a < b`.
/// Uses `subtle::ConditionallySelectable` barriers to prevent LLVM from lowering masks back to branches.
#[inline]
pub fn lt_be_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut decided = 0u8;
    let mut less = 0u8;
    for i in 0..32 {
        let lt = (((a[i] as u16).wrapping_sub(b[i] as u16)) >> 8) as u8 & 1;
        let gt = (((b[i] as u16).wrapping_sub(a[i] as u16)) >> 8) as u8 & 1;
        let undec = Choice::from(1u8 ^ decided);
        less = u8::conditional_select(&less, &lt, undec);
        let d = lt | gt;
        decided = u8::conditional_select(&decided, &1u8, Choice::from(d));
    }
    less == 1
}

/// Returns `true` iff `bytes` is a canonical big-endian BN254 scalar field element `< p`.
#[inline]
pub fn is_canonical_fr_be(bytes: &[u8; 32]) -> bool {
    lt_be_32(bytes, &FR_MODULUS_BE)
}

/// Returns `true` iff `bytes` is a canonical big-endian BN254 base field element `< q`.
#[inline]
pub fn is_canonical_fq_be(bytes: &[u8; 32]) -> bool {
    lt_be_32(bytes, &FQ_MODULUS_BE)
}

/// Compare two little-endian `[u64; 4]` values in constant time: returns `true` iff `a < b`.
#[inline]
const fn lt_limbs(a: [u64; 4], b: [u64; 4]) -> bool {
    let (_, b0) = sbb(a[0], b[0], 0);
    let (_, b1) = sbb(a[1], b[1], b0);
    let (_, b2) = sbb(a[2], b[2], b1);
    let (_, b3) = sbb(a[3], b[3], b2);
    b3 == 1
}

/// Subtract `b` from `a`, returning `(diff, borrow)`.
#[inline]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let ret = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (ret as u64, (ret >> 127) as u64)
}

/// Add `a + b + carry`, returning `(sum, carry)`.
#[inline]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let ret = (a as u128) + (b as u128) + (carry as u128);
    (ret as u64, (ret >> 64) as u64)
}

/// Multiply-accumulate `a + b * c + carry`, returning `(lo, hi)`.
#[inline]
const fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let ret = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (ret as u64, (ret >> 64) as u64)
}

/// Reduce a 4-limb value in `[0, 2*p)` into `[0, p)` (const helper for compile-time constants).
#[inline]
const fn sub_modulus_if_ge_const(a: [u64; 4]) -> [u64; 4] {
    let (d0, b0) = sbb(a[0], FR_MODULUS_LIMBS[0], 0);
    let (d1, b1) = sbb(a[1], FR_MODULUS_LIMBS[1], b0);
    let (d2, b2) = sbb(a[2], FR_MODULUS_LIMBS[2], b1);
    let (d3, b3) = sbb(a[3], FR_MODULUS_LIMBS[3], b2);
    let mask = 0u64.wrapping_sub(b3);
    [
        (a[0] & mask) | (d0 & !mask),
        (a[1] & mask) | (d1 & !mask),
        (a[2] & mask) | (d2 & !mask),
        (a[3] & mask) | (d3 & !mask),
    ]
}

/// Reduce a 4-limb value in `[0, 2*p)` into `[0, p)` using `subtle::ConditionallySelectable` barriers.
#[inline]
fn sub_modulus_if_ge(a: [u64; 4]) -> [u64; 4] {
    let (d0, b0) = sbb(a[0], FR_MODULUS_LIMBS[0], 0);
    let (d1, b1) = sbb(a[1], FR_MODULUS_LIMBS[1], b0);
    let (d2, b2) = sbb(a[2], FR_MODULUS_LIMBS[2], b1);
    let (d3, b3) = sbb(a[3], FR_MODULUS_LIMBS[3], b2);
    let borrow = Choice::from(b3 as u8);
    [
        u64::conditional_select(&d0, &a[0], borrow),
        u64::conditional_select(&d1, &a[1], borrow),
        u64::conditional_select(&d2, &a[2], borrow),
        u64::conditional_select(&d3, &a[3], borrow),
    ]
}

/// Montgomery reduction of an 8-limb product `t < p * R` returning `t * R^(-1) mod p` (const helper).
#[inline]
const fn mont_reduce_const(t: [u64; 8]) -> [u64; 4] {
    let k = t[0].wrapping_mul(FR_INV);
    let (_, carry) = mac(t[0], k, FR_MODULUS_LIMBS[0], 0);
    let (r1, carry) = mac(t[1], k, FR_MODULUS_LIMBS[1], carry);
    let (r2, carry) = mac(t[2], k, FR_MODULUS_LIMBS[2], carry);
    let (r3, carry) = mac(t[3], k, FR_MODULUS_LIMBS[3], carry);
    let (r4, carry2) = adc(t[4], carry, 0);

    let k = r1.wrapping_mul(FR_INV);
    let (_, carry) = mac(r1, k, FR_MODULUS_LIMBS[0], 0);
    let (r2, carry) = mac(r2, k, FR_MODULUS_LIMBS[1], carry);
    let (r3, carry) = mac(r3, k, FR_MODULUS_LIMBS[2], carry);
    let (r4, carry) = mac(r4, k, FR_MODULUS_LIMBS[3], carry);
    let (r5, carry2) = adc(t[5], carry2, carry);

    let k = r2.wrapping_mul(FR_INV);
    let (_, carry) = mac(r2, k, FR_MODULUS_LIMBS[0], 0);
    let (r3, carry) = mac(r3, k, FR_MODULUS_LIMBS[1], carry);
    let (r4, carry) = mac(r4, k, FR_MODULUS_LIMBS[2], carry);
    let (r5, carry) = mac(r5, k, FR_MODULUS_LIMBS[3], carry);
    let (r6, carry2) = adc(t[6], carry2, carry);

    let k = r3.wrapping_mul(FR_INV);
    let (_, carry) = mac(r3, k, FR_MODULUS_LIMBS[0], 0);
    let (r4, carry) = mac(r4, k, FR_MODULUS_LIMBS[1], carry);
    let (r5, carry) = mac(r5, k, FR_MODULUS_LIMBS[2], carry);
    let (r6, carry) = mac(r6, k, FR_MODULUS_LIMBS[3], carry);
    let (r7, _) = adc(t[7], carry2, carry);

    sub_modulus_if_ge_const([r4, r5, r6, r7])
}

/// Montgomery reduction of an 8-limb product `t < p * R` returning `t * R^(-1) mod p` (constant-time).
#[inline]
fn mont_reduce(t: [u64; 8]) -> [u64; 4] {
    let k = t[0].wrapping_mul(FR_INV);
    let (_, carry) = mac(t[0], k, FR_MODULUS_LIMBS[0], 0);
    let (r1, carry) = mac(t[1], k, FR_MODULUS_LIMBS[1], carry);
    let (r2, carry) = mac(t[2], k, FR_MODULUS_LIMBS[2], carry);
    let (r3, carry) = mac(t[3], k, FR_MODULUS_LIMBS[3], carry);
    let (r4, carry2) = adc(t[4], carry, 0);

    let k = r1.wrapping_mul(FR_INV);
    let (_, carry) = mac(r1, k, FR_MODULUS_LIMBS[0], 0);
    let (r2, carry) = mac(r2, k, FR_MODULUS_LIMBS[1], carry);
    let (r3, carry) = mac(r3, k, FR_MODULUS_LIMBS[2], carry);
    let (r4, carry) = mac(r4, k, FR_MODULUS_LIMBS[3], carry);
    let (r5, carry2) = adc(t[5], carry2, carry);

    let k = r2.wrapping_mul(FR_INV);
    let (_, carry) = mac(r2, k, FR_MODULUS_LIMBS[0], 0);
    let (r3, carry) = mac(r3, k, FR_MODULUS_LIMBS[1], carry);
    let (r4, carry) = mac(r4, k, FR_MODULUS_LIMBS[2], carry);
    let (r5, carry) = mac(r5, k, FR_MODULUS_LIMBS[3], carry);
    let (r6, carry2) = adc(t[6], carry2, carry);

    let k = r3.wrapping_mul(FR_INV);
    let (_, carry) = mac(r3, k, FR_MODULUS_LIMBS[0], 0);
    let (r4, carry) = mac(r4, k, FR_MODULUS_LIMBS[1], carry);
    let (r5, carry) = mac(r5, k, FR_MODULUS_LIMBS[2], carry);
    let (r6, carry) = mac(r6, k, FR_MODULUS_LIMBS[3], carry);
    let (r7, _) = adc(t[7], carry2, carry);

    sub_modulus_if_ge([r4, r5, r6, r7])
}

/// Schoolbook 4×4 multiplication into 8 limbs.
#[inline]
const fn mul_wide(a: [u64; 4], b: [u64; 4]) -> [u64; 8] {
    let (r0, c) = mac(0, a[0], b[0], 0);
    let (r1, c) = mac(0, a[0], b[1], c);
    let (r2, c) = mac(0, a[0], b[2], c);
    let (r3, r4) = mac(0, a[0], b[3], c);

    let (r1, c) = mac(r1, a[1], b[0], 0);
    let (r2, c) = mac(r2, a[1], b[1], c);
    let (r3, c) = mac(r3, a[1], b[2], c);
    let (r4, r5) = mac(r4, a[1], b[3], c);

    let (r2, c) = mac(r2, a[2], b[0], 0);
    let (r3, c) = mac(r3, a[2], b[1], c);
    let (r4, c) = mac(r4, a[2], b[2], c);
    let (r5, r6) = mac(r5, a[2], b[3], c);

    let (r3, c) = mac(r3, a[3], b[0], 0);
    let (r4, c) = mac(r4, a[3], b[1], c);
    let (r5, c) = mac(r5, a[3], b[2], c);
    let (r6, r7) = mac(r6, a[3], b[3], c);

    [r0, r1, r2, r3, r4, r5, r6, r7]
}

/// Canonical BN254 scalar field element stored in normal `[0, p)` little-endian limbs.
/// Invariant: `self.0` is strictly `< p` at all times.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Zeroize)]
pub struct Fr(pub [u64; 4]);

impl Fr {
    pub const ZERO: Fr = Fr([0, 0, 0, 0]);
    pub const ONE: Fr = Fr([1, 0, 0, 0]);

    /// Construct from canonical little-endian limbs `< p`. Panics if `>= p`.
    #[inline]
    pub const fn from_limbs(limbs: [u64; 4]) -> Self {
        assert!(lt_limbs(limbs, FR_MODULUS_LIMBS), "Fr limb value >= p");
        Fr(limbs)
    }

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Fr([v, 0, 0, 0])
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Fr([v as u64, (v >> 64) as u64, 0, 0])
    }

    /// Construct from a decimal string, reducing mod `p` (for tests & vector parsing).
    pub fn from_decimal_str(s: &str) -> Option<Self> {
        let mut acc = Fr::ZERO;
        let ten = Fr::from_u64(10);
        for b in s.trim().bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            acc = acc.mul(ten).add(Fr::from_u64((b - b'0') as u64));
        }
        Some(acc)
    }

    /// Convert to canonical 32-byte big-endian encoding matching Lean 4 `encodeCanonical`.
    #[inline]
    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for limb in 0..4 {
            let bytes = self.0[3 - limb].to_be_bytes();
            out[limb * 8..(limb + 1) * 8].copy_from_slice(&bytes);
        }
        out
    }

    /// Strictly decode canonical 32-byte big-endian representation; rejects `>= p`.
    #[inline]
    pub fn from_be_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        if !is_canonical_fr_be(bytes) {
            return None;
        }
        let mut limbs = [0u64; 4];
        for (limb, slot) in limbs.iter_mut().enumerate() {
            let start = (3 - limb) * 8;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[start..start + 8]);
            *slot = u64::from_be_bytes(buf);
        }
        Some(Fr(limbs))
    }

    /// Decode arbitrary 32-byte big-endian value reduced mod `p` (for domain hashing of pubkeys).
    pub fn from_be_bytes_mod_order(bytes: &[u8; 32]) -> Self {
        let mut acc = Fr::ZERO;
        let two8 = Fr::from_u64(256);
        for &b in bytes {
            acc = acc.mul(two8).add(Fr::from_u64(b as u64));
        }
        acc
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    #[inline]
    pub const fn is_bool(self) -> bool {
        (self.0[0] == 0 || self.0[0] == 1) && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    #[inline]
    pub const fn fits_u64(self) -> bool {
        self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    #[inline]
    pub const fn to_u64_checked(self) -> Option<u64> {
        if self.fits_u64() {
            Some(self.0[0])
        } else {
            None
        }
    }

    #[inline]
    pub fn bit(self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    #[inline]
    pub const fn add(self, rhs: Fr) -> Fr {
        let (d0, c) = adc(self.0[0], rhs.0[0], 0);
        let (d1, c) = adc(self.0[1], rhs.0[1], c);
        let (d2, c) = adc(self.0[2], rhs.0[2], c);
        let (d3, _) = adc(self.0[3], rhs.0[3], c);
        Fr(sub_modulus_if_ge_const([d0, d1, d2, d3]))
    }

    /// Constant-time runtime addition using `subtle::ConditionallySelectable` barriers.
    #[inline]
    pub fn ct_add(self, rhs: Fr) -> Fr {
        let (d0, c) = adc(self.0[0], rhs.0[0], 0);
        let (d1, c) = adc(self.0[1], rhs.0[1], c);
        let (d2, c) = adc(self.0[2], rhs.0[2], c);
        let (d3, _) = adc(self.0[3], rhs.0[3], c);
        Fr(sub_modulus_if_ge([d0, d1, d2, d3]))
    }

    #[inline]
    pub const fn sub(self, rhs: Fr) -> Fr {
        let (d0, b) = sbb(self.0[0], rhs.0[0], 0);
        let (d1, b) = sbb(self.0[1], rhs.0[1], b);
        let (d2, b) = sbb(self.0[2], rhs.0[2], b);
        let (d3, b) = sbb(self.0[3], rhs.0[3], b);
        let (r0, c) = adc(d0, FR_MODULUS_LIMBS[0], 0);
        let (r1, c) = adc(d1, FR_MODULUS_LIMBS[1], c);
        let (r2, c) = adc(d2, FR_MODULUS_LIMBS[2], c);
        let (r3, _) = adc(d3, FR_MODULUS_LIMBS[3], c);
        let mask = 0u64.wrapping_sub(b);
        Fr([
            (d0 & !mask) | (r0 & mask),
            (d1 & !mask) | (r1 & mask),
            (d2 & !mask) | (r2 & mask),
            (d3 & !mask) | (r3 & mask),
        ])
    }

    #[inline]
    pub const fn neg(self) -> Fr {
        let (d0, b) = sbb(FR_MODULUS_LIMBS[0], self.0[0], 0);
        let (d1, b) = sbb(FR_MODULUS_LIMBS[1], self.0[1], b);
        let (d2, b) = sbb(FR_MODULUS_LIMBS[2], self.0[2], b);
        let (d3, _) = sbb(FR_MODULUS_LIMBS[3], self.0[3], b);
        let nonzero = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        let is_nz = (nonzero | nonzero.wrapping_neg()) >> 63;
        let mask = 0u64.wrapping_sub(is_nz);
        Fr([d0 & mask, d1 & mask, d2 & mask, d3 & mask])
    }

    /// Constant-time runtime subtraction using `subtle::ConditionallySelectable` barriers.
    #[inline]
    pub fn ct_sub(self, rhs: Fr) -> Fr {
        let (d0, b) = sbb(self.0[0], rhs.0[0], 0);
        let (d1, b) = sbb(self.0[1], rhs.0[1], b);
        let (d2, b) = sbb(self.0[2], rhs.0[2], b);
        let (d3, b) = sbb(self.0[3], rhs.0[3], b);
        let (r0, c) = adc(d0, FR_MODULUS_LIMBS[0], 0);
        let (r1, c) = adc(d1, FR_MODULUS_LIMBS[1], c);
        let (r2, c) = adc(d2, FR_MODULUS_LIMBS[2], c);
        let (r3, _) = adc(d3, FR_MODULUS_LIMBS[3], c);
        let borrow = Choice::from(b as u8);
        Fr::conditional_select(&Fr([d0, d1, d2, d3]), &Fr([r0, r1, r2, r3]), borrow)
    }

    /// Constant-time runtime negation using `subtle::ConditionallySelectable` barriers.
    #[inline]
    pub fn ct_neg(self) -> Fr {
        let (d0, b) = sbb(FR_MODULUS_LIMBS[0], self.0[0], 0);
        let (d1, b) = sbb(FR_MODULUS_LIMBS[1], self.0[1], b);
        let (d2, b) = sbb(FR_MODULUS_LIMBS[2], self.0[2], b);
        let (d3, _) = sbb(FR_MODULUS_LIMBS[3], self.0[3], b);
        let is_zero = self.ct_eq(&Fr::ZERO);
        Fr::conditional_select(&Fr([d0, d1, d2, d3]), &Fr::ZERO, is_zero)
    }

    /// Exact multiplication modulo `p` using Montgomery reduction (const helper).
    #[inline]
    pub const fn mul(self, rhs: Fr) -> Fr {
        let ab = mont_reduce_const(mul_wide(self.0, rhs.0));
        Fr(mont_reduce_const(mul_wide(ab, FR_R2)))
    }

    /// Constant-time runtime multiplication using `subtle::ConditionallySelectable` barriers.
    #[inline]
    pub fn ct_mul(self, rhs: Fr) -> Fr {
        let ab = mont_reduce(mul_wide(self.0, rhs.0));
        Fr(mont_reduce(mul_wide(ab, FR_R2)))
    }

    /// Convert canonical `[0, p)` element to Montgomery form at compile time (`self * R mod p`).
    #[inline]
    pub const fn to_mont_const(self) -> [u64; 4] {
        mont_reduce_const(mul_wide(self.0, FR_R2))
    }

    /// Convert canonical `[0, p)` element to Montgomery form in constant time (`self * R mod p`).
    #[inline]
    pub fn to_mont(self) -> [u64; 4] {
        mont_reduce(mul_wide(self.0, FR_R2))
    }

    /// Convert Montgomery-form element back to canonical `[0, p)` (`m * R^(-1) mod p`).
    #[inline]
    pub fn from_mont(m: [u64; 4]) -> Fr {
        let mut t = [0u64; 8];
        t[0..4].copy_from_slice(&m);
        Fr(mont_reduce(t))
    }

    /// Constant-time addition in Montgomery form.
    #[inline]
    pub fn mont_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
        let (d0, c) = adc(a[0], b[0], 0);
        let (d1, c) = adc(a[1], b[1], c);
        let (d2, c) = adc(a[2], b[2], c);
        let (d3, _) = adc(a[3], b[3], c);
        sub_modulus_if_ge([d0, d1, d2, d3])
    }

    /// Single-reduction multiplication in Montgomery form (`a * b * R^(-1) mod p`).
    #[inline]
    pub fn mont_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
        mont_reduce(mul_wide(a, b))
    }

    /// Poseidon `x^5` S-box in Montgomery form (3 reductions instead of 6).
    #[inline]
    pub fn mont_sbox5(x: [u64; 4]) -> [u64; 4] {
        let x2 = Self::mont_mul(x, x);
        let x4 = Self::mont_mul(x2, x2);
        Self::mont_mul(x4, x)
    }

    /// Exact 3-term Montgomery dot product `(c0*s0 + c1*s1 + c2*s2) * R^(-1) mod p`
    /// using a single `mont_reduce`. Safe because `3 * (p - 1)^2 < p * 2^256`.
    #[inline]
    pub fn mont_dot3(
        c0: [u64; 4],
        s0: [u64; 4],
        c1: [u64; 4],
        s1: [u64; 4],
        c2: [u64; 4],
        s2: [u64; 4],
    ) -> [u64; 4] {
        let p0 = mul_wide(c0, s0);
        let p1 = mul_wide(c1, s1);
        let p2 = mul_wide(c2, s2);
        let (t0, c) = adc(p0[0], p1[0], 0);
        let (t1, c) = adc(p0[1], p1[1], c);
        let (t2, c) = adc(p0[2], p1[2], c);
        let (t3, c) = adc(p0[3], p1[3], c);
        let (t4, c) = adc(p0[4], p1[4], c);
        let (t5, c) = adc(p0[5], p1[5], c);
        let (t6, c) = adc(p0[6], p1[6], c);
        let (t7, _) = adc(p0[7], p1[7], c);

        let (t0, c) = adc(t0, p2[0], 0);
        let (t1, c) = adc(t1, p2[1], c);
        let (t2, c) = adc(t2, p2[2], c);
        let (t3, c) = adc(t3, p2[3], c);
        let (t4, c) = adc(t4, p2[4], c);
        let (t5, c) = adc(t5, p2[5], c);
        let (t6, c) = adc(t6, p2[6], c);
        let (t7, _) = adc(t7, p2[7], c);

        mont_reduce([t0, t1, t2, t3, t4, t5, t6, t7])
    }

    #[inline]
    pub const fn square(self) -> Fr {
        self.mul(self)
    }

    #[inline]
    pub const fn pow_u64(self, mut exp: u64) -> Fr {
        let mut base = self;
        let mut acc = Fr::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul(base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.square();
            }
        }
        acc
    }

    /// Poseidon `x^5` S-box matching `AnonRing.Poseidon.sbox5`.
    #[inline]
    pub const fn sbox5(self) -> Fr {
        let x2 = self.square();
        let x4 = x2.square();
        x4.mul(self)
    }

    /// Constant-time modular exponentiation by a 256-bit little-endian exponent.
    pub fn pow_limbs(self, exp: [u64; 4]) -> Fr {
        // Compute in Montgomery form with unconditional mul + `ConditionallySelectable`.
        let base = mont_reduce(mul_wide(self.0, FR_R2));
        let mut acc = mont_reduce(mul_wide(Fr::ONE.0, FR_R2));
        for limb in (0..4).rev() {
            for bit in (0..64).rev() {
                acc = mont_reduce(mul_wide(acc, acc));
                let prod = mont_reduce(mul_wide(acc, base));
                let take = Choice::from(((exp[limb] >> bit) & 1) as u8);
                for i in 0..4 {
                    acc[i] = u64::conditional_select(&acc[i], &prod[i], take);
                }
            }
        }
        let mut full = [0u64; 8];
        full[0..4].copy_from_slice(&acc);
        Fr(mont_reduce(full))
    }

    /// Multiplicative inverse in `Fr` (`None` if `self == 0`), always executing fixed-time `pow_limbs`.
    #[inline]
    pub fn inv(self) -> Option<Fr> {
        let res = self.pow_limbs(FR_MODULUS_MINUS_2);
        if bool::from(self.ct_eq(&Fr::ZERO)) {
            None
        } else {
            Some(res)
        }
    }

    /// Inverse returning `Fr::ZERO` on `0` (`0^(p-2) = 0 mod p`, constant-time).
    #[inline]
    pub fn inv_or_zero(self) -> Fr {
        self.pow_limbs(FR_MODULUS_MINUS_2)
    }

    /// Multiply by `2^64` (used in Poseidon sponge capacity encoding).
    #[inline]
    pub fn from_arity_tag(domain: Fr, len: usize) -> Fr {
        let shift = Fr([0, len as u64, 0, 0]);
        domain.add(shift)
    }

    /// Lowercase 64-char hex representation of canonical big-endian encoding.
    pub fn to_hex(self) -> alloc::string::String {
        let bytes = self.to_be_bytes();
        let mut s = alloc::string::String::with_capacity(64);
        for b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    /// Exact decimal representation for cross-checking Lean 4 output vectors.
    pub fn to_decimal_string(self) -> alloc::string::String {
        if self.is_zero() {
            return alloc::string::ToString::to_string("0");
        }
        let mut n = self.0;
        let mut digits = alloc::vec::Vec::new();
        while n[0] != 0 || n[1] != 0 || n[2] != 0 || n[3] != 0 {
            let mut rem: u128 = 0;
            for i in (0..4).rev() {
                let cur = (rem << 64) | (n[i] as u128);
                n[i] = (cur / 10) as u64;
                rem = cur % 10;
            }
            digits.push((b'0' + rem as u8) as char);
        }
        digits.reverse();
        digits.into_iter().collect()
    }
}

impl ConstantTimeEq for Fr {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[0].ct_eq(&other.0[0])
            & self.0[1].ct_eq(&other.0[1])
            & self.0[2].ct_eq(&other.0[2])
            & self.0[3].ct_eq(&other.0[3])
    }
}

impl ConditionallySelectable for Fr {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Fr([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
        ])
    }
}

impl fmt::Debug for Fr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fr(0x{})", self.to_hex())
    }
}

impl core::ops::Add for Fr {
    type Output = Fr;
    fn add(self, rhs: Fr) -> Fr {
        Fr::ct_add(self, rhs)
    }
}

impl core::ops::Sub for Fr {
    type Output = Fr;
    fn sub(self, rhs: Fr) -> Fr {
        Fr::ct_sub(self, rhs)
    }
}

impl core::ops::Mul for Fr {
    type Output = Fr;
    fn mul(self, rhs: Fr) -> Fr {
        Fr::ct_mul(self, rhs)
    }
}

impl core::ops::Neg for Fr {
    type Output = Fr;
    fn neg(self) -> Fr {
        Fr::ct_neg(self)
    }
}

/// Negate a canonical BN254 base field element (`Fq`) in 32-byte big-endian format
/// with `subtle::ConditionallySelectable` optimization barriers.
pub fn neg_fq_be(bytes: &[u8; 32]) -> Option<[u8; 32]> {
    if !is_canonical_fq_be(bytes) {
        return None;
    }
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let diff = (FQ_MODULUS_BE[i] as u16)
            .wrapping_sub(bytes[i] as u16)
            .wrapping_sub(borrow);
        out[i] = diff as u8;
        borrow = (diff >> 15) & 1;
    }
    let is_zero = bytes.ct_eq(&[0u8; 32]);
    for slot in &mut out {
        *slot = u8::conditional_select(slot, &0u8, is_zero);
    }
    Some(out)
}
