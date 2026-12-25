//! Domain-separated BN254 Poseidon sponge (`t = 3`, `R_F = 8`, `R_P = 57`, S-box `x^5`).
//!
//! Matches Lean 4 `AnonRing.Poseidon` bit-for-bit.
//!
//! The program computes Poseidon only through [`hash_pair`], which is Solana's `sol_poseidon`
//! syscall (786 CU). Computing a permutation in SBF code costs about 1.24M CU, so anything hashed
//! on-chain must be built from `hash_pair`.

use crate::field::Fr;
use crate::poseidon_constants::{MDS_MATRIX, ROUND_CONSTANTS, R_F_HALF, R_P};

/// Domain separation tags (pairwise distinct; all but `DOMAIN_MERKLE` are `< 2^64`).
pub const DOMAIN_UTXO: Fr = Fr::from_u64(1);
pub const DOMAIN_NULLIFIER: Fr = Fr::from_u64(2);
/// `-2 * 2^64 mod p`, so that the capacity `tag + 2 * 2^64` of a two-input hash is zero. That is
/// the capacity `sol_poseidon` uses, and no other tag and length here gives it.
pub const DOMAIN_MERKLE: Fr = Fr::from_limbs([
    4891460686036598785,
    2896914383306846351,
    13281191951274694749,
    3486998266802970665,
]);
pub const DOMAIN_BINDING: Fr = Fr::from_u64(4);
pub const DOMAIN_DUMMY_NULLIFIER: Fr = Fr::from_u64(5);
pub const DOMAIN_OWNER_PK: Fr = Fr::from_u64(6);
pub const DOMAIN_CIPHER_DUPLEX: Fr = Fr::from_u64(7);
pub const DOMAIN_CIPHER_HASH: Fr = Fr::from_u64(8);

const fn build_round_constants_mont() -> [[[u64; 4]; 3]; crate::poseidon_constants::TOTAL_ROUNDS] {
    let mut out = [[[0u64; 4]; 3]; crate::poseidon_constants::TOTAL_ROUNDS];
    let mut r = 0;
    while r < crate::poseidon_constants::TOTAL_ROUNDS {
        out[r][0] = ROUND_CONSTANTS[r][0].to_mont_const();
        out[r][1] = ROUND_CONSTANTS[r][1].to_mont_const();
        out[r][2] = ROUND_CONSTANTS[r][2].to_mont_const();
        r += 1;
    }
    out
}

const fn build_mds_matrix_mont() -> [[[u64; 4]; 3]; 3] {
    let mut out = [[[0u64; 4]; 3]; 3];
    let mut i = 0;
    while i < 3 {
        let mut j = 0;
        while j < 3 {
            out[i][j] = MDS_MATRIX[i][j].to_mont_const();
            j += 1;
        }
        i += 1;
    }
    out
}

/// Compile-time Montgomery-form Poseidon round constants (`c * R mod p`).
pub const ROUND_CONSTANTS_MONT: [[[u64; 4]; 3]; crate::poseidon_constants::TOTAL_ROUNDS] =
    build_round_constants_mont();

/// Compile-time Montgomery-form Poseidon MDS matrix (`m * R mod p`).
pub const MDS_MATRIX_MONT: [[[u64; 4]; 3]; 3] = build_mds_matrix_mont();

#[inline]
pub fn mds_mul(state: [Fr; 3]) -> [Fr; 3] {
    let mut out = [Fr::ZERO; 3];
    for i in 0..3 {
        out[i] =
            MDS_MATRIX[i][0] * state[0] + MDS_MATRIX[i][1] * state[1] + MDS_MATRIX[i][2] * state[2];
    }
    out
}

#[inline]
fn mds_mul_mont(state: [[u64; 4]; 3]) -> [[u64; 4]; 3] {
    [
        Fr::mont_dot3(
            MDS_MATRIX_MONT[0][0],
            state[0],
            MDS_MATRIX_MONT[0][1],
            state[1],
            MDS_MATRIX_MONT[0][2],
            state[2],
        ),
        Fr::mont_dot3(
            MDS_MATRIX_MONT[1][0],
            state[0],
            MDS_MATRIX_MONT[1][1],
            state[1],
            MDS_MATRIX_MONT[1][2],
            state[2],
        ),
        Fr::mont_dot3(
            MDS_MATRIX_MONT[2][0],
            state[0],
            MDS_MATRIX_MONT[2][1],
            state[1],
            MDS_MATRIX_MONT[2][2],
            state[2],
        ),
    ]
}

/// Complete width-3 BN254 Poseidon permutation (`4` pre-full + `57` partial + `4` post-full rounds).
/// Executed entirely in Montgomery form with precomputed constants and single-reduction 3-term MDS
/// dot products (~13x-15x fewer Montgomery reductions than normal-form `Fr::mul`).
pub fn poseidon_perm(state: [Fr; 3]) -> [Fr; 3] {
    let mut s = [state[0].to_mont(), state[1].to_mont(), state[2].to_mont()];
    // 4 pre-full rounds
    for rc in ROUND_CONSTANTS_MONT.iter().take(R_F_HALF) {
        s = [
            Fr::mont_sbox5(Fr::mont_add(s[0], rc[0])),
            Fr::mont_sbox5(Fr::mont_add(s[1], rc[1])),
            Fr::mont_sbox5(Fr::mont_add(s[2], rc[2])),
        ];
        s = mds_mul_mont(s);
    }
    // 57 partial rounds (S-box on lane 0 only)
    for rc in ROUND_CONSTANTS_MONT.iter().skip(R_F_HALF).take(R_P) {
        s = [
            Fr::mont_sbox5(Fr::mont_add(s[0], rc[0])),
            Fr::mont_add(s[1], rc[1]),
            Fr::mont_add(s[2], rc[2]),
        ];
        s = mds_mul_mont(s);
    }
    // 4 post-full rounds
    for rc in ROUND_CONSTANTS_MONT
        .iter()
        .skip(R_F_HALF + R_P)
        .take(R_F_HALF)
    {
        s = [
            Fr::mont_sbox5(Fr::mont_add(s[0], rc[0])),
            Fr::mont_sbox5(Fr::mont_add(s[1], rc[1])),
            Fr::mont_sbox5(Fr::mont_add(s[2], rc[2])),
        ];
        s = mds_mul_mont(s);
    }
    [
        Fr::from_mont(s[0]),
        Fr::from_mont(s[1]),
        Fr::from_mont(s[2]),
    ]
}

/// Domain- and arity-separated Poseidon sponge (`cap_0 = domainTag + inputs.len() * 2^64`).
/// Matches `AnonRing.Poseidon.poseidonSponge` bit-for-bit.
pub fn poseidon_sponge(domain_tag: Fr, inputs: &[Fr]) -> Fr {
    let cap0 = Fr::from_arity_tag(domain_tag, inputs.len());
    let mut state = [cap0, Fr::ZERO, Fr::ZERO];
    if inputs.is_empty() {
        state = poseidon_perm(state);
        return state[0];
    }
    let mut i = 0;
    while i < inputs.len() {
        if i + 1 < inputs.len() {
            state[1] = state[1] + inputs[i];
            state[2] = state[2] + inputs[i + 1];
            state = poseidon_perm(state);
            i += 2;
        } else {
            state[1] = state[1] + inputs[i];
            state = poseidon_perm(state);
            i += 1;
        }
    }
    state[0]
}

/// `poseidon_sponge(DOMAIN_MERKLE, [left, right])`: circom's two-input Poseidon.
#[cfg(not(target_os = "solana"))]
pub fn hash_pair(left: Fr, right: Fr) -> Fr {
    poseidon_sponge(DOMAIN_MERKLE, &[left, right])
}

/// `poseidon_sponge(DOMAIN_MERKLE, [left, right])`, computed by the `sol_poseidon` syscall.
#[cfg(target_os = "solana")]
#[allow(unsafe_code)]
pub fn hash_pair(left: Fr, right: Fr) -> Fr {
    #[repr(C)]
    struct SolBytes {
        ptr: *const u8,
        len: u64,
    }
    crate::solana_syscalls! {
        fn sol_poseidon(
            parameters: u64,
            endianness: u64,
            vals: *const u8,
            val_len: u64,
            hash_result: *mut u8,
        ) -> u64;
    }
    const BN254_X5: u64 = 0;
    const BIG_ENDIAN: u64 = 0;
    let (l, r) = (left.to_be_bytes(), right.to_be_bytes());
    let vals = [
        SolBytes {
            ptr: l.as_ptr(),
            len: 32,
        },
        SolBytes {
            ptr: r.as_ptr(),
            len: 32,
        },
    ];
    let mut out = [0u8; 32];
    // SAFETY: `vals` describes two live 32-byte buffers and `out` is a writable 32-byte buffer.
    let rc = unsafe {
        sol_poseidon(
            BN254_X5,
            BIG_ENDIAN,
            vals.as_ptr().cast(),
            2,
            out.as_mut_ptr(),
        )
    };
    // Inputs are reduced field elements, so this cannot fail. Abort the transaction if it does.
    match (rc, Fr::from_be_bytes_canonical(&out)) {
        (0, Some(h)) => h,
        _ => panic!("sol_poseidon failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_pair_is_circom_poseidon() {
        // Published circomlib value of poseidon([1, 2]).
        assert_eq!(
            hash_pair(Fr::from_u64(1), Fr::from_u64(2)).to_decimal_string(),
            "7853200120776062878684798364095072458815029376092732009249414926327459813530"
        );
    }

    #[test]
    fn only_pair_hashing_has_zero_capacity() {
        assert_eq!(Fr::from_arity_tag(DOMAIN_MERKLE, 2), Fr::ZERO);
        for tag in (1..=8).chain([100, 101]).filter(|t| *t != 3) {
            for len in 0..=8 {
                assert_ne!(Fr::from_arity_tag(Fr::from_u64(tag), len), Fr::ZERO);
            }
        }
    }
}
