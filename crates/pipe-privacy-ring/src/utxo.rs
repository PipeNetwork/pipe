//! Shielded UTXO structures, nullifiers, depth-26 incremental Merkle tree,
//! anti-malleability `TxContext`, and denomination bucket policies.
//!
//! Mirrors Lean 4 `AnonRing.Utxo` bit-for-bit.

use crate::field::Fr;
use crate::poseidon::{
    hash_pair, poseidon_sponge, DOMAIN_BINDING, DOMAIN_DUMMY_NULLIFIER, DOMAIN_NULLIFIER,
    DOMAIN_OWNER_PK, DOMAIN_UTXO,
};

pub const MERKLE_DEPTH: usize = 26;
pub const DEFAULT_N_IN: usize = 4;
pub const DEFAULT_N_OUT: usize = 4;
pub const MAX_N_IN: usize = 40;
pub const MAX_N_OUT: usize = 40;
pub const ROOT_HISTORY_SIZE: usize = 1024;

/// Shielded UTXO note committed on-chain via Poseidon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utxo {
    pub owner_pk_hash: Fr,
    pub asset: Fr,
    pub amount: Fr,
    pub blinding: Fr,
    pub ring_program_id: Fr,
    pub epk_x: Fr,
    pub epk_y: Fr,
    pub ciphertext_hash: Fr,
}

impl Utxo {
    /// Construct a cryptographically indistinguishable dummy UTXO (`amount = 0`, random blinding).
    pub fn dummy(
        owner_pk_hash: Fr,
        asset: Fr,
        blinding: Fr,
        ring_program_id: Fr,
        epk_x: Fr,
        epk_y: Fr,
        ciphertext_hash: Fr,
    ) -> Self {
        Self {
            owner_pk_hash,
            asset,
            amount: Fr::ZERO,
            blinding,
            ring_program_id,
            epk_x,
            epk_y,
            ciphertext_hash,
        }
    }
}

/// Note commitment: `Poseidon(DOMAIN_UTXO, [owner_pk_hash, asset, amount, blinding, ring_program_id, epk_x, epk_y, ciphertext_hash])`.
pub fn utxo_hash(u: &Utxo) -> Fr {
    poseidon_sponge(
        DOMAIN_UTXO,
        &[
            u.owner_pk_hash,
            u.asset,
            u.amount,
            u.blinding,
            u.ring_program_id,
            u.epk_x,
            u.epk_y,
            u.ciphertext_hash,
        ],
    )
}

/// Owner public-key hash derived from secret spending/nullifier key `sk` and private diversifier `div`.
pub fn owner_pk_hash_diversified(sk: Fr, diversifier: Fr) -> Fr {
    poseidon_sponge(DOMAIN_OWNER_PK, &[sk, diversifier])
}

/// Primary (default diversifier `0`) owner public-key hash.
pub fn owner_pk_hash(sk: Fr) -> Fr {
    owner_pk_hash_diversified(sk, Fr::ZERO)
}

/// Constant-shape nullifier domain selector: `2` if `is_dummy = 0`, `5` if `is_dummy = 1`.
pub fn nullifier_domain(is_dummy: Fr) -> Fr {
    DOMAIN_NULLIFIER + is_dummy * (DOMAIN_DUMMY_NULLIFIER - DOMAIN_NULLIFIER)
}

/// Unified constant-shape nullifier derivation.
pub fn compute_nullifier(
    is_dummy: Fr,
    nullifier_sk: Fr,
    utxo_commitment: Fr,
    leaf_index: Fr,
) -> Fr {
    poseidon_sponge(
        nullifier_domain(is_dummy),
        &[nullifier_sk, utxo_commitment, leaf_index],
    )
}

/// Real UTXO nullifier (`DOMAIN_NULLIFIER = 2`).
pub fn real_nullifier(nullifier_sk: Fr, utxo_commitment: Fr, leaf_index: Fr) -> Fr {
    poseidon_sponge(
        DOMAIN_NULLIFIER,
        &[nullifier_sk, utxo_commitment, leaf_index],
    )
}

/// Dummy UTXO nullifier (`DOMAIN_DUMMY_NULLIFIER = 5`).
pub fn dummy_nullifier(nullifier_sk: Fr, utxo_commitment: Fr, leaf_index: Fr) -> Fr {
    poseidon_sponge(
        DOMAIN_DUMMY_NULLIFIER,
        &[nullifier_sk, utxo_commitment, leaf_index],
    )
}

/// Anti-malleability Solana transaction binding context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxContext {
    pub relayer_pk_hash: Fr,
    pub relayer_fee: Fr,
    pub unshield_recipient_hash: Fr,
    pub public_delta_amount: Fr,
    pub public_delta_asset: Fr,
    pub expiry_slot: Fr,
    pub is_shield: Fr,
}

impl TxContext {
    #[inline]
    pub fn public_inflow(&self) -> Fr {
        self.is_shield * self.public_delta_amount
    }

    #[inline]
    pub fn public_outflow(&self) -> Fr {
        (Fr::ONE - self.is_shield) * self.public_delta_amount
    }
}

/// Anti-malleability hash binding the ZK proof to the exact Solana transaction context.
///
/// A chain of [`hash_pair`] starting from `DOMAIN_BINDING`, because the program recomputes it.
pub fn tx_binding_hash(ctx: &TxContext) -> Fr {
    [
        ctx.relayer_pk_hash,
        ctx.relayer_fee,
        ctx.public_delta_amount,
        ctx.public_delta_asset,
        ctx.unshield_recipient_hash,
        ctx.expiry_slot,
        ctx.is_shield,
    ]
    .into_iter()
    .fold(DOMAIN_BINDING, hash_pair)
}

/// Map a 32-byte Solana pubkey into its canonical domain-separated BN254 `Fr` hash.
#[cfg(feature = "std")]
pub fn pubkey_to_fr(pubkey: &[u8; 32]) -> Fr {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pipe-privacy-pubkey-v1\n");
    h.update(pubkey);
    let digest: [u8; 32] = h.finalize().into();
    let mut truncated = [0u8; 32];
    truncated[1..32].copy_from_slice(&digest[0..31]);
    Fr::from_be_bytes_canonical(&truncated).unwrap_or(Fr::ZERO)
}

/// Roots of empty subtrees: `ZERO_HASHES[0] = 0`, `ZERO_HASHES[k + 1] = H(ZERO_HASHES[k], ZERO_HASHES[k])`.
///
/// Stored, not computed: computing them takes 26 Poseidon permutations, a large share of the
/// on-chain compute budget of a transaction. `zero_hashes_match_poseidon` checks the table.
pub const ZERO_HASHES: [Fr; MERKLE_DEPTH + 1] = [
    Fr::from_limbs([0, 0, 0, 0]),
    Fr::from_limbs([
        12121982123933845604,
        15866503461060138275,
        4389536233047581825,
        2348897666712444587,
    ]),
    Fr::from_limbs([
        7468225217650880993,
        2745582564151823856,
        16082383337502844908,
        1182589892303069795,
    ]),
    Fr::from_limbs([
        2942397237618463288,
        5079056432414268885,
        3331948549133246726,
        1798118438174909103,
    ]),
    Fr::from_limbs([
        14604214085630072106,
        17417434438447825509,
        7142990386202747717,
        574728161608577235,
    ]),
    Fr::from_limbs([
        8889239344713842517,
        12004843489313598797,
        14511476837172062471,
        3140362845087511541,
    ]),
    Fr::from_limbs([
        2094698994635677048,
        18363179443317986145,
        5110034315621294524,
        3309745253273453974,
    ]),
    Fr::from_limbs([
        12152025428588442781,
        10017436759814941823,
        9425858230132234619,
        541159718738691305,
    ]),
    Fr::from_limbs([
        4921517651709381729,
        7019755190471434522,
        5772467408839395114,
        3433403116595193766,
    ]),
    Fr::from_limbs([
        4476954775899658055,
        16455725108873537707,
        17057243094356074342,
        1047161090952723745,
    ]),
    Fr::from_limbs([
        16024218579227970290,
        17967272313006142771,
        2914245474723476585,
        1977645224100974366,
    ]),
    Fr::from_limbs([
        13743978887778235958,
        12026548226003306677,
        5908934581865977881,
        2273623068421011000,
    ]),
    Fr::from_limbs([
        15026148025623246938,
        7017365375651121320,
        13362203775692766459,
        3196855305397947311,
    ]),
    Fr::from_limbs([
        7230795768364253136,
        5689669941378413668,
        2347922809012855059,
        1496674231358065592,
    ]),
    Fr::from_limbs([
        1590208600321288204,
        1278500406467332564,
        2166443550355012015,
        1805155861746184086,
    ]),
    Fr::from_limbs([
        11939997620247751826,
        1254162772588974346,
        12400438686983746541,
        2520197928408072530,
    ]),
    Fr::from_limbs([
        17921885410191635235,
        6508386636717280494,
        11488439165356304983,
        3061458853693851659,
    ]),
    Fr::from_limbs([
        5581610735822616978,
        5116163710525148053,
        14302018175288885244,
        3351107917329305281,
    ]),
    Fr::from_limbs([
        3838795989580247311,
        10011342187661595175,
        5324038500973915796,
        1105569211509001899,
    ]),
    Fr::from_limbs([
        4367615745282485450,
        18336655542467774180,
        15417577734611668508,
        1743155184994571594,
    ]),
    Fr::from_limbs([
        15236160083837132606,
        9802680828863910649,
        1759829803479827694,
        2392791747812006571,
    ]),
    Fr::from_limbs([
        10344642947593643441,
        13858095887687760552,
        18369013441839520176,
        1864368116261108815,
    ]),
    Fr::from_limbs([
        7245172459533493547,
        8407955057861530292,
        10961314743364912429,
        1786981987808708487,
    ]),
    Fr::from_limbs([
        16070361094095524749,
        7098580053720400890,
        5553788069046339386,
        2560455353844305179,
    ]),
    Fr::from_limbs([
        10873505774808520000,
        7395666144235686685,
        16854991276585078248,
        2816754952741547200,
    ]),
    Fr::from_limbs([
        17930403066157641249,
        15902826806284485605,
        6273972487180782888,
        3456060837292550653,
    ]),
    Fr::from_limbs([
        7607466186621654296,
        16189685746723837782,
        6413961451630196898,
        1300512185651597801,
    ]),
];

/// Poseidon zero-hash tower for depth-26 empty subtrees.
#[inline]
pub fn zero_hashes() -> [Fr; MERKLE_DEPTH + 1] {
    ZERO_HASHES
}

/// Merkle authentication path of depth `D = 26`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerklePath {
    pub siblings: [Fr; MERKLE_DEPTH],
}

impl MerklePath {
    pub const fn zero() -> Self {
        Self {
            siblings: [Fr::ZERO; MERKLE_DEPTH],
        }
    }
}

impl Default for MerklePath {
    fn default() -> Self {
        Self::zero()
    }
}

/// Compute the depth-26 Poseidon Merkle root from `leaf`, `leaf_index`, and `path`.
pub fn merkle_root_from_index(leaf: Fr, leaf_index: u64, path: &MerklePath) -> Fr {
    let mut cur = leaf;
    for (level, &sib) in path.siblings.iter().enumerate() {
        let bit = ((leaf_index >> level) & 1) == 1;
        let (left, right) = if bit { (sib, cur) } else { (cur, sib) };
        cur = hash_pair(left, right);
    }
    cur
}

/// Append-only frontier of the commitment tree: enough to compute the root after further
/// insertions, without storing leaves. Used to check a candidate ordering of L1 transactions
/// against on-chain roots before touching the real tree.
#[derive(Clone)]
pub struct MerkleFrontier {
    zeros: [Fr; MERKLE_DEPTH + 1],
    filled_subtrees: [Fr; MERKLE_DEPTH],
    next_index: u64,
    root: Fr,
}

impl MerkleFrontier {
    pub fn empty() -> Self {
        MerkleTree::new().frontier()
    }

    pub fn root(&self) -> Fr {
        self.root
    }

    /// Append `leaves` in order; returns the new root, or `None` (unchanged) if the tree is full.
    pub fn append(&mut self, leaves: &[Fr]) -> Option<Fr> {
        let end = self.next_index.checked_add(leaves.len() as u64)?;
        if end > (1u64 << MERKLE_DEPTH) {
            return None;
        }
        for leaf in leaves {
            let mut idx = self.next_index;
            let mut cur = *leaf;
            for level in 0..MERKLE_DEPTH {
                let (l, r) = if idx & 1 == 0 {
                    self.filled_subtrees[level] = cur;
                    (cur, self.zeros[level])
                } else {
                    (self.filled_subtrees[level], cur)
                };
                cur = hash_pair(l, r);
                idx >>= 1;
            }
            self.next_index += 1;
            self.root = cur;
        }
        Some(self.root)
    }
}

/// Incremental append-only Poseidon Merkle tree (depth `D = 26`) with exact frontier tracking
/// and full leaf storage for client-side witness generation.
pub struct MerkleTree {
    zeros: [Fr; MERKLE_DEPTH + 1],
    filled_subtrees: [Fr; MERKLE_DEPTH],
    next_index: u64,
    current_root: Fr,
    layers: alloc::vec::Vec<alloc::collections::BTreeMap<u64, Fr>>,
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree {
    pub fn new() -> Self {
        let zeros = zero_hashes();
        let mut filled_subtrees = [Fr::ZERO; MERKLE_DEPTH];
        filled_subtrees.copy_from_slice(&zeros[..MERKLE_DEPTH]);
        let current_root = zeros[MERKLE_DEPTH];
        let mut layers = alloc::vec::Vec::with_capacity(MERKLE_DEPTH + 1);
        for _ in 0..=MERKLE_DEPTH {
            layers.push(alloc::collections::BTreeMap::new());
        }
        Self {
            zeros,
            filled_subtrees,
            next_index: 0,
            current_root,
            layers,
        }
    }

    pub fn root(&self) -> Fr {
        self.current_root
    }

    pub fn frontier(&self) -> MerkleFrontier {
        MerkleFrontier {
            zeros: self.zeros,
            filled_subtrees: self.filled_subtrees,
            next_index: self.next_index,
            root: self.current_root,
        }
    }

    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Append a leaf commitment and return `(leaf_index, new_root)`.
    pub fn insert(&mut self, leaf: Fr) -> Option<(u64, Fr)> {
        if self.next_index >= (1u64 << MERKLE_DEPTH) {
            return None;
        }
        let idx = self.next_index;
        let mut cur_idx = idx;
        let mut cur_hash = leaf;
        self.layers[0].insert(idx, leaf);

        for level in 0..MERKLE_DEPTH {
            let (left, right) = if cur_idx & 1 == 0 {
                self.filled_subtrees[level] = cur_hash;
                (cur_hash, self.zeros[level])
            } else {
                (self.filled_subtrees[level], cur_hash)
            };
            cur_hash = hash_pair(left, right);
            cur_idx >>= 1;
            self.layers[level + 1].insert(cur_idx, cur_hash);
        }

        self.next_index += 1;
        self.current_root = cur_hash;
        Some((idx, cur_hash))
    }

    /// Generate a depth-26 Merkle authentication path for an inserted `leaf_index`.
    pub fn proof(&self, leaf_index: u64) -> Option<MerklePath> {
        if leaf_index >= self.next_index {
            return None;
        }
        let mut siblings = [Fr::ZERO; MERKLE_DEPTH];
        let mut cur_idx = leaf_index;
        for level in 0..MERKLE_DEPTH {
            let sib_idx = cur_idx ^ 1;
            siblings[level] = *self.layers[level]
                .get(&sib_idx)
                .unwrap_or(&self.zeros[level]);
            cur_idx >>= 1;
        }
        Some(MerklePath { siblings })
    }
}

/// Private witness for a single input slot.
#[derive(Clone, Copy, Debug)]
pub struct InputWitness {
    pub is_dummy: Fr,
    pub utxo: Utxo,
    pub nullifier_sk: Fr,
    pub owner_diversifier: Fr,
    pub leaf_index: Fr,
    pub path: MerklePath,
}

/// Complete private witness for a constant-shape `(N_IN, N_OUT)` transaction.
#[derive(Clone, Debug)]
pub struct TransitionWitness<const N_IN: usize, const N_OUT: usize> {
    pub inputs: [InputWitness; N_IN],
    pub outputs: [Utxo; N_OUT],
    pub tx_ctx: TxContext,
}

/// Public inputs verified on-chain by the Solana `alt_bn128` Groth16 verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicInputs<const N_IN: usize, const N_OUT: usize> {
    pub merkle_root: Fr,
    pub ring_program_id: Fr,
    pub tx_binding_hash: Fr,
    pub nullifiers: [Fr; N_IN],
    pub out_commitments: [Fr; N_OUT],
}

/// Optional/recommended standardized denomination bucket policy for shield/unshield boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DenominationPolicy {
    /// Any amount allowed (user wallet recommends power-of-2 buckets).
    Unrestricted = 0,
    /// Strictly require `public_delta_amount == 2^k` (for `k < 64`).
    PowerOfTwo = 1,
    /// Strictly require membership in standard fixed buckets (e.g., 0.1, 1, 10, 100 SOL in lamports).
    FixedTable = 2,
}

pub const FIXED_LAMPORTS_BUCKETS: [u64; 6] = [
    100_000_000,        // 0.1 SOL
    1_000_000_000,      // 1 SOL
    10_000_000_000,     // 10 SOL
    100_000_000_000,    // 100 SOL
    1_000_000_000_000,  // 1,000 SOL
    10_000_000_000_000, // 10,000 SOL
];

impl DenominationPolicy {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unrestricted),
            1 => Some(Self::PowerOfTwo),
            2 => Some(Self::FixedTable),
            _ => None,
        }
    }

    pub fn is_valid_delta(&self, amount: u64) -> bool {
        if amount == 0 {
            return true; // pure shielded transfer or dummy-only cover tx
        }
        match self {
            Self::Unrestricted => true,
            Self::PowerOfTwo => amount.is_power_of_two(),
            Self::FixedTable => FIXED_LAMPORTS_BUCKETS.contains(&amount),
        }
    }

    /// Greedy decomposition of `amount` into descending power-of-2 buckets (largest first)
    /// for client-side denomination bucket splitting with automatic change note creation.
    pub fn decompose_power_of_two(mut amount: u64) -> alloc::vec::Vec<u64> {
        let mut buckets = alloc::vec::Vec::new();
        for bit in (0..64).rev() {
            let b = 1u64 << bit;
            if amount >= b {
                buckets.push(b);
                amount -= b;
            }
        }
        buckets
    }
}

#[cfg(test)]
mod zero_hash_tests {
    use super::*;

    #[test]
    fn zero_hashes_match_poseidon() {
        let mut z = Fr::ZERO;
        for (level, stored) in ZERO_HASHES.iter().enumerate() {
            assert_eq!(*stored, z, "level {level}");
            z = hash_pair(z, z);
        }
    }
}
