//! Post-quantum wide-capacity sponge (`SHAKE256`, `c = 512` bits) for v2 Privacy Ring
//! commitments, Merkle trees, and epoch-rotating nullifiers.
//!
//! Per `anthropics/crypto-notes` (`000094-sponge-quantum-indifferentiable`), a sponge over an
//! ideal permutation with capacity `c` is quantum-indifferentiable up to `~2^(c/3)` queries
//! (`15 * sqrt(q^3 / 2^c)`):
//! - v1 BN254 Poseidon (`t = 3`, `c ≈ 254` bits): `~2^82`–`2^85` quantum indifferentiability.
//! - v2 SHAKE256 (`Keccak-f[1600]`, rate `1088` bits, `c = 512` bits): `~2^167`–`2^170`
//!   quantum indifferentiability (comfortably exceeding 128-bit post-quantum security).

use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// Capacity of SHAKE256 (`Keccak-f[1600]` with 1088-bit rate).
pub const PQ_SPONGE_CAPACITY_BITS: usize = 512;
/// Approximate quantum indifferentiability exponent `floor(c / 3)` under `000094`.
pub const PQ_SPONGE_QUANTUM_EXPONENT: usize = PQ_SPONGE_CAPACITY_BITS / 3;

/// Pairwise-distinct domain separation tags for v2 PQ sponge calls.
pub const PQ_DOMAIN_UTXO: u64 = 1;
pub const PQ_DOMAIN_EPOCH_NULLIFIER: u64 = 2;
pub const PQ_DOMAIN_MERKLE: u64 = 3;
pub const PQ_DOMAIN_EPOCH_TREE: u64 = 4;
pub const PQ_DOMAIN_BINDING: u64 = 5;
pub const PQ_DOMAIN_EPOCH_LEAF: u64 = 6;
pub const PQ_DOMAIN_EPOCH_ROOT: u64 = 7;
pub const PQ_DOMAIN_EPOCH_EMPTY: u64 = 8;

const PQ_SPONGE_PREFIX: &[u8] = b"pipe-privacy-pq-sponge-v2\n";

/// Domain- and arity-separated `SHAKE256` sponge hash (`c = 512` bits) returning 32 bytes.
pub fn pq_sponge_hash(domain_tag: u64, inputs: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(PQ_SPONGE_PREFIX);
    h.update(&domain_tag.to_le_bytes());
    h.update(&(inputs.len() as u64).to_le_bytes());
    for item in inputs {
        h.update(item);
    }
    let mut out = [0u8; 32];
    let mut reader = h.finalize_xof();
    reader.read(&mut out);
    out
}

/// Binary Merkle node hash using the `c = 512`-bit PQ sponge.
pub fn pq_merkle_pair(domain_tag: u64, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    pq_sponge_hash(domain_tag, &[*left, *right])
}

/// Domain-separated leaf hash for sorted epoch nullifier trees (prevents internal-node-as-leaf forgery).
pub fn pq_epoch_leaf_hash(nf: &[u8; 32]) -> [u8; 32] {
    pq_sponge_hash(PQ_DOMAIN_EPOCH_LEAF, &[*nf])
}

/// Domain-separated empty-slot padding node for incomplete epoch Merkle levels
/// (eliminates Bitcoin-style last-node duplication / CVE-2012-2459).
pub fn pq_epoch_empty_node(level: u8) -> [u8; 32] {
    let mut meta = [0u8; 32];
    meta[0] = level;
    pq_sponge_hash(PQ_DOMAIN_EPOCH_EMPTY, &[meta])
}

/// Commit `(epoch, depth, leaf_count, raw_root)` so non-membership proofs cannot substitute
/// depths, epochs, or truncated tree sizes.
pub fn pq_epoch_root_commit(
    epoch: u64,
    depth: u8,
    leaf_count: u64,
    raw_root: &[u8; 32],
) -> [u8; 32] {
    let mut meta = [0u8; 32];
    meta[0..8].copy_from_slice(&epoch.to_le_bytes());
    meta[8] = depth;
    meta[16..24].copy_from_slice(&leaf_count.to_le_bytes());
    pq_sponge_hash(PQ_DOMAIN_EPOCH_ROOT, &[meta, *raw_root])
}

/// Tachyon-style epoch-rotating nullifier (`000012-pq-zcash` Ch. 5).
///
/// Rotating the nullifier per epoch lets validators prune finalized epochs into sorted
/// Merkle roots while sync helpers prove historical non-membership without learning the
/// current epoch's spendable nullifier.
pub fn pq_epoch_nullifier(
    nullifier_sk: &[u8; 32],
    note_commitment: &[u8; 32],
    leaf_index: u64,
    epoch: u64,
) -> [u8; 32] {
    let mut idx_epoch = [0u8; 32];
    idx_epoch[0..8].copy_from_slice(&leaf_index.to_le_bytes());
    idx_epoch[8..16].copy_from_slice(&epoch.to_le_bytes());
    pq_sponge_hash(
        PQ_DOMAIN_EPOCH_NULLIFIER,
        &[*nullifier_sk, *note_commitment, idx_epoch],
    )
}
