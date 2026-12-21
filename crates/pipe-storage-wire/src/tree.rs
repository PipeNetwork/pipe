//! Domain-separated binary SHA-384 commitment. The last node of an odd
//! level is paired with itself. Leaf count is bound by the signed version.
//! The API receives only the root. Proofs travel on the data plane.
use super::*;
use sha2::{Digest, Sha384};

pub const MAX_DEPTH: usize = 18;
pub fn leaf(index: u64, length: u64, cipher_hash: Hash) -> Hash {
    Fixed(
        Sha384::new_with_prefix(b"pipe-storage-v1/leaf\0")
            .chain_update(index.to_be_bytes())
            .chain_update(length.to_be_bytes())
            .chain_update(cipher_hash.0)
            .finalize()
            .into(),
    )
}
pub fn branch(left: Hash, right: Hash) -> Hash {
    Fixed(
        Sha384::new_with_prefix(b"pipe-storage-v1/branch\0")
            .chain_update(left.0)
            .chain_update(right.0)
            .finalize()
            .into(),
    )
}
pub fn depth(n: u64) -> usize {
    (64 - n.saturating_sub(1).leading_zeros()) as usize
}
pub fn verify_path(v: &Version, i: u64, cipher_hash: Hash, path: &[Hash]) -> Result<()> {
    v.validate()?;
    let mut node = leaf(i, v.length(i)?, cipher_hash);
    let (mut index, mut count) = (i, v.count());
    ensure!(path.len() == depth(count), "invalid proof length");
    for &other in path {
        if index % 2 == 0 {
            ensure!(index + 1 < count || node == other, "invalid padding");
            node = branch(node, other);
        } else {
            node = branch(other, node);
        }
        index /= 2;
        count = count.div_ceil(2);
    }
    ensure!(node == v.root, "invalid commitment");
    Ok(())
}
