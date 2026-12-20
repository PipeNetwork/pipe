//! BEP-52 SHA-256 16 KiB Merkle tree builder, streaming file hasher, and block/piece verifier.

use crate::error::{BtError, Result};
use sha1::{Digest, Sha1};
use std::io::Read;
use std::sync::OnceLock;

/// BEP-52 fixed Merkle leaf block size (16 KiB).
pub const BLOCK_SIZE: usize = 16 * 1024;

/// Level-0 all-zero padding hash (32 zero bytes).
pub const ZERO_HASH: [u8; 32] = [0u8; 32];

/// Deterministic legacy `pipe-bt-v1` / OpenFace v1.0 piece length formula.
pub fn canonical_piece_length(total_bytes: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if total_bytes <= 64 * MIB {
        256 * 1024
    } else if total_bytes <= 512 * MIB {
        MIB
    } else if total_bytes <= 4 * GIB {
        4 * MIB
    } else if total_bytes <= 32 * GIB {
        8 * MIB
    } else {
        16 * MIB
    }
}

/// Deterministic Packing Standard v1.1 (OpenFace v0.4.6 + PirateFace Section 4) piece length
/// curve: starts at `256 KiB` (`exp = 18`), doubles while `total_bytes > 2000 * 2^exp` up to
/// `64 MiB` (`exp = 26`), then doubles while `total_bytes > 57000 * 2^exp` up to `256 MiB`
/// (`exp = 28`).
pub fn canonical_piece_length_v1_1(total_bytes: u64) -> u64 {
    let mut exp: u32 = 18;
    while exp < 26 && total_bytes > 2_000u64.saturating_mul(1u64 << exp) {
        exp += 1;
    }
    while exp < 28 && total_bytes > 57_000u64.saturating_mul(1u64 << exp) {
        exp += 1;
    }
    1u64 << exp
}

/// Cryptographic outputs computed in a single streaming pass over a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHashResult {
    pub size_bytes: u64,
    pub sha256_hex: String,
    /// 32-byte BEP-52 `pieces root` (`None` for zero-byte files).
    pub pieces_root: Option<[u8; 32]>,
    /// Concatenated 32-byte piece hashes (only populated when `size_bytes > piece_length`).
    pub piece_layer: Vec<[u8; 32]>,
    /// Concatenated 20-byte BEP-3 v1 piece SHA-1 hashes (aligned per BEP-47).
    pub v1_piece_sha1: Vec<[u8; 20]>,
}

/// Streaming O(num_pieces) BEP-52 Merkle tree builder.
pub struct MerkleBuilder {
    piece_length: u64,
    blocks_per_piece: usize,
    block_buf: Vec<u8>,
    cur_piece_leaves: Vec<[u8; 32]>,
    piece_hashes: Vec<[u8; 32]>,
    total_bytes: u64,
}

impl MerkleBuilder {
    pub fn new(piece_length: u64) -> Result<Self> {
        if piece_length < BLOCK_SIZE as u64 || !piece_length.is_power_of_two() {
            return Err(BtError::InvalidTorrent(format!(
                "piece_length {piece_length} must be a power of two >= {BLOCK_SIZE}"
            )));
        }
        let blocks_per_piece = (piece_length / BLOCK_SIZE as u64) as usize;
        Ok(Self {
            piece_length,
            blocks_per_piece,
            block_buf: Vec::with_capacity(BLOCK_SIZE),
            cur_piece_leaves: Vec::with_capacity(blocks_per_piece),
            piece_hashes: Vec::new(),
            total_bytes: 0,
        })
    }

    pub fn update(&mut self, mut chunk: &[u8]) {
        self.total_bytes += chunk.len() as u64;
        while !chunk.is_empty() {
            let space = BLOCK_SIZE - self.block_buf.len();
            let take = chunk.len().min(space);
            self.block_buf.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];

            if self.block_buf.len() == BLOCK_SIZE {
                let hash = sha256_bytes(&self.block_buf);
                self.block_buf.clear();
                self.cur_piece_leaves.push(hash);
                if self.cur_piece_leaves.len() == self.blocks_per_piece {
                    let ph = fold_balanced(&self.cur_piece_leaves, ZERO_HASH);
                    self.piece_hashes.push(ph);
                    self.cur_piece_leaves.clear();
                }
            }
        }
    }

    /// Finalize into `(pieces_root, piece_layer)`.
    /// Per BEP-52: empty files yield `(None, vec![])`; files `<= piece_length` emit an empty
    /// `piece_layer`.
    pub fn finalize(mut self) -> (Option<[u8; 32]>, Vec<[u8; 32]>) {
        if self.total_bytes == 0 {
            return (None, Vec::new());
        }
        if !self.block_buf.is_empty() {
            let hash = sha256_bytes(&self.block_buf);
            self.block_buf.clear();
            self.cur_piece_leaves.push(hash);
        }

        if self.total_bytes <= self.piece_length {
            if self.piece_hashes.len() == 1 {
                return (Some(self.piece_hashes[0]), Vec::new());
            }
            let root = fold_balanced(&self.cur_piece_leaves, ZERO_HASH);
            return (Some(root), Vec::new());
        }

        // Multi-piece file: pad trailing partial piece up to blocks_per_piece leaves.
        if !self.cur_piece_leaves.is_empty() {
            self.cur_piece_leaves
                .resize(self.blocks_per_piece, ZERO_HASH);
            let ph = fold_balanced(&self.cur_piece_leaves, ZERO_HASH);
            self.piece_hashes.push(ph);
            self.cur_piece_leaves.clear();
        }

        let piece_pad = subtree_zero_hash(self.blocks_per_piece);
        let root = fold_balanced(&self.piece_hashes, piece_pad);
        (Some(root), self.piece_hashes)
    }
}

/// Streaming BEP-3 v1 SHA-1 piece hasher with optional BEP-47 zero padding on the final piece.
pub struct V1PieceHasher {
    piece_length: u64,
    hasher: Sha1,
    in_piece: u64,
    pieces: Vec<[u8; 20]>,
}

impl V1PieceHasher {
    pub fn new(piece_length: u64) -> Self {
        Self {
            piece_length,
            hasher: Sha1::new(),
            in_piece: 0,
            pieces: Vec::new(),
        }
    }

    pub fn update(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            let remain = (self.piece_length - self.in_piece) as usize;
            let take = chunk.len().min(remain);
            self.hasher.update(&chunk[..take]);
            self.in_piece += take as u64;
            chunk = &chunk[take..];

            if self.in_piece == self.piece_length {
                let digest = std::mem::take(&mut self.hasher).finalize();
                let mut out = [0u8; 20];
                out.copy_from_slice(&digest);
                self.pieces.push(out);
                self.in_piece = 0;
            }
        }
    }

    /// Finalize the trailing partial piece. If `pad_final_piece` is true (every non-final file
    /// in a hybrid torrent), zero-pad the remainder to `piece_length` to match `.pad/<N>`.
    pub fn finalize(mut self, pad_final_piece: bool) -> Vec<[u8; 20]> {
        if self.in_piece > 0 {
            if pad_final_piece {
                let mut pad_left = self.piece_length - self.in_piece;
                let zeros = [0u8; 16 * 1024];
                while pad_left > 0 {
                    let n = (pad_left as usize).min(zeros.len());
                    self.hasher.update(&zeros[..n]);
                    pad_left -= n as u64;
                }
            }
            let digest = self.hasher.finalize();
            let mut out = [0u8; 20];
            out.copy_from_slice(&digest);
            self.pieces.push(out);
        }
        self.pieces
    }
}

/// Single-pass streaming file hasher computing full SHA-256, BEP-52 Merkle tree, and v1 SHA-1.
pub struct StreamingFileHasher {
    file_sha256: pipe_pq::Sha256Hasher,
    merkle: MerkleBuilder,
    v1: V1PieceHasher,
    total_bytes: u64,
}

impl StreamingFileHasher {
    pub fn new(piece_length: u64) -> Result<Self> {
        Ok(Self {
            file_sha256: pipe_pq::Sha256Hasher::new(),
            merkle: MerkleBuilder::new(piece_length)?,
            v1: V1PieceHasher::new(piece_length),
            total_bytes: 0,
        })
    }

    pub fn update(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.total_bytes += chunk.len() as u64;
        self.file_sha256.update(chunk);
        self.merkle.update(chunk);
        self.v1.update(chunk);
    }

    pub fn finalize(self, pad_final_piece: bool) -> FileHashResult {
        let sha256_hex = hex::encode(self.file_sha256.finalize());
        let (pieces_root, piece_layer) = self.merkle.finalize();
        let v1_piece_sha1 = self.v1.finalize(pad_final_piece);
        FileHashResult {
            size_bytes: self.total_bytes,
            sha256_hex,
            pieces_root,
            piece_layer,
            v1_piece_sha1,
        }
    }
}

/// Stream a `Read` source in 256 KiB chunks into `StreamingFileHasher`.
pub fn stream_hash_reader<R: Read>(
    mut reader: R,
    piece_length: u64,
    pad_final_piece: bool,
) -> Result<FileHashResult> {
    let mut hasher = StreamingFileHasher::new(piece_length)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize(pad_final_piece))
}

/// Verify a piece's raw bytes against its expected BEP-52 piece hash (or `pieces_root` for
/// single-piece files).
pub fn verify_piece_bytes(
    data: &[u8],
    expected_hash: &[u8; 32],
    piece_length: u64,
    is_single_piece_file: bool,
) -> bool {
    if data.is_empty()
        || piece_length < BLOCK_SIZE as u64
        || !piece_length.is_power_of_two()
        || (data.len() as u64) > piece_length
    {
        return false;
    }
    let blocks_per_piece = (piece_length / BLOCK_SIZE as u64) as usize;
    let raw_leaves = data.len().div_ceil(BLOCK_SIZE);
    let padded_len = if !is_single_piece_file && raw_leaves < blocks_per_piece {
        blocks_per_piece
    } else {
        raw_leaves
    };
    let target = padded_len.next_power_of_two();
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(target);
    for chunk in data.chunks(BLOCK_SIZE) {
        leaves.push(sha256_bytes(chunk));
    }
    leaves.resize(target, ZERO_HASH);
    fold_in_place(&mut leaves) == *expected_hash
}

/// Verify a piece's precomputed 16 KiB SHA-256 leaf hashes against its expected BEP-52 piece
/// hash (or `pieces_root` for single-piece files) without re-hashing the raw payload bytes.
pub fn verify_piece_leaves(
    raw_leaves: &[[u8; 32]],
    expected_hash: &[u8; 32],
    piece_length: u64,
    is_single_piece_file: bool,
) -> bool {
    if raw_leaves.is_empty() || piece_length < BLOCK_SIZE as u64 || !piece_length.is_power_of_two()
    {
        return false;
    }
    let blocks_per_piece = (piece_length / BLOCK_SIZE as u64) as usize;
    if raw_leaves.len() > blocks_per_piece {
        return false;
    }
    let padded_len = if !is_single_piece_file && raw_leaves.len() < blocks_per_piece {
        blocks_per_piece
    } else {
        raw_leaves.len()
    };
    let target = padded_len.next_power_of_two();
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(target);
    leaves.extend_from_slice(raw_leaves);
    leaves.resize(target, ZERO_HASH);
    fold_in_place(&mut leaves) == *expected_hash
}

/// Verify a full piece layer against a file's `pieces_root` (BEP-52).
pub fn verify_piece_layer(
    pieces_root: &[u8; 32],
    piece_layer: &[[u8; 32]],
    piece_length: u64,
) -> bool {
    if piece_layer.is_empty() || piece_length < BLOCK_SIZE as u64 || !piece_length.is_power_of_two()
    {
        return false;
    }
    let blocks_per_piece = (piece_length / BLOCK_SIZE as u64) as usize;
    let piece_pad = subtree_zero_hash(blocks_per_piece);
    fold_balanced(piece_layer, piece_pad) == *pieces_root
}

/// Verify a single 16 KiB block using its BEP-52 Merkle proof (`uncles` ordered bottom-up)
/// at an exact tree depth (`expected_depth`) to prevent leaf/internal-node confusion and index aliasing.
pub fn verify_block_proof(
    block_data: &[u8],
    block_index_in_subtree: usize,
    uncles: &[[u8; 32]],
    expected_depth: usize,
    expected_ancestor: &[u8; 32],
) -> bool {
    if block_data.is_empty() || block_data.len() > BLOCK_SIZE || uncles.len() != expected_depth {
        return false;
    }
    let mut hash = sha256_bytes(block_data);
    let mut idx = block_index_in_subtree;
    for sibling in uncles {
        hash = if idx.is_multiple_of(2) {
            hash_pair(&hash, sibling)
        } else {
            hash_pair(sibling, &hash)
        };
        idx /= 2;
    }
    idx == 0 && hash == *expected_ancestor
}

/// Build an entire Merkle tree for a single piece's blocks so a seeder can answer BEP-52
/// `hash_request` queries for 16 KiB block proofs or uncle layers.
pub fn build_piece_block_hashes(piece_data: &[u8], pad_to_blocks: usize) -> Vec<[u8; 32]> {
    let mut leaves: Vec<[u8; 32]> = piece_data.chunks(BLOCK_SIZE).map(sha256_bytes).collect();
    let target = pad_to_blocks.max(leaves.len()).next_power_of_two();
    leaves.resize(target, ZERO_HASH);
    leaves
}

/// Compute the Merkle uncle path for leaf `index` inside a power-of-two leaf slice.
pub fn merkle_uncles(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    merkle_uncles_with_pad(leaves, index, ZERO_HASH)
}

/// Precompute upper internal Merkle tree levels (levels 1..root-1, excluding level 0 `leaves`
/// and the root itself) for a padded leaf layer so repeated uncle lookups run in O(log N)
/// without re-hashing the entire tree.
pub fn build_upper_merkle_levels(leaves: &[[u8; 32]], pad_hash: [u8; 32]) -> Vec<Vec<[u8; 32]>> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let target = leaves.len().next_power_of_two();
    let mut upper = Vec::with_capacity(target.trailing_zeros().saturating_sub(1) as usize);
    let mut next_len = target / 2;
    if next_len <= 1 {
        return upper;
    }
    let mut cur = Vec::with_capacity(next_len);
    for i in 0..next_len {
        let left = leaves.get(2 * i).unwrap_or(&pad_hash);
        let right = leaves.get(2 * i + 1).unwrap_or(&pad_hash);
        cur.push(hash_pair(left, right));
    }
    while cur.len() > 1 {
        next_len = cur.len() / 2;
        if next_len <= 1 {
            upper.push(cur);
            break;
        }
        let mut parent = Vec::with_capacity(next_len);
        for i in 0..next_len {
            parent.push(hash_pair(&cur[2 * i], &cur[2 * i + 1]));
        }
        upper.push(cur);
        cur = parent;
    }
    upper
}

/// Extract the Merkle uncle path for `index` in O(log N) using `leaves` (level 0) and
/// precomputed `upper` levels from `build_upper_merkle_levels`.
pub fn merkle_uncles_from_upper(
    leaves: &[[u8; 32]],
    upper: &[Vec<[u8; 32]>],
    mut index: usize,
    pad_hash: [u8; 32],
) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let target = leaves.len().next_power_of_two();
    if index >= target {
        return Vec::new();
    }
    let mut uncles = Vec::with_capacity(upper.len() + 1);
    uncles.push(leaves.get(index ^ 1).copied().unwrap_or(pad_hash));
    index /= 2;
    for level in upper {
        if let Some(&sibling) = level.get(index ^ 1) {
            uncles.push(sibling);
        } else {
            break;
        }
        index /= 2;
    }
    uncles
}

/// Compute the Merkle uncle path for node `index` inside a slice padded with `pad_hash`
/// up to the next power of two. Returns empty if `index` is out of bounds or tree has <= 1 leaf.
pub fn merkle_uncles_with_pad(
    leaves: &[[u8; 32]],
    mut index: usize,
    pad_hash: [u8; 32],
) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let target = leaves.len().next_power_of_two();
    if index >= target {
        return Vec::new();
    }
    let mut layer = Vec::with_capacity(target);
    layer.extend_from_slice(leaves);
    layer.resize(target, pad_hash);
    let mut uncles = Vec::with_capacity(target.trailing_zeros() as usize);
    let mut len = layer.len();
    while len > 1 {
        let sibling_idx = index ^ 1;
        let Some(sibling) = layer.get(sibling_idx).copied() else {
            break;
        };
        uncles.push(sibling);
        let next_len = len / 2;
        for i in 0..next_len {
            layer[i] = hash_pair(&layer[2 * i], &layer[2 * i + 1]);
        }
        len = next_len;
        index /= 2;
    }
    uncles
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    pipe_pq::sha256(data)
}

pub fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    sha256_bytes(&buf)
}

fn zero_hash_table() -> &'static [[u8; 32]; 32] {
    static TABLE: OnceLock<[[u8; 32]; 32]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [ZERO_HASH; 32];
        for i in 1..table.len() {
            table[i] = hash_pair(&table[i - 1], &table[i - 1]);
        }
        table
    })
}

/// Compute the virtual empty-subtree hash at height `log2(blocks_per_piece)`.
pub fn subtree_zero_hash(blocks_per_piece: usize) -> [u8; 32] {
    if blocks_per_piece <= 1 {
        return ZERO_HASH;
    }
    let height = blocks_per_piece.next_power_of_two().trailing_zeros() as usize;
    let table = zero_hash_table();
    if let Some(&cached) = table.get(height) {
        return cached;
    }
    let mut h = table[table.len() - 1];
    for _ in (table.len() - 1)..height {
        h = hash_pair(&h, &h);
    }
    h
}

/// Fold a power-of-two slice of hashes in-place to its Merkle root with zero extra allocations.
fn fold_in_place(layer: &mut [[u8; 32]]) -> [u8; 32] {
    let mut len = layer.len();
    debug_assert!(len > 0 && len.is_power_of_two());
    while len > 1 {
        let next_len = len / 2;
        for i in 0..next_len {
            layer[i] = hash_pair(&layer[2 * i], &layer[2 * i + 1]);
        }
        len = next_len;
    }
    layer[0]
}

pub fn fold_balanced(nodes: &[[u8; 32]], pad_hash: [u8; 32]) -> [u8; 32] {
    if nodes.is_empty() {
        return pad_hash;
    }
    if nodes.len() == 1 {
        return nodes[0];
    }
    let target = nodes.len().next_power_of_two();
    let half = target / 2;
    let mut layer = Vec::with_capacity(half);
    for i in 0..half {
        let left = nodes.get(2 * i).unwrap_or(&pad_hash);
        let right = nodes.get(2 * i + 1).unwrap_or(&pad_hash);
        layer.push(hash_pair(left, right));
    }
    fold_in_place(&mut layer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_produces_no_root_or_layer() {
        let res = stream_hash_reader(&b""[..], 32 * 1024, false).unwrap();
        assert_eq!(res.size_bytes, 0);
        assert!(res.pieces_root.is_none());
        assert!(res.piece_layer.is_empty());
        assert!(res.v1_piece_sha1.is_empty());
    }

    #[test]
    fn single_block_file_root_equals_sha256() {
        let payload = b"hello pipe bittorrent";
        let res = stream_hash_reader(&payload[..], 256 * 1024, false).unwrap();
        assert_eq!(res.pieces_root, Some(sha256_bytes(payload)));
        assert!(res.piece_layer.is_empty());
        assert!(verify_piece_bytes(
            payload,
            &res.pieces_root.unwrap(),
            256 * 1024,
            true
        ));
    }

    #[test]
    fn multi_piece_streaming_matches_direct_leaf_tree() {
        // 5 blocks of 16 KiB = 80 KiB with 32 KiB pieces (2 blocks/piece -> 3 pieces, padded to 4 pieces = 8 leaves).
        let piece_len = 32 * 1024u64;
        let data: Vec<u8> = (0..(5 * BLOCK_SIZE + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let res = stream_hash_reader(data.as_slice(), piece_len, true).unwrap();
        let root = res.pieces_root.unwrap();
        assert_eq!(res.piece_layer.len(), 3);
        assert!(verify_piece_layer(&root, &res.piece_layer, piece_len));

        // Direct full leaf-level computation (pad leaves to 8 with ZERO_HASH):
        let direct_leaves: Vec<[u8; 32]> = data.chunks(BLOCK_SIZE).map(sha256_bytes).collect();
        assert_eq!(direct_leaves.len(), 6);
        let direct_root = fold_balanced(&direct_leaves, ZERO_HASH);
        assert_eq!(root, direct_root);

        // Verify each piece and single 16 KiB block proof inside piece 0
        for (idx, piece_chunk) in data.chunks(piece_len as usize).enumerate() {
            assert!(verify_piece_bytes(
                piece_chunk,
                &res.piece_layer[idx],
                piece_len,
                false
            ));
        }
        let p0_leaves = build_piece_block_hashes(&data[..piece_len as usize], 2);
        let uncles = merkle_uncles(&p0_leaves, 1);
        assert!(verify_block_proof(
            &data[BLOCK_SIZE..2 * BLOCK_SIZE],
            1,
            &uncles,
            1,
            &res.piece_layer[0]
        ));
        // Aliased index (>= 2^expected_depth) and wrong depth must fail proof
        assert!(!verify_block_proof(
            &data[BLOCK_SIZE..2 * BLOCK_SIZE],
            3,
            &uncles,
            1,
            &res.piece_layer[0]
        ));
        assert!(!verify_block_proof(
            &data[BLOCK_SIZE..2 * BLOCK_SIZE],
            1,
            &[],
            1,
            &res.piece_layer[0]
        ));
        // Tampered block must fail proof
        let mut bad = data[BLOCK_SIZE..2 * BLOCK_SIZE].to_vec();
        bad[0] ^= 0xff;
        assert!(!verify_block_proof(
            &bad,
            1,
            &uncles,
            1,
            &res.piece_layer[0]
        ));
    }

    #[test]
    fn v1_padding_matches_explicit_zero_pad() {
        let piece_len = 32 * 1024u64;
        let data = vec![0x42u8; 40 * 1024];
        let padded_res = stream_hash_reader(data.as_slice(), piece_len, true).unwrap();
        let unpadded_res = stream_hash_reader(data.as_slice(), piece_len, false).unwrap();
        assert_eq!(padded_res.v1_piece_sha1.len(), 2);
        assert_eq!(padded_res.v1_piece_sha1[0], unpadded_res.v1_piece_sha1[0]);
        assert_ne!(padded_res.v1_piece_sha1[1], unpadded_res.v1_piece_sha1[1]);

        let mut expected_second = vec![0x42u8; 8 * 1024];
        expected_second.resize(piece_len as usize, 0);
        let expected_sha1 = Sha1::digest(&expected_second);
        assert_eq!(padded_res.v1_piece_sha1[1].as_slice(), &expected_sha1[..]);
    }
}
