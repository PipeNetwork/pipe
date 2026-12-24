//! Tachyon-style epoch-rotating nullifier trees & pruned non-membership proofs
//! (`anthropics/crypto-notes`, `000012-pq-zcash` Chapter 5).
//!
//! Validators only retain full live nullifier sets for the most recent
//! `RETAINED_LIVE_EPOCHS = 2` epochs. Older epochs are sealed into a sorted
//! `c = 512`-bit PQ sponge Merkle tree (`SortedEpochTree`), and spenders prove
//! historical non-membership by exhibiting adjacent leaves `left_leaf < nf < right_leaf`
//! (soundness mechanized in Lean 4: `AnonRing.EpochNullifier.sorted_adjacent_implies_absent`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use crate::error::RingError;
use crate::pq_sponge::{
    pq_epoch_empty_node, pq_epoch_leaf_hash, pq_epoch_root_commit, pq_merkle_pair,
    PQ_DOMAIN_EPOCH_TREE,
};

/// Default slots per epoch (matching Tachyon's ~3.6-day epoch analogy scaled to Solana slots).
pub const DEFAULT_EPOCH_SLOTS: u64 = 4_096;
/// Number of recent epochs whose raw nullifier sets remain resident on validators.
pub const RETAINED_LIVE_EPOCHS: u64 = 2;

const MIN_SENTINEL: [u8; 32] = [0x00u8; 32];
const MAX_SENTINEL: [u8; 32] = [0xffu8; 32];

/// Proof that `target_nf` did NOT appear in finalized `epoch` (`left_leaf < target_nf < right_leaf`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochNonMembershipProof {
    pub epoch: u64,
    pub leaf_count: u64,
    pub left_leaf: [u8; 32],
    pub right_leaf: [u8; 32],
    pub left_index: u64,
    pub left_siblings: Vec<[u8; 32]>,
    pub right_siblings: Vec<[u8; 32]>,
}

/// Strictly sorted finalized epoch tree with `[0x00; 32]` and `[0xff; 32]` sentinels.
#[derive(Clone, Debug)]
pub struct SortedEpochTree {
    pub epoch: u64,
    pub depth: u8,
    leaves: Vec<[u8; 32]>,
    levels: Vec<Vec<[u8; 32]>>,
}

impl SortedEpochTree {
    /// Build a strictly sorted Merkle tree over all nullifiers published in `epoch`.
    /// Uses domain-separated leaf hashing (`PQ_DOMAIN_EPOCH_LEAF`) and commits `(epoch, depth)`
    /// into the returned root (`PQ_DOMAIN_EPOCH_ROOT`).
    pub fn from_nullifiers<I>(epoch: u64, nullifiers: I) -> Self
    where
        I: IntoIterator<Item = [u8; 32]>,
    {
        let mut set = BTreeSet::new();
        set.insert(MIN_SENTINEL);
        set.insert(MAX_SENTINEL);
        for nf in nullifiers {
            set.insert(nf);
        }
        let leaves: Vec<[u8; 32]> = set.into_iter().collect();
        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(pq_epoch_leaf_hash).collect();
        let mut levels: Vec<Vec<[u8; 32]>> = vec![leaf_hashes];
        let mut level_idx: u8 = 0;
        while levels.last().is_some_and(|lvl| lvl.len() > 1) {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            let empty = pq_epoch_empty_node(level_idx);
            let mut i = 0;
            while i < prev.len() {
                let left = prev[i];
                let right = if i + 1 < prev.len() {
                    prev[i + 1]
                } else {
                    empty
                };
                next.push(pq_merkle_pair(PQ_DOMAIN_EPOCH_TREE, &left, &right));
                i += 2;
            }
            levels.push(next);
            level_idx = level_idx.saturating_add(1);
        }
        let depth = levels.len().saturating_sub(1) as u8;
        Self {
            epoch,
            depth,
            leaves,
            levels,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        let raw_root = self
            .levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(MIN_SENTINEL);
        pq_epoch_root_commit(self.epoch, self.depth, self.leaves.len() as u64, &raw_root)
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    fn siblings_for(&self, mut idx: usize) -> Vec<[u8; 32]> {
        let mut sibs = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for (level_idx, level) in self
            .levels
            .iter()
            .take(self.levels.len().saturating_sub(1))
            .enumerate()
        {
            if idx & 1 == 0 {
                if idx + 1 < level.len() {
                    sibs.push(level[idx + 1]);
                } else {
                    sibs.push(pq_epoch_empty_node(level_idx as u8));
                }
            } else {
                sibs.push(level[idx - 1]);
            }
            idx >>= 1;
        }
        sibs
    }

    /// Generate a non-membership proof showing `left_leaf < target_nf < right_leaf`.
    /// Fails with `NullifierAlreadySpent` if `target_nf` is present (or equals a sentinel).
    pub fn prove_non_membership(
        &self,
        target_nf: &[u8; 32],
    ) -> Result<EpochNonMembershipProof, RingError> {
        match self.leaves.binary_search(target_nf) {
            Ok(_) => Err(RingError::NullifierAlreadySpent),
            Err(insert_pos) => {
                if insert_pos == 0 || insert_pos >= self.leaves.len() {
                    return Err(RingError::NullifierAlreadySpent);
                }
                let left_idx = insert_pos - 1;
                let right_idx = insert_pos;
                Ok(EpochNonMembershipProof {
                    epoch: self.epoch,
                    leaf_count: self.leaves.len() as u64,
                    left_leaf: self.leaves[left_idx],
                    right_leaf: self.leaves[right_idx],
                    left_index: left_idx as u64,
                    left_siblings: self.siblings_for(left_idx),
                    right_siblings: self.siblings_for(right_idx),
                })
            }
        }
    }
}

fn reconstruct_root(leaf: &[u8; 32], mut idx: u64, siblings: &[[u8; 32]]) -> [u8; 32] {
    let mut cur = pq_epoch_leaf_hash(leaf);
    for sib in siblings {
        if idx & 1 == 0 {
            cur = pq_merkle_pair(PQ_DOMAIN_EPOCH_TREE, &cur, sib);
        } else {
            cur = pq_merkle_pair(PQ_DOMAIN_EPOCH_TREE, sib, &cur);
        }
        idx >>= 1;
    }
    cur
}

/// Verify an epoch non-membership proof against the pruned `(epoch, depth)`-committed `epoch_root`.
pub fn verify_epoch_non_membership(
    epoch_root: &[u8; 32],
    target_nf: &[u8; 32],
    proof: &EpochNonMembershipProof,
) -> Result<(), RingError> {
    if proof.left_leaf >= *target_nf || *target_nf >= proof.right_leaf {
        return Err(RingError::NullifierAlreadySpent);
    }
    if proof.left_siblings.len() != proof.right_siblings.len() || proof.left_siblings.len() > 64 {
        return Err(RingError::InvalidMerkleProof);
    }
    let Some(right_index) = proof.left_index.checked_add(1) else {
        return Err(RingError::InvalidMerkleProof);
    };
    let depth = proof.left_siblings.len() as u8;
    if depth == 0
        || proof.leaf_count < 2
        || right_index >= proof.leaf_count
        || (depth < 64 && right_index >= (1u64 << depth))
    {
        return Err(RingError::InvalidMerkleProof);
    }
    let left_raw = reconstruct_root(&proof.left_leaf, proof.left_index, &proof.left_siblings);
    let right_raw = reconstruct_root(&proof.right_leaf, right_index, &proof.right_siblings);
    let left_root = pq_epoch_root_commit(proof.epoch, depth, proof.leaf_count, &left_raw);
    let right_root = pq_epoch_root_commit(proof.epoch, depth, proof.leaf_count, &right_raw);
    if left_root != *epoch_root || right_root != *epoch_root {
        return Err(RingError::UnknownMerkleRoot);
    }
    Ok(())
}

/// Validator-side accumulator retaining only `RETAINED_LIVE_EPOCHS` raw nullifier sets
/// and compact 32-byte sorted-tree roots for all older finalized epochs.
#[derive(Clone, Debug, Default)]
pub struct EpochNullifierAccumulator {
    pub live_epochs: BTreeMap<u64, BTreeSet<[u8; 32]>>,
    pub pruned_roots: BTreeMap<u64, [u8; 32]>,
}

impl EpochNullifierAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_live(&mut self, epoch: u64, nf: [u8; 32]) -> Result<(), RingError> {
        if self.pruned_roots.contains_key(&epoch) {
            return Err(RingError::ProofExpired);
        }
        let set = self.live_epochs.entry(epoch).or_default();
        if !set.insert(nf) {
            return Err(RingError::NullifierAlreadySpent);
        }
        Ok(())
    }

    /// Seal `epoch` into a `SortedEpochTree`, record its 32-byte root idempotently, and drop raw
    /// nullifiers for epochs strictly older than `current_epoch - (RETAINED_LIVE_EPOCHS - 1)`.
    pub fn seal_and_prune_epoch(&mut self, epoch: u64, current_epoch: u64) -> [u8; 32] {
        let root = if let Some(&existing) = self.pruned_roots.get(&epoch) {
            self.live_epochs.remove(&epoch);
            existing
        } else {
            let raw = self.live_epochs.remove(&epoch).unwrap_or_default();
            let tree = SortedEpochTree::from_nullifiers(epoch, raw);
            let r = tree.root();
            self.pruned_roots.insert(epoch, r);
            r
        };

        let min_live = current_epoch.saturating_sub(RETAINED_LIVE_EPOCHS - 1);
        let to_prune: Vec<u64> = self
            .live_epochs
            .keys()
            .copied()
            .filter(|&e| e < min_live)
            .collect();
        for old_ep in to_prune {
            if !self.pruned_roots.contains_key(&old_ep) {
                let old_raw = self.live_epochs.remove(&old_ep).unwrap_or_default();
                let old_tree = SortedEpochTree::from_nullifiers(old_ep, old_raw);
                self.pruned_roots.insert(old_ep, old_tree.root());
            } else {
                self.live_epochs.remove(&old_ep);
            }
        }
        root
    }

    /// Verify non-spend across ALL epochs in `[note_created_epoch ..= current_epoch]`:
    /// - Current live epoch `current_epoch` (`current_epoch_nf`).
    /// - Previous retained live epoch `current_epoch - 1` (`prev_epoch_nf` REQUIRED whenever
    ///   `note_created_epoch < current_epoch`).
    /// - Every pruned epoch in `note_created_epoch .. current_epoch - (RETAINED_LIVE_EPOCHS - 1)`
    ///   (fails CLOSED with `UnknownMerkleRoot` if any historical epoch root is missing).
    /// - Optional boundary look-ahead epoch `current_epoch + 1` (`next_epoch_nf`).
    pub fn verify_and_record_spend(
        &mut self,
        note_created_epoch: u64,
        current_epoch: u64,
        current_epoch_nf: [u8; 32],
        prev_epoch_nf: Option<[u8; 32]>,
        next_epoch_nf: Option<[u8; 32]>,
        historical_proofs: &[(EpochNonMembershipProof, [u8; 32])],
    ) -> Result<(), RingError> {
        if note_created_epoch > current_epoch {
            return Err(RingError::InvalidInstructionData);
        }
        let min_live = current_epoch.saturating_sub(RETAINED_LIVE_EPOCHS - 1);

        // 1. Check current live epoch.
        if self
            .live_epochs
            .get(&current_epoch)
            .is_some_and(|s| s.contains(&current_epoch_nf))
        {
            return Err(RingError::NullifierAlreadySpent);
        }

        // 2. Check previous retained live epoch (REQUIRED when note predates current_epoch).
        if current_epoch > 0 && note_created_epoch < current_epoch {
            let prev_ep = current_epoch - 1;
            let Some(pnf) = prev_epoch_nf else {
                return Err(RingError::InvalidInstructionData);
            };
            if self
                .live_epochs
                .get(&prev_ep)
                .is_some_and(|s| s.contains(&pnf))
            {
                return Err(RingError::NullifierAlreadySpent);
            }
            if let Some(root) = self.pruned_roots.get(&prev_ep) {
                let Some((proof, target_nf)) =
                    historical_proofs.iter().find(|(p, _)| p.epoch == prev_ep)
                else {
                    return Err(RingError::UnknownMerkleRoot);
                };
                if *target_nf != pnf {
                    return Err(RingError::InvalidMerkleProof);
                }
                verify_epoch_non_membership(root, target_nf, proof)?;
            }
        }

        // 3. Fail-closed check across every pruned historical epoch.
        for ep in note_created_epoch..min_live {
            let Some(root) = self.pruned_roots.get(&ep) else {
                return Err(RingError::UnknownMerkleRoot);
            };
            let Some((proof, target_nf)) = historical_proofs.iter().find(|(p, _)| p.epoch == ep)
            else {
                return Err(RingError::UnknownMerkleRoot);
            };
            verify_epoch_non_membership(root, target_nf, proof)?;
        }

        // 4. Optional boundary look-ahead check for `current_epoch + 1`.
        if let Some(nnf) = next_epoch_nf {
            if let Some(next_ep) = current_epoch.checked_add(1) {
                if self
                    .live_epochs
                    .get(&next_ep)
                    .is_some_and(|s| s.contains(&nnf))
                {
                    return Err(RingError::NullifierAlreadySpent);
                }
            }
        }

        self.insert_live(current_epoch, current_epoch_nf)?;
        if let Some(nnf) = next_epoch_nf {
            if let Some(next_ep) = current_epoch.checked_add(1) {
                self.insert_live(next_ep, nnf)?;
            }
        }
        Ok(())
    }
}

/// Public witness contract for the future v2 PQ-ZK circuit (`000012-pq-zcash` Ch. 5).
///
/// NOTE: `EpochNullifierAccumulator::verify_and_record_spend` currently checks non-membership
/// against validator-retained live epochs and pruned sorted epoch roots, assuming the caller
/// provides the exact epoch-consistent nullifiers and creation epoch. In production v2 PQ-ZK,
/// the circuit MUST:
/// 1. Keep `note_created_epoch` strictly PRIVATE (never leaked on-chain).
/// 2. Prove `nf_ep = pq_epoch_nullifier(nullifier_sk, commitment, leaf_index, ep)` for the
///    exact same note across every epoch `ep in [note_created_epoch ..= current_epoch]`.
/// 3. Verify every historical `EpochNonMembershipProof` against the chain's pruned roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSpendProofInputs {
    pub current_epoch: u64,
    pub current_epoch_nf: [u8; 32],
    pub prev_epoch_nf: Option<[u8; 32]>,
    pub pruned_roots_commitment: [u8; 32],
}
