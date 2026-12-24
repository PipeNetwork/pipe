/-!
# AnonRing.EpochNullifier — Sorted Epoch Non-Membership Soundness

Formalizes the core soundness lemma behind Tachyon-style pruned epoch nullifier
trees (`anthropics/crypto-notes`, `000012-pq-zcash` Chapter 5):
in a strictly sorted list of finalized epoch nullifiers, exhibiting two adjacent
entries `xs[i] < target < xs[i + 1]` proves `target` does not appear anywhere
in `xs` — allowing validators to prune historical nullifiers while still
preventing double-spends.
-/

namespace AnonRing.EpochNullifier

/-- Strictly increasing list of finalized epoch nullifiers. -/
def StrictlySorted (xs : List Nat) : Prop :=
  ∀ (i j : Nat) (hi : i < xs.length) (hj : j < xs.length), i < j → xs[i] < xs[j]

/-- **Sorted Adjacent Non-Membership Theorem:**
    If `xs` is strictly sorted and `xs[i] < target < xs[i + 1]`, then `target` is
    absent from every index `k < xs.length`. -/
theorem sorted_adjacent_implies_absent
    (xs : List Nat)
    (hsort : StrictlySorted xs)
    (i : Nat)
    (hi1 : i + 1 < xs.length)
    (target : Nat)
    (hlow : xs[i]'(Nat.lt_trans (Nat.lt_succ_self i) hi1) < target)
    (hhigh : target < xs[i + 1]'hi1) :
    ∀ (k : Nat) (hk : k < xs.length), xs[k] ≠ target := by
  intro k hk heq
  by_cases hle : k ≤ i
  · by_cases hki : k = i
    · subst hki
      exact Nat.ne_of_lt hlow heq
    · have hlt : k < i := Nat.lt_of_le_of_ne hle hki
      have hxlt : xs[k] < xs[i]'(Nat.lt_trans (Nat.lt_succ_self i) hi1) :=
        hsort k i hk (Nat.lt_trans (Nat.lt_succ_self i) hi1) hlt
      exact Nat.ne_of_lt (Nat.lt_trans hxlt hlow) heq
  · have hge : i + 1 ≤ k := by omega
    by_cases hki1 : k = i + 1
    · subst hki1
      exact Nat.ne_of_gt hhigh heq
    · have hgt : i + 1 < k := Nat.lt_of_le_of_ne hge (Ne.symm hki1)
      have hxgt : xs[i + 1]'hi1 < xs[k] :=
        hsort (i + 1) k hi1 hk hgt
      exact Nat.ne_of_gt (Nat.lt_trans hhigh hxgt) heq

/-- Convenience corollary expressed via `List.mem` (`target ∉ xs`). -/
theorem sorted_adjacent_not_mem
    (xs : List Nat)
    (hsort : StrictlySorted xs)
    (i : Nat)
    (hi1 : i + 1 < xs.length)
    (target : Nat)
    (hlow : xs[i]'(Nat.lt_trans (Nat.lt_succ_self i) hi1) < target)
    (hhigh : target < xs[i + 1]'hi1) :
    target ∉ xs := by
  intro hmem
  rw [List.mem_iff_getElem] at hmem
  obtain ⟨k, hk, heq⟩ := hmem
  exact sorted_adjacent_implies_absent xs hsort i hi1 target hlow hhigh k hk heq

/-- Specification of Tachyon-style epoch nullifier non-spend checking across:
    - the current live epoch `currentEpoch`,
    - the previous live retained epoch `currentEpoch - 1` (when `noteCreatedEpoch < currentEpoch`),
    - and every strictly sorted pruned epoch `ep` with `noteCreatedEpoch ≤ ep < currentEpoch - 1`. -/
structure EpochNonSpendSpec
    (noteCreatedEpoch currentEpoch : Nat)
    (nfForEpoch : Nat → Nat)
    (liveSpent : Nat → Nat → Bool)
    (prunedTree : Nat → List Nat) : Prop where
  created_le_current : noteCreatedEpoch ≤ currentEpoch
  current_unspent : liveSpent currentEpoch (nfForEpoch currentEpoch) = false
  prev_unspent :
    0 < currentEpoch →
    noteCreatedEpoch < currentEpoch →
    liveSpent (currentEpoch - 1) (nfForEpoch (currentEpoch - 1)) = false
  pruned_sorted_adjacent :
    ∀ ep, noteCreatedEpoch ≤ ep → ep + 1 < currentEpoch →
      StrictlySorted (prunedTree ep) ∧
      ∃ (i : Nat) (hi1 : i + 1 < (prunedTree ep).length),
        (prunedTree ep)[i]'(Nat.lt_trans (Nat.lt_succ_self i) hi1) < nfForEpoch ep ∧
        nfForEpoch ep < (prunedTree ep)[i + 1]'hi1

/-- **Epoch Accumulator Double-Spend Prevention Theorem:**
    Any spend satisfying `EpochNonSpendSpec` has NOT been spent in ANY epoch
    `ep ∈ [noteCreatedEpoch, currentEpoch]` — neither in live retained epochs
    (`currentEpoch`, `currentEpoch - 1`) nor in any pruned historical epoch tree. -/
theorem epoch_accumulator_prevents_double_spend
    (noteCreatedEpoch currentEpoch : Nat)
    (nfForEpoch : Nat → Nat)
    (liveSpent : Nat → Nat → Bool)
    (prunedTree : Nat → List Nat)
    (hspec : EpochNonSpendSpec noteCreatedEpoch currentEpoch nfForEpoch liveSpent prunedTree) :
    ∀ ep, noteCreatedEpoch ≤ ep → ep ≤ currentEpoch →
      (ep = currentEpoch → liveSpent ep (nfForEpoch ep) = false) ∧
      (ep + 1 = currentEpoch → liveSpent ep (nfForEpoch ep) = false) ∧
      (ep + 1 < currentEpoch → nfForEpoch ep ∉ prunedTree ep) := by
  intro ep hlo hhi
  refine ⟨?_, ?_, ?_⟩
  · intro heq
    subst heq
    exact hspec.current_unspent
  · intro hprev
    have hpos : 0 < currentEpoch := by omega
    have hlt : noteCreatedEpoch < currentEpoch := by omega
    have heq : ep = currentEpoch - 1 := by omega
    subst heq
    exact hspec.prev_unspent hpos hlt
  · intro hpruned
    obtain ⟨hsort, i, hi1, hl, hh⟩ := hspec.pruned_sorted_adjacent ep hlo hpruned
    exact sorted_adjacent_not_mem (prunedTree ep) hsort i hi1 (nfForEpoch ep) hl hh

end AnonRing.EpochNullifier
