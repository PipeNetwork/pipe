import AnonRing.Field
import AnonRing.Poseidon
import AnonRing.Utxo
import AnonRing.Circuit

/-!
# AnonRing.Theorems — Machine-Checked Security & Privacy Proofs

All theorems are proved with zero `sorry`, zero `native_decide`, and zero custom axioms
(depending strictly on Lean 4 standard axioms: `propext`, `Classical.choice`, `Quot.sound`).

Required theorem index:
1. `canonical_encoding_injective`
2. `range_check_soundness`
3. `no_overflow_multi_asset_conservation`
4. `no_double_spend_soundness` (plus `no_double_spend_from_merkle_root`)
5. `relayer_anti_malleability` (plus per-field corollaries & collision extractor)
6. `dummy_utxo_indistinguishability`
7. `circuit_soundness` & `circuit_completeness` (plus `circuit_equivalence`)
-/

namespace AnonRing

/-! ## 1. Canonical Field Encoding Injectivity & Non-Canonical Rejection -/

/-- Byte-to-`Fp` canonical decoding is strictly injective for valid `< p` encodings
    and rejects every non-canonical representation `≥ p`. -/
theorem canonical_encoding_injective :
    (∀ b1 b2 : Bytes32, ∀ x : Fp,
      decodeCanonical b1 = some x → decodeCanonical b2 = some x → b1 = b2) ∧
    (∀ x : Fp, decodeCanonical (encodeCanonical x) = some x) ∧
    (∀ b : Bytes32, p ≤ bytesToNatBE b → decodeCanonical b = none) := by
  refine ⟨?_, decodeCanonical_encodeCanonical, fun _ h => decodeCanonical_rejects_ge_p h⟩
  intro b1 b2 x h1 h2
  unfold decodeCanonical at h1 h2
  have hlt1 : bytesToNatBE b1 < p := by
    by_cases h : bytesToNatBE b1 < p
    · exact h
    · simp [h] at h1
  have hlt2 : bytesToNatBE b2 < p := by
    by_cases h : bytesToNatBE b2 < p
    · exact h
    · simp [h] at h2
  simp only [hlt1, ↓reduceDIte, Option.some.injEq] at h1
  simp only [hlt2, ↓reduceDIte, Option.some.injEq] at h2
  have hv1 : bytesToNatBE b1 = x.val := congrArg ZMod.val h1
  have hv2 : bytesToNatBE b2 = x.val := congrArg ZMod.val h2
  exact bytesToNatBE_injective (hv1.trans hv2.symm)

/-! ## 2. 64-Bit Range Check Soundness -/

/-- Any witness satisfying the 64-bit bit-decomposition constraints satisfies `val.val < 2^64`. -/
theorem range_check_soundness {val : Fp} {bits : Fin 64 → Fp}
    (h : RangeCheck64 val bits) : val.val < 2 ^ 64 :=
  rangeCheck64_sound h

/-- Completeness counterpart: every canonical `val.val < 2^64` has an explicit boolean witness. -/
theorem range_check_completeness {val : Fp} (h : val.val < 2 ^ 64) :
    RangeCheck64 val (natToBits 64 val.val) :=
  rangeCheck64_complete h

/-! ## 3. Overflow-Free Multi-Asset Conservation Over `ℕ` -/

/-- Given `N_in ≤ 40`, `N_out ≤ 40`, and all amounts `< 2^64`, the `Fp` balance equation
    holds exactly over `ℕ` (zero possibility of modular wrap-around inflation). -/
theorem no_overflow_multi_asset_conservation (params : PoseidonParams) {N_in N_out : Nat}
    (hIn : N_in ≤ MAX_N_IN) (hOut : N_out ≤ MAX_N_OUT)
    {pub : PublicInputs N_in N_out} {wit : TransitionWitness N_in N_out}
    (hvalid : ValidAnonymousTransition params pub wit) :
    ∀ a : Fp,
      sumInAssetNat wit a + pubInflowAssetNat wit.tx_ctx a =
      sumOutAssetNat wit a + pubOutflowAssetNat wit.tx_ctx a + feeAssetNat wit.tx_ctx a := by
  intro a
  have hlhs_le : sumInAssetNat wit a + pubInflowAssetNat wit.tx_ctx a ≤ 41 * 2 ^ 64 := by
    have hs : sumInAssetNat wit a ≤ N_in * 2 ^ 64 := by
      apply sumFinNat_le_mul
      intro i
      have hi := (hvalid.inputs_valid i).2.2.1
      exact Nat.le_trans (assetTermNat_le _ _ _) (Nat.le_of_lt hi)
    have hinf : pubInflowAssetNat wit.tx_ctx a ≤ 2 ^ 64 := by
      have h1 := assetTermNat_le wit.tx_ctx.public_delta_asset (publicInflow wit.tx_ctx).val a
      have h2 := publicInflow_val_le hvalid.ctx_is_shield_bool
      exact Nat.le_trans h1 (Nat.le_trans h2 (Nat.le_of_lt hvalid.ctx_delta_lt))
    have hmul : N_in * 2 ^ 64 ≤ 40 * 2 ^ 64 := Nat.mul_le_mul_right _ hIn
    omega
  have hrhs_le :
      sumOutAssetNat wit a + pubOutflowAssetNat wit.tx_ctx a + feeAssetNat wit.tx_ctx a ≤ 42 * 2 ^ 64 := by
    have hs : sumOutAssetNat wit a ≤ N_out * 2 ^ 64 := by
      apply sumFinNat_le_mul
      intro j
      have hj := (hvalid.outputs_valid j).1
      exact Nat.le_trans (assetTermNat_le _ _ _) (Nat.le_of_lt hj)
    have houtf : pubOutflowAssetNat wit.tx_ctx a ≤ 2 ^ 64 := by
      have h1 := assetTermNat_le wit.tx_ctx.public_delta_asset (publicOutflow wit.tx_ctx).val a
      have h2 := publicOutflow_val_le hvalid.ctx_is_shield_bool
      exact Nat.le_trans h1 (Nat.le_trans h2 (Nat.le_of_lt hvalid.ctx_delta_lt))
    have hfee : feeAssetNat wit.tx_ctx a ≤ 2 ^ 64 := by
      exact Nat.le_trans (assetTermNat_le _ _ _) (Nat.le_of_lt hvalid.ctx_fee_lt)
    have hmul : N_out * 2 ^ 64 ≤ 40 * 2 ^ 64 := Nat.mul_le_mul_right _ hOut
    omega
  have hlt_max : 42 * 2 ^ 64 < p := max_sum_lt_p
  have hlhs_lt : sumInAssetNat wit a + pubInflowAssetNat wit.tx_ctx a < p := by omega
  have hrhs_lt :
      sumOutAssetNat wit a + pubOutflowAssetNat wit.tx_ctx a + feeAssetNat wit.tx_ctx a < p := by omega
  have hsum_in_val : (sumInAsset wit a).val = sumInAssetNat wit a := by
    unfold sumInAsset sumInAssetNat
    have heq_f : (fun i => (assetTermFp (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount a).val) =
        (fun i => assetTermNat (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount.val a) := by
      funext i; exact assetTermFp_val _ _ _
    rw [sumFin_val_eq_sumFinNat]
    · rw [heq_f]
    · rw [heq_f]; change sumInAssetNat wit a < p; omega
  have hsum_out_val : (sumOutAsset wit a).val = sumOutAssetNat wit a := by
    unfold sumOutAsset sumOutAssetNat
    have heq_f : (fun j => (assetTermFp (wit.outputs j).asset (wit.outputs j).amount a).val) =
        (fun j => assetTermNat (wit.outputs j).asset (wit.outputs j).amount.val a) := by
      funext j; exact assetTermFp_val _ _ _
    rw [sumFin_val_eq_sumFinNat]
    · rw [heq_f]
    · rw [heq_f]; change sumOutAssetNat wit a < p; omega
  have hinf_val : (pubInflowAsset wit.tx_ctx a).val = pubInflowAssetNat wit.tx_ctx a :=
    assetTermFp_val _ _ _
  have houtf_val : (pubOutflowAsset wit.tx_ctx a).val = pubOutflowAssetNat wit.tx_ctx a :=
    assetTermFp_val _ _ _
  have hfee_val : (relayerFeeAsset wit.tx_ctx a).val = feeAssetNat wit.tx_ctx a :=
    assetTermFp_val _ _ _
  have hfp := congrArg ZMod.val (hvalid.conservation_fp a)
  simp only [Fp.add_val] at hfp
  rw [hsum_in_val, hinf_val, hsum_out_val, houtf_val, hfee_val] at hfp
  have hrhs_part_lt : sumOutAssetNat wit a + pubOutflowAssetNat wit.tx_ctx a < p := by omega
  rw [Nat.mod_eq_of_lt hlhs_lt, Nat.mod_eq_of_lt hrhs_part_lt, Nat.mod_eq_of_lt hrhs_lt] at hfp
  exact hfp

/-! ## 4. Double-Spend Prevention Soundness -/

/-- Hash input of `utxoHash`. -/
def utxoInputs (u : Utxo) : List Fp :=
  [u.owner_pk_hash, u.asset, u.amount, u.blinding,
   u.ring_program_id, u.epk_x, u.epk_y, u.ciphertext_hash]

/-- Hash input of the level-`k` node on the way from `leaf` to the Merkle root. -/
def merkleNodeInputs (params : PoseidonParams) (leaf : Fp) (idxBits : Fin MERKLE_DEPTH → Fp)
    (path : MerklePath) (k : Nat) (hk : k < MERKLE_DEPTH) : List Fp :=
  let cur := merkleFoldBits params leaf idxBits path k (Nat.le_of_lt hk)
  let sib := path.siblings ⟨k, hk⟩
  [cur + idxBits ⟨k, hk⟩ * (sib - cur), sib + idxBits ⟨k, hk⟩ * (cur - sib)]

/-- Two valid transitions spending the same non-dummy UTXO at the same `leaf_index` publish the
    same nullifier, or their UTXO inputs or their owner-key inputs are a Poseidon collision. -/
theorem no_double_spend_soundness (params : PoseidonParams)
    {N_in1 N_out1 N_in2 N_out2 : Nat}
    {pub1 : PublicInputs N_in1 N_out1} {wit1 : TransitionWitness N_in1 N_out1}
    {pub2 : PublicInputs N_in2 N_out2} {wit2 : TransitionWitness N_in2 N_out2}
    (hv1 : ValidAnonymousTransition params pub1 wit1)
    (hv2 : ValidAnonymousTransition params pub2 wit2)
    (i1 : Fin N_in1) (i2 : Fin N_in2)
    (hreal1 : (wit1.inputs i1).is_dummy = 0)
    (hreal2 : (wit2.inputs i2).is_dummy = 0)
    (hsame_utxo : utxoHash params (wit1.inputs i1).utxo = utxoHash params (wit2.inputs i2).utxo)
    (hsame_idx : (wit1.inputs i1).leaf_index = (wit2.inputs i2).leaf_index) :
    pub1.nullifiers i1 = pub2.nullifiers i2 ∨
    IsPoseidonCollision params DOMAIN_UTXO (utxoInputs (wit1.inputs i1).utxo)
      DOMAIN_UTXO (utxoInputs (wit2.inputs i2).utxo) ∨
    IsPoseidonCollision params DOMAIN_OWNER_PK [(wit1.inputs i1).nullifier_sk, (wit1.inputs i1).owner_diversifier]
      DOMAIN_OWNER_PK [(wit2.inputs i2).nullifier_sk, (wit2.inputs i2).owner_diversifier] := by
  have hi1 := hv1.inputs_valid i1
  have hi2 := hv2.inputs_valid i2
  have hown1 := hi1.2.2.2.2.2.1
  have hown2 := hi2.2.2.2.2.2.1
  rcases inputs_eq_or_collision (xs1 := utxoInputs (wit1.inputs i1).utxo)
      (xs2 := utxoInputs (wit2.inputs i2).utxo) hsame_utxo with ⟨_, hu⟩ | hc
  · have howner_eq : (wit1.inputs i1).utxo.owner_pk_hash = (wit2.inputs i2).utxo.owner_pk_hash := by
      simp only [utxoInputs, List.cons.injEq] at hu
      exact hu.1
    rw [hown1, hown2] at howner_eq
    rcases inputs_eq_or_collision howner_eq with ⟨_, ho⟩ | hc
    · have hsk_eq : (wit1.inputs i1).nullifier_sk = (wit2.inputs i2).nullifier_sk := by
        have := ho
        simp only [List.cons.injEq, and_true] at this
        exact this.1
      left
      rw [hi1.2.2.2.2.2.2.2, hi2.2.2.2.2.2.2.2, hreal1, hreal2, hsk_eq, hsame_utxo, hsame_idx]
    · exact Or.inr (Or.inr hc)
  · exact Or.inr (Or.inl hc)

/-- Distinct private diversifiers give distinct `owner_pk_hash` values, or the two owner inputs
    collide. (Distinctness only: unlinkability also needs the hash to hide its input, which is
    not proved here.) -/
theorem diversified_owner_unlinkable_distinct (params : PoseidonParams)
    (sk div1 div2 : Fp) (hne : div1 ≠ div2) :
    ownerPkHash params sk div1 ≠ ownerPkHash params sk div2 ∨
    IsPoseidonCollision params DOMAIN_OWNER_PK [sk, div1] DOMAIN_OWNER_PK [sk, div2] := by
  by_cases heq : ownerPkHash params sk div1 = ownerPkHash params sk div2
  · refine Or.inr ⟨Or.inr ?_, heq⟩
    intro hx
    simp only [List.cons.injEq, and_true] at hx
    exact hne hx.2
  · exact Or.inl heq

/-- Two authentication paths from the same position to the same root start at the same leaf, or
    the hash inputs at one of the levels are a Poseidon collision. -/
theorem merkle_binding (params : PoseidonParams) (bits : Fin MERKLE_DEPTH → Fp)
    (hb : ∀ i, IsBool (bits i)) (l1 l2 : Fp) (p1 p2 : MerklePath) :
    ∀ (n : Nat) (hn : n ≤ MERKLE_DEPTH),
      merkleFoldBits params l1 bits p1 n hn = merkleFoldBits params l2 bits p2 n hn →
      l1 = l2 ∨ ∃ (k : Nat) (hk : k < MERKLE_DEPTH),
        IsPoseidonCollision params DOMAIN_MERKLE (merkleNodeInputs params l1 bits p1 k hk)
          DOMAIN_MERKLE (merkleNodeInputs params l2 bits p2 k hk) := by
  intro n
  induction n with
  | zero => intro _ h; exact Or.inl h
  | succ n ih =>
    intro hn h
    unfold merkleFoldBits at h
    rcases inputs_eq_or_collision h with ⟨_, hpair⟩ | hc
    · simp only [List.cons.injEq, and_true] at hpair
      obtain ⟨hleft, hright⟩ := hpair
      apply ih (Nat.le_of_succ_le hn)
      rcases isBool_iff.mp (hb ⟨n, hn⟩) with hb0 | hb1
      · simp only [hb0, Fp.zero_mul, Fp.add_zero] at hleft; exact hleft
      · simp only [hb1, Fp.one_mul] at hright
        rw [Fp.add_comm, Fp.sub_add_cancel, Fp.add_comm, Fp.sub_add_cancel] at hright
        exact hright
    · exact Or.inr ⟨n, hn, hc⟩

/-- Two valid non-dummy spends of the same `leaf_index` under the same Merkle root publish the
    same nullifier, or a Poseidon collision can be read off the two witnesses. -/
theorem no_double_spend_from_merkle_root (params : PoseidonParams)
    {N_in1 N_out1 N_in2 N_out2 : Nat}
    {pub1 : PublicInputs N_in1 N_out1} {wit1 : TransitionWitness N_in1 N_out1}
    {pub2 : PublicInputs N_in2 N_out2} {wit2 : TransitionWitness N_in2 N_out2}
    (hv1 : ValidAnonymousTransition params pub1 wit1)
    (hv2 : ValidAnonymousTransition params pub2 wit2)
    (i1 : Fin N_in1) (i2 : Fin N_in2)
    (hreal1 : (wit1.inputs i1).is_dummy = 0)
    (hreal2 : (wit2.inputs i2).is_dummy = 0)
    (hsame_root : pub1.merkle_root = pub2.merkle_root)
    (hsame_idx : (wit1.inputs i1).leaf_index = (wit2.inputs i2).leaf_index) :
    pub1.nullifiers i1 = pub2.nullifiers i2 ∨
    IsPoseidonCollision params DOMAIN_UTXO (utxoInputs (wit1.inputs i1).utxo)
      DOMAIN_UTXO (utxoInputs (wit2.inputs i2).utxo) ∨
    IsPoseidonCollision params DOMAIN_OWNER_PK [(wit1.inputs i1).nullifier_sk, (wit1.inputs i1).owner_diversifier]
      DOMAIN_OWNER_PK [(wit2.inputs i2).nullifier_sk, (wit2.inputs i2).owner_diversifier] ∨
    ∃ (k : Nat) (hk : k < MERKLE_DEPTH),
      IsPoseidonCollision params
        DOMAIN_MERKLE (merkleNodeInputs params (utxoHash params (wit1.inputs i1).utxo)
          (natToBits MERKLE_DEPTH (wit2.inputs i2).leaf_index.val) (wit1.inputs i1).path k hk)
        DOMAIN_MERKLE (merkleNodeInputs params (utxoHash params (wit2.inputs i2).utxo)
          (natToBits MERKLE_DEPTH (wit2.inputs i2).leaf_index.val) (wit2.inputs i2).path k hk) := by
  have h1 := (hv1.inputs_valid i1).2.2.2.2.2.2.1 hreal1
  have h2 := (hv2.inputs_valid i2).2.2.2.2.2.2.1 hreal2
  rw [hsame_root] at h1
  have hroot_eq := h1.trans h2.symm
  unfold merkleRootFromIndex merkleRootFromBits at hroot_eq
  rw [hsame_idx] at hroot_eq
  rcases merkle_binding params _ (natToBits_isBool MERKLE_DEPTH _) _ _ _ _ MERKLE_DEPTH
      (Nat.le_refl _) hroot_eq with hsame_utxo | hc
  · rcases no_double_spend_soundness params hv1 hv2 i1 i2 hreal1 hreal2 hsame_utxo hsame_idx
      with h | h | h
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
  · exact Or.inr (Or.inr (Or.inr hc))

/-! ## 5. Relayer Anti-Malleability -/

/-- Equal chains of the same length come from equal inputs, or the hash inputs at one of the
    steps are a Poseidon collision. -/
theorem hashChain_binding (params : PoseidonParams) (tag : Fp) (xs ys : Nat → Fp) :
    ∀ n, hashChain params tag xs n = hashChain params tag ys n →
      (∀ k, k < n → xs k = ys k) ∨ ∃ k, k < n ∧
        IsPoseidonCollision params DOMAIN_MERKLE [hashChain params tag xs k, xs k]
          DOMAIN_MERKLE [hashChain params tag ys k, ys k] := by
  intro n
  induction n with
  | zero => intro _; exact Or.inl fun k hk => absurd hk (Nat.not_lt_zero k)
  | succ n ih =>
    intro h
    simp only [hashChain] at h
    rcases inputs_eq_or_collision h with ⟨_, hpair⟩ | hc
    · simp only [List.cons.injEq, and_true] at hpair
      rcases ih hpair.1 with hall | ⟨k, hk, hc⟩
      · left
        intro k hk
        rcases Nat.lt_succ_iff_lt_or_eq.mp hk with hlt | heq
        · exact hall k hlt
        · rw [heq]; exact hpair.2
      · exact Or.inr ⟨k, Nat.lt_succ_of_lt hk, hc⟩
    · exact Or.inr ⟨n, Nat.lt_succ_self n, hc⟩

/-- Input of the `k`-th pair hash of `txBindingHash`. -/
def bindingInputs (params : PoseidonParams) (ctx : TxContext) (k : Nat) : List Fp :=
  [hashChain params DOMAIN_BINDING (bindingField ctx) k, bindingField ctx k]

theorem bindingField_injective {ctx1 ctx2 : TxContext}
    (h : ∀ k, k < 7 → bindingField ctx1 k = bindingField ctx2 k) : ctx1 = ctx2 := by
  have h0 := h 0 (by decide)
  have h1 := h 1 (by decide)
  have h2 := h 2 (by decide)
  have h3 := h 3 (by decide)
  have h4 := h 4 (by decide)
  have h5 := h 5 (by decide)
  have h6 := h 6 (by decide)
  cases ctx1; cases ctx2
  simp only [bindingField] at h0 h1 h2 h3 h4 h5 h6
  subst h0; subst h1; subst h2; subst h3; subst h4; subst h5; subst h6
  rfl

/-- Changing any field of `TxContext` changes `tx_binding_hash`, or the inputs of one of the
    seven pair hashes are a Poseidon collision. -/
theorem relayer_anti_malleability (params : PoseidonParams)
    (ctx1 ctx2 : TxContext) (hne : ctx1 ≠ ctx2) :
    txBindingHash params ctx1 ≠ txBindingHash params ctx2 ∨
    ∃ k, k < 7 ∧ IsPoseidonCollision params DOMAIN_MERKLE (bindingInputs params ctx1 k)
      DOMAIN_MERKLE (bindingInputs params ctx2 k) := by
  by_cases heq : txBindingHash params ctx1 = txBindingHash params ctx2
  · rcases hashChain_binding params DOMAIN_BINDING _ _ 7 heq with hall | hc
    · exact absurd (bindingField_injective hall) hne
    · exact Or.inr hc
  · exact Or.inl heq

/-! ## 6. Dummy UTXO Indistinguishability, Domain Separation & Balance Neutrality -/

/-- Dummy inputs (`is_dummy = 1`):
    1. have `amount = 0` and emit a well-formed `DOMAIN_DUMMY_NULLIFIER`-tagged nullifier;
    2. a dummy nullifier equal to a real one would be a Poseidon collision (domains `5 ≠ 2`);
    3. have no effect on multi-asset balance conservation (both in `Fp` and in `ℕ`).

    These are correctness facts. That an observer cannot tell dummy from real nullifiers is a
    pseudorandomness assumption about Poseidon and is not proved here. -/
theorem dummy_utxo_indistinguishability (params : PoseidonParams)
    {N_in N_out : Nat}
    {pub : PublicInputs N_in N_out} {wit : TransitionWitness N_in N_out}
    (hvalid : ValidAnonymousTransition params pub wit) :
    (∀ i : Fin N_in, (wit.inputs i).is_dummy = 1 →
      (wit.inputs i).utxo.amount = 0 ∧
      pub.nullifiers i = dummyNullifier params (wit.inputs i).nullifier_sk
        (utxoHash params (wit.inputs i).utxo) (wit.inputs i).leaf_index) ∧
    (∀ sk1 h1 idx1 sk2 h2 idx2 : Fp,
      dummyNullifier params sk1 h1 idx1 = realNullifier params sk2 h2 idx2 →
      IsPoseidonCollision params DOMAIN_DUMMY_NULLIFIER [sk1, h1, idx1]
        DOMAIN_NULLIFIER [sk2, h2, idx2]) ∧
    (∀ a : Fp, sumInAsset wit a = sumRealInAssetFp wit a) ∧
    (∀ a : Fp, sumInAssetNat wit a = sumRealInAssetNat wit a) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro i hd1
    have hi := hvalid.inputs_valid i
    refine ⟨hi.2.1 hd1, ?_⟩
    rw [hi.2.2.2.2.2.2.2, hd1, computeNullifier_dummy]
  · intro sk1 h1 idx1 sk2 h2 idx2 heq
    exact ⟨Or.inl fun h => domain_nullifier_ne_dummy h.symm, heq⟩
  · intro a
    unfold sumInAsset sumRealInAssetFp
    apply sumFin_congr
    intro i
    have hi := hvalid.inputs_valid i
    rcases isBool_iff.mp hi.1 with h0 | h1
    · simp [h0]
    · simp only [h1, Fp.one_ne_zero, ↓reduceIte, hi.2.1 h1, assetTermFp]
      by_cases h : (wit.inputs i).utxo.asset = a <;> simp [h]
  · intro a
    unfold sumInAssetNat sumRealInAssetNat
    apply sumFinNat_congr
    intro i
    have hi := hvalid.inputs_valid i
    rcases isBool_iff.mp hi.1 with h0 | h1
    · simp [h0]
    · simp only [h1, Fp.one_ne_zero, ↓reduceIte, hi.2.1 h1, Fp.zero_val, assetTermNat]
      by_cases h : (wit.inputs i).utxo.asset = a <;> simp [h]

/-! ## 7. Circuit Soundness, Completeness & Bidirectional Equivalence -/

/-- **Circuit Soundness:** Every wire assignment satisfying `anonRingR1CS` yields a
    semantically valid anonymous transition (and exact `ℕ` conservation for `N_in, N_out ≤ 40`). -/
theorem circuit_soundness (params : PoseidonParams) {N_in N_out : Nat}
    {w : CircuitVar N_in N_out → Fp}
    (hsat : (anonRingR1CS params N_in N_out).satisfied w) :
    ValidAnonymousTransition params (extractPublic w) (extractWitness w) :=
  anonRingR1CS_sound params hsat

/-- Overflow-free soundness corollary for bounded fan-in/fan-out `N_in ≤ 40, N_out ≤ 40`. -/
theorem circuit_soundness_nat (params : PoseidonParams) {N_in N_out : Nat}
    (hIn : N_in ≤ MAX_N_IN) (hOut : N_out ≤ MAX_N_OUT)
    {w : CircuitVar N_in N_out → Fp}
    (hsat : (anonRingR1CS params N_in N_out).satisfied w) :
    ValidAnonymousTransition params (extractPublic w) (extractWitness w) ∧
    ∀ a : Fp,
      sumInAssetNat (extractWitness w) a + pubInflowAssetNat (extractWitness w).tx_ctx a =
      sumOutAssetNat (extractWitness w) a + pubOutflowAssetNat (extractWitness w).tx_ctx a +
        feeAssetNat (extractWitness w).tx_ctx a := by
  have hv := circuit_soundness params hsat
  exact ⟨hv, no_overflow_multi_asset_conservation params hIn hOut hv⟩

/-- **Circuit Completeness:** Every valid anonymous transition admits an explicit
    witness assignment satisfying every R1CS constraint and matching all public inputs. -/
theorem circuit_completeness (params : PoseidonParams) {N_in N_out : Nat}
    (pub : PublicInputs N_in N_out) (wit : TransitionWitness N_in N_out)
    (hvalid : ValidAnonymousTransition params pub wit) :
    let w := populateCircuitWitness params pub wit
    (anonRingR1CS params N_in N_out).satisfied w ∧
    extractPublic w = pub ∧
    extractWitness w = wit := by
  refine ⟨anonRingR1CS_complete params pub wit hvalid, ?_, ?_⟩
  · cases pub; rfl
  · cases wit with
    | mk ins outs ctx =>
      simp only [extractWitness, populateCircuitWitness]
      congr 1
      · funext i
        cases h : ins i with
        | mk d u sk idx path =>
          cases path with
          | mk sibs =>
            simp only [populateMerkleVar]
            congr 1
            congr 1
            funext k
            simp [k.isLt]

/-- **Bidirectional Equivalence:** A public input statement `pub` is valid for some transition
    witness iff there exists a satisfying R1CS wire assignment `w` matching `pub`. -/
theorem circuit_equivalence (params : PoseidonParams) {N_in N_out : Nat}
    (pub : PublicInputs N_in N_out) :
    (∃ w : CircuitVar N_in N_out → Fp,
      (anonRingR1CS params N_in N_out).satisfied w ∧ extractPublic w = pub) ↔
    (∃ wit : TransitionWitness N_in N_out,
      ValidAnonymousTransition params pub wit) := by
  constructor
  · rintro ⟨w, hsat, hpub⟩
    refine ⟨extractWitness w, ?_⟩
    rw [← hpub]
    exact circuit_soundness params hsat
  · rintro ⟨wit, hvalid⟩
    obtain ⟨hsat, hpub, _⟩ := circuit_completeness params pub wit hvalid
    exact ⟨populateCircuitWitness params pub wit, hsat, hpub⟩

end AnonRing
