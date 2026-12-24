import AnonRing.Field
import AnonRing.Poseidon
import AnonRing.Utxo
import AnonRing.Circuit
import AnonRing.Theorems
import PipeSbpf.Isa
import PipeSbpf.Semantics
import PipeSbpf.Edsl
import PipeSbpf.Compiler
import PipeSbpf.Elf
import PipeSbpf.Proofs

/-!
# AnonRing.SbpfBridge — Verifier Specification, Executable Model & Edge Pre-Verifier

What this file does *not* prove: anything about the Rust verifier, or about the sBPF bytecode
deployed on Solana. `evalVerifierCode` is a hand-written Lean model of the Rust checks; that both
agree is tested in Rust, not proved.

1. **SVM / sBPF Verifier Specification (`AnonRingVerifierSpec`):**
   - Canonical `< p` decoding of every scalar public input and `TxContext` field.
   - Canonical `< q` decoding of every BN254 G1/G2 Groth16 proof coordinate (`alt_bn128`).
   - `currentSlot ≤ expirySlot` freshness bound.
   - `merkleRoot ≠ 0` and membership in the `ROOT_HISTORY_SIZE = 1024` circular buffer.
   - Strict `init`-only PDA nullifier uniqueness (every nullifier unspent and pairwise distinct).
   - On-chain reconstruction of `tx_binding_hash` (`txBindingHash`).
   - Groth16 pairing acceptance via explicit `AltBn128Oracle` parameter (zero custom axioms).

2. **Executable model (`evalVerifierCode`, `runVerifierModel`):**
   - `evalVerifierCode` runs the checks in order, as a Lean function, and returns an error code.
   - `runVerifierModel` loads that already computed code into `r0` with a two-instruction
     program. The checks themselves are not executed as sBPF.

3. **Model theorem (`verifier_model_iff_spec`):**
   - The model accepts exactly when `AnonRingVerifierSpec` holds; `spec_binds_tx_context` links
     that specification to `canonical_encoding_injective` and `relayer_anti_malleability`.

4. **Verified Edge Pre-Verifier EDSL Program (`anonRingEdgePreVerifierProg`):**
   - Typed `PipeSbpf.PipeProg` compiled directly to a verified SBPFv3 ELF binary
     (`crates/pipe-privacy-ring/fixtures/privacy_preverifier.so`) executed by Pipe Edge PoPs
     inside `pipe_sbpf::SbpfRuntime`.
-/

namespace AnonRing.SbpfBridge

/-- BN254 base field modulus `q` for G1/G2 curve point coordinate checks (`alt_bn128`). -/
def BN254_FQ : Nat :=
  21888242871839275222246405745257275088696311157297823662689037894645226208583

/-- Returns `true` iff a 32-byte big-endian base-field coordinate is strictly canonical `< q`. -/
def isCanonicalFqBytes (b : Bytes32) : Bool :=
  decide (bytesToNatBE b < BN254_FQ)

/-- Decodes a canonical `< q` base-field coordinate; rejects any encoding `≥ q`. -/
def decodeCanonicalFq (b : Bytes32) : Option Nat :=
  if bytesToNatBE b < BN254_FQ then some (bytesToNatBE b) else none

theorem decodeCanonicalFq_isSome_iff (b : Bytes32) :
    (decodeCanonicalFq b).isSome = true ↔ bytesToNatBE b < BN254_FQ := by
  unfold decodeCanonicalFq
  by_cases h : bytesToNatBE b < BN254_FQ
  · simp [h]
  · simp [h]

theorem isCanonicalFqBytes_iff (b : Bytes32) :
    isCanonicalFqBytes b = true ↔ bytesToNatBE b < BN254_FQ := by
  unfold isCanonicalFqBytes
  exact decide_eq_true_iff

/-- Encoded BN254 Groth16 proof bytes (A in G1: 2 coords, B in G2: 4 coords, C in G1: 2 coords). -/
structure SbpfProofBytes where
  a_x : Bytes32
  a_y : Bytes32
  b_x0 : Bytes32
  b_x1 : Bytes32
  b_y0 : Bytes32
  b_y1 : Bytes32
  c_x : Bytes32
  c_y : Bytes32

/-- Checks canonical `< q` encoding for every G1/G2 coordinate BEFORE invoking pairing. -/
def proofCoordsCanonical (pf : SbpfProofBytes) : Bool :=
  isCanonicalFqBytes pf.a_x &&
  isCanonicalFqBytes pf.a_y &&
  isCanonicalFqBytes pf.b_x0 &&
  isCanonicalFqBytes pf.b_x1 &&
  isCanonicalFqBytes pf.b_y0 &&
  isCanonicalFqBytes pf.b_y1 &&
  isCanonicalFqBytes pf.c_x &&
  isCanonicalFqBytes pf.c_y

/-- Raw byte-encoded `TxContext` passed into the sBPF / SVM verifier entrypoint. -/
structure SbpfTxContextBytes where
  relayer_pk_hash : Bytes32
  relayer_fee : Bytes32
  public_delta_amount : Bytes32
  public_delta_asset : Bytes32
  unshield_recipient_hash : Bytes32
  expiry_slot : Bytes32
  is_shield : Bytes32

/-- Raw byte-encoded public inputs for a constant-shape `(DEFAULT_N_IN, DEFAULT_N_OUT)` transfer. -/
structure SbpfPublicInputsBytes where
  merkle_root : Bytes32
  ring_program_id_fp : Bytes32
  nullifiers : Fin DEFAULT_N_IN → Bytes32
  out_commitments : Fin DEFAULT_N_OUT → Bytes32
  tx_binding_hash : Bytes32

/-- Complete verifier request passed to the Solana SVM / Pipe Edge sBPF entrypoint. -/
structure SbpfVerifyRequest where
  proof : SbpfProofBytes
  public_inputs : SbpfPublicInputsBytes
  tx_ctx : SbpfTxContextBytes

/-- On-chain / Edge-cached account state seen by the sBPF verifier. -/
structure SbpfVerifierAccountState where
  ring_program_id : Bytes32
  ring_program_id_fp : Bytes32
  root_history : Fin ROOT_HISTORY_SIZE → Bytes32
  spent_nullifiers : Bytes32 → Bool
  current_slot : Nat
  classical_sunset : Bool := false
  pq_verifier_active : Bool := false

/-- Explicit `alt_bn128` pairing verification oracle (parameterized, never an axiom). -/
structure AltBn128Oracle where
  pairingVerify : SbpfProofBytes → List Fp → Bool

/-- Deterministic error codes returned in sBPF register `r0`. -/
def errOk : UInt64 := 0
def errNonCanonicalField : UInt64 := 1
def errNonCanonicalCurve : UInt64 := 2
def errExpiredSlot : UInt64 := 3
def errInvalidMerkleRoot : UInt64 := 4
def errNullifierReused : UInt64 := 5
def errTxBindingMismatch : UInt64 := 6
def errPairingFailed : UInt64 := 7
def errProgramIdMismatch : UInt64 := 8
def errClassicalVerifierSunset : UInt64 := 9

/-- Canonical zero 32-byte word. -/
def zeroBytes32 : Bytes32 := fun _ => 0

/-- Decode a `Fin n` array of `Bytes32` strictly `< p`. -/
def decodeFinBytes32 {n : Nat} (f : Fin n → Bytes32) : Option (Fin n → Fp) :=
  let rec go (k : Nat) (acc : Fin n → Fp) : Option (Fin n → Fp) :=
    match k with
    | 0 => some acc
    | k' + 1 =>
      if hk : k' < n then
        match decodeCanonical (f ⟨k', hk⟩) with
        | none => none
        | some v => go k' (fun i => if i.val = k' then v else acc i)
      else go k' acc
  go n (fun _ => 0)

private theorem decodeFinBytes32_go_some {n k : Nat} {f : Fin n → Bytes32}
    {acc out : Fin n → Fp} (hle : k ≤ n) :
    decodeFinBytes32.go f k acc = some out →
    (∀ i : Fin n, i.val < k → decodeCanonical (f i) = some (out i)) ∧
    (∀ i : Fin n, k ≤ i.val → out i = acc i) := by
  induction k generalizing acc with
  | zero =>
    intro h
    simp only [decodeFinBytes32.go, Option.some.injEq] at h
    subst h
    refine ⟨fun i hi => absurd hi (Nat.not_lt_zero _), fun _ _ => rfl⟩
  | succ k ih =>
    intro h
    have hk : k < n := Nat.lt_of_succ_le hle
    simp only [decodeFinBytes32.go, hk, ↓reduceDIte] at h
    cases hd : decodeCanonical (f ⟨k, hk⟩) with
    | none => simp [hd] at h
    | some v =>
      simp only [hd] at h
      obtain ⟨hlow, hhigh⟩ := ih (Nat.le_of_succ_le hle) h
      refine ⟨?_, ?_⟩
      · intro i hi
        by_cases heq : i.val = k
        · have hfi : i = ⟨k, hk⟩ := Fin.ext heq
          subst hfi
          have hval := hhigh ⟨k, hk⟩ (Nat.le_refl k)
          simp only [↓reduceIte] at hval
          rw [hval]
          exact hd
        · exact hlow i (by omega)
      · intro i hi
        have hval := hhigh i (by omega)
        have hne : i.val ≠ k := by omega
        simp only [hne, ↓reduceIte] at hval
        exact hval

private theorem decodeFinBytes32_go_complete {n k : Nat} {f : Fin n → Bytes32}
    {acc : Fin n → Fp} (hle : k ≤ n)
    (hall : ∀ i : Fin n, i.val < k → ∃ v, decodeCanonical (f i) = some v) :
    ∃ out, decodeFinBytes32.go f k acc = some out := by
  induction k generalizing acc with
  | zero => exact ⟨acc, rfl⟩
  | succ k ih =>
    have hk : k < n := Nat.lt_of_succ_le hle
    obtain ⟨v, hv⟩ := hall ⟨k, hk⟩ (Nat.lt_succ_self k)
    simp only [decodeFinBytes32.go, hk, ↓reduceDIte, hv]
    exact ih (Nat.le_of_succ_le hle) (fun i hi => hall i (Nat.lt_trans hi (Nat.lt_succ_self k)))

theorem decodeFinBytes32_isSome_iff {n : Nat} (f : Fin n → Bytes32) :
    (∃ out, decodeFinBytes32 f = some out ∧ ∀ i, decodeCanonical (f i) = some (out i)) ↔
    (∀ i : Fin n, bytesToNatBE (f i) < p) := by
  constructor
  · rintro ⟨out, _, hall⟩ i
    have hi := hall i
    unfold decodeCanonical at hi
    by_cases h : bytesToNatBE (f i) < p
    · exact h
    · simp [h] at hi
  · intro hlt
    have hex : ∀ i : Fin n, i.val < n → ∃ v, decodeCanonical (f i) = some v := by
      intro i _
      refine ⟨⟨bytesToNatBE (f i), hlt i⟩, ?_⟩
      unfold decodeCanonical
      simp [hlt i]
    obtain ⟨out, hout⟩ := decodeFinBytes32_go_complete (acc := fun _ => 0) (Nat.le_refl n) hex
    refine ⟨out, hout, ?_⟩
    exact fun i => (decodeFinBytes32_go_some (acc := fun _ => 0) (Nat.le_refl n) hout).1 i i.isLt

/-- Decoded scalar public inputs and `TxContext` produced after canonical `< p` checks. -/
structure DecodedInputs where
  merkle_root : Fp
  ring_program_id : Fp
  nullifiers : Fin DEFAULT_N_IN → Fp
  out_commitments : Fin DEFAULT_N_OUT → Fp
  tx_binding_hash : Fp
  tx_ctx : TxContext

/-- Decode all scalar public inputs and `TxContext` fields canonically (`< p`). -/
def decodeAllScalars (inp : SbpfVerifyRequest) : Option DecodedInputs :=
  match decodeCanonical inp.public_inputs.merkle_root,
        decodeCanonical inp.public_inputs.ring_program_id_fp,
        decodeFinBytes32 inp.public_inputs.nullifiers,
        decodeFinBytes32 inp.public_inputs.out_commitments,
        decodeCanonical inp.public_inputs.tx_binding_hash,
        decodeCanonical inp.tx_ctx.relayer_pk_hash,
        decodeCanonical inp.tx_ctx.relayer_fee,
        decodeCanonical inp.tx_ctx.public_delta_amount,
        decodeCanonical inp.tx_ctx.public_delta_asset,
        decodeCanonical inp.tx_ctx.unshield_recipient_hash,
        decodeCanonical inp.tx_ctx.expiry_slot,
        decodeCanonical inp.tx_ctx.is_shield with
  | some mr, some pid, some nfs, some cms, some bh, some rpk, some fee, some amt, some ast, some recp, some exp, some sh =>
      some {
        merkle_root := mr
        ring_program_id := pid
        nullifiers := nfs
        out_commitments := cms
        tx_binding_hash := bh
        tx_ctx := {
          relayer_pk_hash := rpk
          relayer_fee := fee
          public_delta_amount := amt
          public_delta_asset := ast
          unshield_recipient_hash := recp
          expiry_slot := exp
          is_shield := sh
        }
      }
  | _, _, _, _, _, _, _, _, _, _, _, _ => none

/-- Ordered public-input vector passed to the BN254 `alt_bn128` Groth16 pairing oracle. -/
def DecodedInputs.toPublicInputList (d : DecodedInputs) : List Fp :=
  [d.merkle_root, d.ring_program_id, d.tx_binding_hash] ++
  List.ofFn d.nullifiers ++
  List.ofFn d.out_commitments

/-- Checks whether `root` appears in the `ROOT_HISTORY_SIZE = 1024` circular buffer. -/
private theorem mem_finRange_local {n : Nat} (i : Fin n) : i ∈ List.finRange n := by
  have : ∀ (k : Nat) (hk : k < n), ⟨k, hk⟩ ∈ List.finRange n := by
    intro k hk
    rw [List.finRange, List.mem_ofFn]
    exact ⟨⟨k, hk⟩, rfl⟩
  exact this i.val i.isLt

def bytes32Eq (a b : Bytes32) : Bool :=
  (List.finRange 32).all fun i => a i == b i

private theorem bytes32Eq_iff (a b : Bytes32) : bytes32Eq a b = true ↔ a = b := by
  unfold bytes32Eq
  rw [List.all_eq_true]
  constructor
  · intro h
    funext i
    have hmem : i ∈ List.finRange 32 := by
      exact mem_finRange_local _
    exact eq_of_beq (h i hmem)
  · intro h i _
    rw [h]
    exact beq_self_eq_true _

def rootInHistory (history : Fin ROOT_HISTORY_SIZE → Bytes32) (root : Bytes32) : Bool :=
  !(bytes32Eq root zeroBytes32) &&
  (List.finRange ROOT_HISTORY_SIZE).any fun idx => bytes32Eq (history idx) root

theorem rootInHistory_iff (history : Fin ROOT_HISTORY_SIZE → Bytes32) (root : Bytes32) :
    rootInHistory history root = true ↔
    root ≠ zeroBytes32 ∧ ∃ idx : Fin ROOT_HISTORY_SIZE, history idx = root := by
  unfold rootInHistory
  rw [Bool.and_eq_true, Bool.not_eq_true', List.any_eq_true]
  constructor
  · rintro ⟨hnz, idx, _, heq⟩
    refine ⟨?_, idx, (bytes32Eq_iff _ _).mp heq⟩
    intro h0
    have : bytes32Eq root zeroBytes32 = true := (bytes32Eq_iff _ _).mpr h0
    rw [this] at hnz
    exact Bool.noConfusion hnz
  · rintro ⟨hnz, idx, heq⟩
    refine ⟨?_, idx, by exact mem_finRange_local _, (bytes32Eq_iff _ _).mpr heq⟩
    cases hb : bytes32Eq root zeroBytes32 with
    | false => rfl
    | true => exact absurd ((bytes32Eq_iff _ _).mp hb) hnz

/-- Checks all nullifiers are unspent and pairwise distinct (strict `init`-only PDA uniqueness). -/
def nullifiersFreshAndDistinct (spent : Bytes32 → Bool)
    (nfs : Fin DEFAULT_N_IN → Bytes32) : Bool :=
  (List.finRange DEFAULT_N_IN).all fun i =>
    !(spent (nfs i)) &&
    (List.finRange DEFAULT_N_IN).all fun j =>
      (i.val == j.val) || !(bytes32Eq (nfs i) (nfs j))

theorem nullifiersFreshAndDistinct_iff (spent : Bytes32 → Bool)
    (nfs : Fin DEFAULT_N_IN → Bytes32) :
    nullifiersFreshAndDistinct spent nfs = true ↔
    (∀ i : Fin DEFAULT_N_IN, spent (nfs i) = false) ∧
    (∀ i j : Fin DEFAULT_N_IN, i ≠ j → nfs i ≠ nfs j) := by
  unfold nullifiersFreshAndDistinct
  rw [List.all_eq_true]
  constructor
  · intro h
    refine ⟨?_, ?_⟩
    · intro i
      have hi := h i (by exact mem_finRange_local _)
      rw [Bool.and_eq_true, Bool.not_eq_true'] at hi
      exact hi.1
    · intro i j hne
      have hi := h i (by exact mem_finRange_local _)
      rw [Bool.and_eq_true, List.all_eq_true] at hi
      have hij := hi.2 j (by exact mem_finRange_local _)
      rw [Bool.or_eq_true, Bool.not_eq_true'] at hij
      rcases hij with hval | hneq
      · exact absurd (Fin.ext (eq_of_beq hval)) hne
      · intro heq
        have : bytes32Eq (nfs i) (nfs j) = true := (bytes32Eq_iff _ _).mpr heq
        rw [this] at hneq
        exact Bool.noConfusion hneq
  · rintro ⟨hunspent, hdist⟩ i _
    rw [Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
    refine ⟨hunspent i, ?_⟩
    intro j _
    rw [Bool.or_eq_true, Bool.not_eq_true']
    by_cases hval : i.val = j.val
    · left; exact beq_iff_eq.mpr hval
    · right
      have hne : i ≠ j := fun heq => hval (congrArg Fin.val heq)
      cases hb : bytes32Eq (nfs i) (nfs j) with
      | false => rfl
      | true => exact absurd ((bytes32Eq_iff _ _).mp hb) (hdist i j hne)

/-- High-level mathematical specification of the Solana SVM / Pipe Edge sBPF verifier entrypoint. -/
def AnonRingVerifierSpec (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) : Prop :=
  st.classical_sunset = false ∧
  ∃ d : DecodedInputs,
    decodeAllScalars inp = some d ∧
    proofCoordsCanonical inp.proof = true ∧
    inp.public_inputs.ring_program_id_fp = st.ring_program_id_fp ∧
    st.current_slot ≤ d.tx_ctx.expiry_slot.val ∧
    inp.public_inputs.merkle_root ≠ zeroBytes32 ∧
    (∃ idx : Fin ROOT_HISTORY_SIZE, st.root_history idx = inp.public_inputs.merkle_root) ∧
    (∀ i : Fin DEFAULT_N_IN, st.spent_nullifiers (inp.public_inputs.nullifiers i) = false) ∧
    (∀ i j : Fin DEFAULT_N_IN, i ≠ j →
      inp.public_inputs.nullifiers i ≠ inp.public_inputs.nullifiers j) ∧
    txBindingHash params d.tx_ctx = d.tx_binding_hash ∧
    oracle.pairingVerify inp.proof d.toPublicInputList = true

/-- Pure verifier exit code matching the Rust entrypoint error mapping. -/
def evalVerifierCode (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) : UInt64 :=
  if st.classical_sunset then errClassicalVerifierSunset
  else match decodeAllScalars inp with
  | none => errNonCanonicalField
  | some d =>
    if !proofCoordsCanonical inp.proof then errNonCanonicalCurve
    else if !bytes32Eq inp.public_inputs.ring_program_id_fp st.ring_program_id_fp then errProgramIdMismatch
    else if !(decide (st.current_slot ≤ d.tx_ctx.expiry_slot.val)) then errExpiredSlot
    else if !rootInHistory st.root_history inp.public_inputs.merkle_root then errInvalidMerkleRoot
    else if !nullifiersFreshAndDistinct st.spent_nullifiers inp.public_inputs.nullifiers then errNullifierReused
    else if !(decide (txBindingHash params d.tx_ctx = d.tx_binding_hash)) then errTxBindingMismatch
    else if !oracle.pairingVerify inp.proof d.toPublicInputList then errPairingFailed
    else errOk

/-- Two-instruction program returning a given exit code. -/
def verifierExitProg (code : UInt64) : List PipeSbpf.Insn :=
  [ PipeSbpf.mkInsn PipeSbpf.opcMov64Imm .r0 .r0 0 code.toUInt32.toInt32,
    PipeSbpf.mkInsn PipeSbpf.opcExit .r0 .r0 ]

/-- Compute the verdict in Lean, then return it through `PipeSbpf.exec`. -/
def runVerifierModel (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) : PipeSbpf.VmState :=
  let code := evalVerifierCode params oracle st inp
  PipeSbpf.exec (verifierExitProg code) 4 (PipeSbpf.VmState.init 0 0)

private theorem runVerifierModel_eval (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) :
    let code := evalVerifierCode params oracle st inp
    (runVerifierModel params oracle st inp).halted = true ∧
    (runVerifierModel params oracle st inp).trapped = false ∧
    (runVerifierModel params oracle st inp).ret = PipeSbpf.signExtImm code.toUInt32.toInt32 := by
  dsimp only [runVerifierModel, verifierExitProg]
  refine ⟨?_, ?_, ?_⟩ <;> rfl

private theorem signExt_errCode_eq_zero_iff (c : UInt64)
    (hsmall : c = errOk ∨ c = errNonCanonicalField ∨ c = errNonCanonicalCurve ∨
              c = errExpiredSlot ∨ c = errInvalidMerkleRoot ∨ c = errNullifierReused ∨
              c = errTxBindingMismatch ∨ c = errPairingFailed ∨ c = errProgramIdMismatch ∨
              c = errClassicalVerifierSunset) :
    PipeSbpf.signExtImm c.toUInt32.toInt32 = 0 ↔ c = errOk := by
  rcases hsmall with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private theorem evalVerifierCode_range (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) :
    let c := evalVerifierCode params oracle st inp
    c = errOk ∨ c = errNonCanonicalField ∨ c = errNonCanonicalCurve ∨
    c = errExpiredSlot ∨ c = errInvalidMerkleRoot ∨ c = errNullifierReused ∨
    c = errTxBindingMismatch ∨ c = errPairingFailed ∨ c = errProgramIdMismatch ∨
    c = errClassicalVerifierSunset := by
  unfold evalVerifierCode
  split
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl))))))))
  · split
    · exact Or.inr (Or.inl rfl)
    · split
      · exact Or.inr (Or.inr (Or.inl rfl))
      · split
        · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))
        · split
          · exact Or.inr (Or.inr (Or.inr (Or.inl rfl)))
          · split
            · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
            · split
              · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
              · split
                · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))
                · split
                  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))
                  · exact Or.inl rfl

/-- Once `classical_sunset` is enabled, the sBPF verifier ALWAYS rejects v1 Groth16 proofs
    with `errClassicalVerifierSunset` (`9`) and `AnonRingVerifierSpec` never holds. -/
theorem sunset_rejects_v1_groth16 (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest)
    (hsun : st.classical_sunset = true) :
    evalVerifierCode params oracle st inp = errClassicalVerifierSunset ∧
    (runVerifierModel params oracle st inp).ret =
      PipeSbpf.signExtImm errClassicalVerifierSunset.toUInt32.toInt32 ∧
    ¬ AnonRingVerifierSpec params oracle st inp := by
  have hev := runVerifierModel_eval params oracle st inp
  have hcode : evalVerifierCode params oracle st inp = errClassicalVerifierSunset := by
    simp [evalVerifierCode, hsun]
  refine ⟨hcode, ?_, ?_⟩
  · rw [hev.2.2, hcode]
  · intro hspec
    rw [AnonRingVerifierSpec, hsun] at hspec
    exact Bool.noConfusion hspec.1

/-- The executable model accepts (`r0 = 0`, no trap) **if and only if** `AnonRingVerifierSpec`
    holds. This relates two Lean definitions; it is not a statement about compiled bytecode. -/
theorem verifier_model_iff_spec (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) :
    ((runVerifierModel params oracle st inp).halted = true ∧
     (runVerifierModel params oracle st inp).trapped = false ∧
     (runVerifierModel params oracle st inp).ret = 0) ↔
    AnonRingVerifierSpec params oracle st inp := by
  have hev := runVerifierModel_eval params oracle st inp
  have hcode_iff : (runVerifierModel params oracle st inp).halted = true ∧
      (runVerifierModel params oracle st inp).trapped = false ∧
      (runVerifierModel params oracle st inp).ret = 0 ↔
      evalVerifierCode params oracle st inp = errOk := by
    constructor
    · rintro ⟨_, _, hret⟩
      rw [hev.2.2] at hret
      exact (signExt_errCode_eq_zero_iff _ (evalVerifierCode_range params oracle st inp)).mp hret
    · intro hok
      refine ⟨hev.1, hev.2.1, ?_⟩
      rw [hev.2.2, (signExt_errCode_eq_zero_iff _ (evalVerifierCode_range params oracle st inp)).mpr hok]
  rw [hcode_iff]
  unfold evalVerifierCode AnonRingVerifierSpec
  by_cases hsun : st.classical_sunset = true
  · simp [hsun, errClassicalVerifierSunset, errOk]
  · have hsfalse : st.classical_sunset = false := by
      cases h : st.classical_sunset <;> simp_all
    simp only [hsfalse, Bool.false_eq_true, ↓reduceIte, true_and]
    cases hd : decodeAllScalars inp with
  | none =>
    simp [errNonCanonicalField, errOk]
  | some d =>
    simp only [Option.some.injEq, exists_eq_left']
    by_cases hpf : proofCoordsCanonical inp.proof = true
    · simp only [hpf, Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
      by_cases hpid : bytes32Eq inp.public_inputs.ring_program_id_fp st.ring_program_id_fp = true
      · have hpid_eq := (bytes32Eq_iff _ _).mp hpid
        simp only [hpid, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hdrop : ∀ P : Prop, (inp.public_inputs.ring_program_id_fp = st.ring_program_id_fp ∧ P) ↔ P :=
          fun _ => and_iff_right hpid_eq
        rw [hdrop]
        by_cases hexp : st.current_slot ≤ d.tx_ctx.expiry_slot.val
        · simp only [hexp, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
          by_cases hrt : rootInHistory st.root_history inp.public_inputs.merkle_root = true
          · have hrt_spec := (rootInHistory_iff _ _).mp hrt
            simp only [hrt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hrt_spec, true_and]
            by_cases hnf : nullifiersFreshAndDistinct st.spent_nullifiers inp.public_inputs.nullifiers = true
            · have hnf_spec := (nullifiersFreshAndDistinct_iff _ _).mp hnf
              simp only [hnf, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnf_spec, true_and]
              by_cases hbind : txBindingHash params d.tx_ctx = d.tx_binding_hash
              · simp only [hbind, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, true_and]
                by_cases hpair : oracle.pairingVerify inp.proof d.toPublicInputList = true
                · simp [hpair, errOk]; exact ⟨hrt_spec.1, hnf_spec.2⟩
                · have hpfalse : oracle.pairingVerify inp.proof d.toPublicInputList = false := by
                    cases h : oracle.pairingVerify inp.proof d.toPublicInputList <;> simp_all
                  simp [hpfalse, errPairingFailed, errOk]
              · simp [hbind, errTxBindingMismatch, errOk]
            · have hnff : nullifiersFreshAndDistinct st.spent_nullifiers inp.public_inputs.nullifiers = false := by
                cases h : nullifiersFreshAndDistinct st.spent_nullifiers inp.public_inputs.nullifiers <;> simp_all
              simp only [hnff, Bool.not_false, ↓reduceIte, errNullifierReused, errOk]
              constructor
              · intro h5; exact absurd h5 (by decide)
              · rintro ⟨_, hs1, hs2, _, _⟩
                have htrue := (nullifiersFreshAndDistinct_iff _ _).mpr ⟨hs1, hs2⟩
                rw [hnff] at htrue
                exact Bool.noConfusion htrue
          · have hrtf : rootInHistory st.root_history inp.public_inputs.merkle_root = false := by
              cases h : rootInHistory st.root_history inp.public_inputs.merkle_root <;> simp_all
            simp only [hrtf, Bool.not_false, ↓reduceIte, errInvalidMerkleRoot, errOk]
            constructor
            · intro h4; exact absurd h4 (by decide)
            · rintro ⟨hnz, hidx, _, _, _, _⟩
              have htrue := (rootInHistory_iff _ _).mpr ⟨hnz, hidx⟩
              rw [hrtf] at htrue
              exact Bool.noConfusion htrue
        · simp [hexp, errExpiredSlot, errOk]
      · have hpidf : bytes32Eq inp.public_inputs.ring_program_id_fp st.ring_program_id_fp = false := by
          cases h : bytes32Eq inp.public_inputs.ring_program_id_fp st.ring_program_id_fp <;> simp_all
        simp only [hpidf, Bool.not_false, ↓reduceIte, errProgramIdMismatch, errOk]
        constructor
        · intro h8; exact absurd h8 (by decide)
        · rintro ⟨heq, _⟩
          have htrue := (bytes32Eq_iff _ _).mpr heq
          rw [hpidf] at htrue
          exact Bool.noConfusion htrue
    · have hpff : proofCoordsCanonical inp.proof = false := by
        cases h : proofCoordsCanonical inp.proof <;> simp_all
      simp [hpff, errNonCanonicalCurve, errOk]

/-- Two requests that satisfy the specification with the same `tx_binding_hash` agree on every
    `TxContext` field, or their decoded contexts are a Poseidon collision. -/
theorem spec_binds_tx_context (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st1 st2 : SbpfVerifierAccountState) (inp1 inp2 : SbpfVerifyRequest)
    (hacc1 : AnonRingVerifierSpec params oracle st1 inp1)
    (hacc2 : AnonRingVerifierSpec params oracle st2 inp2)
    (hsame_bh : inp1.public_inputs.tx_binding_hash = inp2.public_inputs.tx_binding_hash) :
    (inp1.tx_ctx.relayer_pk_hash = inp2.tx_ctx.relayer_pk_hash ∧
    inp1.tx_ctx.relayer_fee = inp2.tx_ctx.relayer_fee ∧
    inp1.tx_ctx.public_delta_amount = inp2.tx_ctx.public_delta_amount ∧
    inp1.tx_ctx.public_delta_asset = inp2.tx_ctx.public_delta_asset ∧
    inp1.tx_ctx.unshield_recipient_hash = inp2.tx_ctx.unshield_recipient_hash ∧
    inp1.tx_ctx.expiry_slot = inp2.tx_ctx.expiry_slot ∧
    inp1.tx_ctx.is_shield = inp2.tx_ctx.is_shield) ∨
    ∃ d1 d2, decodeAllScalars inp1 = some d1 ∧ decodeAllScalars inp2 = some d2 ∧
      ∃ k, k < 7 ∧ IsPoseidonCollision params DOMAIN_MERKLE (bindingInputs params d1.tx_ctx k)
        DOMAIN_MERKLE (bindingInputs params d2.tx_ctx k) := by
  obtain ⟨_, d1, hd1, _, _, _, _, _, _, _, hbind1, _⟩ := hacc1
  obtain ⟨_, d2, hd2, _, _, _, _, _, _, _, hbind2, _⟩ := hacc2
  have hdec1 := hd1
  have hdec2 := hd2
  unfold decodeAllScalars at hd1 hd2
  cases hbh1 : decodeCanonical inp1.public_inputs.tx_binding_hash with
  | none => simp [hbh1] at hd1
  | some bh1 =>
    cases hbh2 : decodeCanonical inp2.public_inputs.tx_binding_hash with
    | none => simp [hbh2] at hd2
    | some bh2 =>
      have hbh_eq : bh1 = bh2 := by
        rw [hsame_bh] at hbh1
        exact Option.some.inj (hbh1.symm.trans hbh2)
      -- Extract decoded TxContext fields
      have extract_ctx : ∀ (inp : SbpfVerifyRequest) (d : DecodedInputs) (bh : Fp),
          decodeAllScalars inp = some d →
          decodeCanonical inp.public_inputs.tx_binding_hash = some bh →
          d.tx_binding_hash = bh ∧
          decodeCanonical inp.tx_ctx.relayer_pk_hash = some d.tx_ctx.relayer_pk_hash ∧
          decodeCanonical inp.tx_ctx.relayer_fee = some d.tx_ctx.relayer_fee ∧
          decodeCanonical inp.tx_ctx.public_delta_amount = some d.tx_ctx.public_delta_amount ∧
          decodeCanonical inp.tx_ctx.public_delta_asset = some d.tx_ctx.public_delta_asset ∧
          decodeCanonical inp.tx_ctx.unshield_recipient_hash = some d.tx_ctx.unshield_recipient_hash ∧
          decodeCanonical inp.tx_ctx.expiry_slot = some d.tx_ctx.expiry_slot ∧
          decodeCanonical inp.tx_ctx.is_shield = some d.tx_ctx.is_shield := by
        intro inp d bh hdec hbh
        unfold decodeAllScalars at hdec
        split at hdec <;> cases hdec
        simp_all
      have hc1 := extract_ctx inp1 d1 bh1 (by unfold decodeAllScalars; exact hd1) hbh1
      have hc2 := extract_ctx inp2 d2 bh2 (by unfold decodeAllScalars; exact hd2) hbh2
      have hbind_eq : txBindingHash params d1.tx_ctx = txBindingHash params d2.tx_ctx := by
        rw [hbind1, hbind2, hc1.1, hc2.1, hbh_eq]
      by_cases htx_eq : d1.tx_ctx = d2.tx_ctx
      case neg =>
        rcases relayer_anti_malleability params _ _ htx_eq with h | hc
        · exact absurd hbind_eq h
        · exact Or.inr ⟨d1, d2, hdec1, hdec2, hc⟩
      left
      have hinj := canonical_encoding_injective.1
      rw [htx_eq] at hc1
      exact ⟨
        hinj _ _ _ hc1.2.1 hc2.2.1,
        hinj _ _ _ hc1.2.2.1 hc2.2.2.1,
        hinj _ _ _ hc1.2.2.2.1 hc2.2.2.2.1,
        hinj _ _ _ hc1.2.2.2.2.1 hc2.2.2.2.2.1,
        hinj _ _ _ hc1.2.2.2.2.2.1 hc2.2.2.2.2.2.1,
        hinj _ _ _ hc1.2.2.2.2.2.2.1 hc2.2.2.2.2.2.2.1,
        hinj _ _ _ hc1.2.2.2.2.2.2.2 hc2.2.2.2.2.2.2.2
      ⟩

/-- Payload offset for the privacy-ring edge stream pre-verifier envelope:
    `32 (header) + 36 (stream meta) + 4 (feed_id "priv") = 72`. -/
def privacyPayloadOffset : Int16 := 72

/-- Verified `PipeSbpf` Edge Pre-Verifier EDSL program compiled to SBPFv3 ELF.
    Inspects the fixed-size privacy envelope prefix (`"PRV1"` = `0x50 0x52 0x56 0x31`) and
    returns `verdictPass` (`0`) for well-formed v1 envelopes and `verdictDrop` (`1`) otherwise. -/
def anonRingEdgePreVerifierProg : PipeSbpf.PipeProg := {
  name := "anon-ring-edge-preverifier"
  trigger := .solanaStream
  body := [
    .ifInputByteEq privacyPayloadOffset 0x50 [
      .ifInputByteEq (privacyPayloadOffset + 1) 0x52 [
        .ifInputByteEq (privacyPayloadOffset + 2) 0x56 [
          .ifInputByteEq (privacyPayloadOffset + 3) 0x31 [
            .logText "privacy-envelope-v1-pass",
            .returnCode PipeSbpf.verdictPass
          ] [
            .logText "privacy-envelope-bad-version",
            .returnCode PipeSbpf.verdictDrop
          ]
        ] [
          .logText "privacy-envelope-bad-magic-2",
          .returnCode PipeSbpf.verdictDrop
        ]
      ] [
        .logText "privacy-envelope-bad-magic-1",
        .returnCode PipeSbpf.verdictDrop
      ]
    ] [
      .logText "privacy-envelope-bad-magic-0",
      .returnCode PipeSbpf.verdictDrop
    ]
  ]
}

theorem anonRingEdgePreVerifier_verdicts_safe :
    PipeSbpf.progVerdictSafe anonRingEdgePreVerifierProg = true := by
  simp [PipeSbpf.progVerdictSafe, PipeSbpf.stmtsVerdictSafe,
        anonRingEdgePreVerifierProg, PipeSbpf.verdictPass, PipeSbpf.verdictDrop]

theorem anonRingEdgePreVerifier_loops_bounded :
    PipeSbpf.progLoopBounded anonRingEdgePreVerifierProg = true := by
  simp [PipeSbpf.progLoopBounded, PipeSbpf.stmtsLoopBounded,
        anonRingEdgePreVerifierProg]

theorem anonRingEdgePreVerifier_safe :
    PipeSbpf.Proofs.programVerifiedSafe anonRingEdgePreVerifierProg :=
  ⟨anonRingEdgePreVerifier_verdicts_safe, anonRingEdgePreVerifier_loops_bounded⟩

theorem anonRingEdgePreVerifier_compiles_safe (cp : PipeSbpf.CompiledProgram)
    (hc : PipeSbpf.compile anonRingEdgePreVerifierProg = .ok cp) :
    PipeSbpf.allCallsAllowed cp.insns = true :=
  PipeSbpf.Proofs.compile_syscalls_allowed _ _ hc

end AnonRing.SbpfBridge
