import PipeSbpf.Isa
import PipeSbpf.Semantics
import PipeSbpf.Edsl
import PipeSbpf.Compiler
import PipeSbpf.Elf

namespace PipeSbpf.Proofs

/-- Helper: `BitVec 16` little-endian split and reassemble (proved by bit-extensionality, standard axioms). -/
private theorem bv16_le_roundtrip (x : BitVec 16) :
    (x.setWidth 8).setWidth 16 ||| (((x >>> 8).setWidth 8).setWidth 16 <<< 8) = x := by
  ext i hi
  simp only [BitVec.getElem_or, BitVec.getElem_shiftLeft, BitVec.getElem_setWidth,
    BitVec.getElem_ushiftRight]
  by_cases h8 : i < 8
  · simp [h8, hi, BitVec.getLsbD_eq_getElem]
  · have hsub : i - 8 < 8 := by omega
    have hadd : 8 + (i - 8) = i := by omega
    have hlt16 : 8 + (i - 8) < 16 := by omega
    simp [h8, hsub, hlt16, hadd, BitVec.getLsbD_eq_getElem, hi]

/-- Helper: `BitVec 32` little-endian split and reassemble. -/
private theorem bv32_le_roundtrip (x : BitVec 32) :
    (((x.setWidth 8).setWidth 32
      ||| (((x >>> 8).setWidth 8).setWidth 32 <<< 8))
      ||| (((x >>> 16).setWidth 8).setWidth 32 <<< 16))
      ||| (((x >>> 24).setWidth 8).setWidth 32 <<< 24) = x := by
  ext i hi
  simp only [BitVec.getElem_or, BitVec.getElem_shiftLeft, BitVec.getElem_setWidth,
    BitVec.getElem_ushiftRight]
  by_cases h8 : i < 8
  · have h16 : ¬ 16 ≤ i := by omega
    have h24 : ¬ 24 ≤ i := by omega
    have h16' : i < 16 := by omega
    have h24' : i < 24 := by omega
    simp [h8, h16, h24, h16', h24', BitVec.getLsbD_eq_getElem, hi]
  · by_cases h16 : i < 16
    · have hsub8 : i - 8 < 8 := by omega
      have hadd8 : 8 + (i - 8) = i := by omega
      have h24 : ¬ 24 ≤ i := by omega
      have h24' : i < 24 := by omega
      simp [h8, h16, hsub8, hadd8, h24, h24', BitVec.getLsbD_eq_getElem, hi]
    · by_cases h24 : i < 24
      · have hsub8 : ¬ i - 8 < 8 := by omega
        have hsub16 : i - 16 < 8 := by omega
        have hadd16 : 16 + (i - 16) = i := by omega
        simp [h8, h16, h24, hsub8, hsub16, hadd16, BitVec.getLsbD_eq_getElem, hi]
      · have hsub8 : ¬ i - 8 < 8 := by omega
        have hsub16 : ¬ i - 16 < 8 := by omega
        have hsub24 : i - 24 < 8 := by omega
        have hadd24 : 24 + (i - 24) = i := by omega
        simp [h8, h16, h24, hsub8, hsub16, hsub24, hadd24, BitVec.getLsbD_eq_getElem, hi]

private theorem u16_le_roundtrip (x : UInt16) :
    x.toUInt8.toUInt16 ||| ((x >>> 8).toUInt8.toUInt16 <<< 8) = x := by
  apply UInt16.eq_of_toBitVec_eq
  exact bv16_le_roundtrip x.toBitVec

private theorem u32_le_roundtrip (x : UInt32) :
    x.toUInt8.toUInt32
      ||| ((x >>> 8).toUInt8.toUInt32 <<< 8)
      ||| ((x >>> 16).toUInt8.toUInt32 <<< 16)
      ||| ((x >>> 24).toUInt8.toUInt32 <<< 24) = x := by
  apply UInt32.eq_of_toBitVec_eq
  exact bv32_le_roundtrip x.toBitVec

private theorem bit0f_lt : ∀ (i : Nat), i < 8 → i < 4 → (0x0f#8).getLsbD i = true := by
  intro i hi h4
  match i with
  | 0 => rfl | 1 => rfl | 2 => rfl | 3 => rfl

private theorem bit0f_ge : ∀ (i : Nat), i < 8 → 4 ≤ i → (0x0f#8).getLsbD i = false := by
  intro i hi h4
  match i with
  | 4 => rfl | 5 => rfl | 6 => rfl | 7 => rfl

/-- Helper: round-trip 4-bit packed `(dst, src)` register byte. -/
private theorem regs_roundtrip (dst src : UInt8) (hd : dst < 16) (hs : src < 16) :
    ((((src &&& 0x0f) <<< 4) ||| (dst &&& 0x0f)) &&& 0x0f = dst) ∧
    (((((src &&& 0x0f) <<< 4) ||| (dst &&& 0x0f)) >>> 4) &&& 0x0f = src) := by
  have hi_test : ∀ (v : UInt8) (hv : v < 16) (i : Nat) (hi : i < 8), 4 ≤ i → v.toBitVec[i] = false := by
    intro v hv i hi h4
    have hv16 : v.toNat < 2 ^ 4 := hv
    have hpow : 2 ^ 4 ≤ 2 ^ i := Nat.pow_le_pow_right (by decide : 0 < 2) h4
    have hlt : v.toNat < 2 ^ i := Nat.lt_of_lt_of_le hv16 hpow
    have htb : v.toNat.testBit i = false := Nat.testBit_lt_two_pow hlt
    rw [← BitVec.getLsbD_eq_getElem (h := hi)]
    exact htb
  have h0f_lt : ∀ (i : Nat) (hi : i < 8), i < 4 → (0x0f#8)[i] = true := fun i hi h4 => by
    rw [← BitVec.getLsbD_eq_getElem (h := hi)]; exact bit0f_lt i hi h4
  have h0f_ge : ∀ (i : Nat) (hi : i < 8), 4 ≤ i → (0x0f#8)[i] = false := fun i hi h4 => by
    rw [← BitVec.getLsbD_eq_getElem (h := hi)]; exact bit0f_ge i hi h4
  constructor
  · apply UInt8.eq_of_toBitVec_eq
    ext i hi
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, UInt8.toBitVec_shiftLeft,
      BitVec.getElem_and, BitVec.getElem_or, BitVec.getElem_shiftLeft]
    by_cases h4 : i < 4
    · simp [h4, h0f_lt i hi h4]
    · simp [h4, h0f_ge i hi (by omega), hi_test dst hd i hi (by omega)]
  · apply UInt8.eq_of_toBitVec_eq
    ext i hi
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, UInt8.toBitVec_shiftLeft,
      UInt8.toBitVec_shiftRight, BitVec.getElem_and, BitVec.getElem_or,
      BitVec.getElem_shiftLeft, BitVec.getElem_ushiftRight]
    by_cases h4 : i < 4
    · have hi4 : 4 + i < 8 := by omega
      have hge4 : 4 ≤ 4 + i := by omega
      have hsub : 4 + i - 4 = i := by omega
      simp [h4, hi4, hge4, hsub, h0f_lt i hi h4, h0f_ge (4 + i) hi4 hge4]
    · simp [h0f_ge i hi (by omega), hi_test src hs i hi (by omega)]

/-- Theorem 1: Decoding a freshly encoded sBPF instruction returns the exact original instruction
    when register indices fit in 4 bits. (Pure standard axioms only!) -/
theorem decode_encode_insn (i : Insn) (hd : i.dst < 16) (hs : i.src < 16) :
    decodeInsn (encodeInsn i) 0 = some i := by
  cases i with
  | mk opc dst src off imm =>
    have hregs := regs_roundtrip dst src hd hs
    have hoff := u16_le_roundtrip off.toUInt16
    have himm := u32_le_roundtrip imm.toUInt32
    change (if 0 + 7 < 8 then
      some ({
        opc := opc
        dst := (((src &&& 0x0f) <<< 4) ||| (dst &&& 0x0f)) &&& 0x0f
        src := ((((src &&& 0x0f) <<< 4) ||| (dst &&& 0x0f)) >>> 4) &&& 0x0f
        off := (off.toUInt16.toUInt8.toUInt16 ||| ((off.toUInt16 >>> 8).toUInt8.toUInt16 <<< 8)).toInt16
        imm := (imm.toUInt32.toUInt8.toUInt32
          ||| ((imm.toUInt32 >>> 8).toUInt8.toUInt32 <<< 8)
          ||| ((imm.toUInt32 >>> 16).toUInt8.toUInt32 <<< 16)
          ||| ((imm.toUInt32 >>> 24).toUInt8.toUInt32 <<< 24)).toInt32
      } : Insn)
      else none) = some ({ opc, dst, src, off, imm } : Insn)
    rw [if_pos (by decide), hregs.1, hregs.2, hoff, himm]
    rfl

/-- Theorem 2: `compile` only ever succeeds when every emitted `CALL_IMM` targets
    one of the 16 `pipe-sbpf-v1` allowlisted syscall hashes. -/
theorem compile_syscalls_allowed (prog : PipeProg) (out : CompiledProgram)
    (h : compile prog = .ok out) :
    allCallsAllowed out.insns = true := by
  unfold compile at h
  dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
  split at h
  · contradiction
  · split at h
    · contradiction
    · split at h
      · contradiction
      · injection h with heq
        subst heq
        rename_i _ hnot _
        cases hcall : allCallsAllowed _ with
        | true => rfl
        | false =>
          rw [hcall] at hnot
          contradiction

/-- Theorem 3: `exec` with zero fuel is the identity on VM state. -/
theorem exec_fuel_zero (prog : List Insn) (s : VmState) :
    exec prog 0 s = s := rfl

/-- Theorem 4: Once halted or trapped, `exec` preserves the state for any remaining fuel. -/
theorem exec_halted_stable (prog : List Insn) (fuel : Nat) (s : VmState)
    (h : s.halted = true ∨ s.trapped = true) :
    exec prog fuel s = s := by
  induction fuel with
  | zero => rfl
  | succ n ih =>
    simp only [exec]
    cases h with
    | inl hh => simp [hh]
    | inr ht => simp [ht]

/-- Helper: ByteArray append adds sizes. -/
private theorem ba_cat_size (a b : ByteArray) : (a ++ b).size = a.size + b.size := by
  show (ByteArray.append a b).size = a.size + b.size
  simp [ByteArray.append, ByteArray.copySlice, ByteArray.size]

private theorem u16_size (x : UInt16) : (u16ToBytesLE x).size = 2 := rfl
private theorem u32_size (x : UInt32) : (u32ToBytesLE x).size = 4 := rfl
private theorem u64_size (x : UInt64) : (u64ToBytesLE x).size = 8 := rfl

/-- Theorem 5: Every `emitElf` output is at least the 64-byte ELF64 header size. -/
theorem elf_min_size (prog : CompiledProgram) :
    (emitElf prog).size ≥ 64 := by
  unfold emitElf
  dsimp only
  split <;>
    simp only [ba_cat_size, u16_size, u32_size, u64_size] <;>
    change _ ≥ 64 <;>
    have hmag : (ByteArray.mk #[0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]).size = 16 := rfl <;>
    omega

/-- Helper predicate for user programs asserting safe stream verdicts and bounded loops. -/
def programVerifiedSafe (p : PipeProg) : Prop :=
  progVerdictSafe p = true ∧ progLoopBounded p = true

end PipeSbpf.Proofs
