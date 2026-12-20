import PipeSbpf.Isa
import PipeSbpf.Edsl

namespace PipeSbpf

structure CompiledProgram where
  rodata        : ByteArray
  insns         : List Insn
  staticCuBound : Nat
  usedSyscalls  : List String

structure CompileState where
  rodata       : ByteArray := ByteArray.empty
  insns        : Array Insn := #[]
  cuBound      : Nat := 0
  usedSyscalls : List String := []

private def zeroPad : Nat → ByteArray
  | 0 => ByteArray.empty
  | n + 1 => (zeroPad n).push 0

private def align8 (b : ByteArray) : ByteArray :=
  let rem := b.size % 8
  if rem == 0 then b else b ++ zeroPad (8 - rem)

private def internRodata (st : CompileState) (data : ByteArray) : CompileState × Nat × Nat :=
  let aligned := align8 st.rodata
  let off := aligned.size
  let rodata := aligned ++ data
  ({ st with rodata }, off, data.size)

private def addSyscall (st : CompileState) (name : String) (cuCost : Nat) : Except String CompileState :=
  match syscallHash? name with
  | none => .error s!"disallowed syscall: {name}"
  | some h =>
    let used := if st.usedSyscalls.contains name then st.usedSyscalls else st.usedSyscalls ++ [name]
    let insns := st.insns.push (mkCallSyscall h)
    .ok { st with insns, cuBound := st.cuBound + cuCost, usedSyscalls := used }

private def emitInsn (st : CompileState) (i : Insn) : CompileState :=
  { st with insns := st.insns.push i, cuBound := st.cuBound + 1 }

private def patchInsn (st : CompileState) (idx : Nat) (i : Insn) : CompileState :=
  { st with insns := st.insns.set! idx i }

mutual
def compileRepeat (n : Nat) (body : List Stmt) (st : CompileState) : Except String CompileState :=
  match n with
  | 0 => .ok st
  | k + 1 =>
    match compileStmts body st with
    | .error e => .error e
    | .ok st' => compileRepeat k body st'

def compileStmt (s : Stmt) (cur : CompileState) : Except String CompileState :=
  match s with
  | .setOutputText text =>
    let (s1, off, len) := internRodata cur text.toUTF8
    let s2 := emitInsn s1 (mkInsn opcMov64Imm .r1 .r0 0 off.toUInt32.toInt32)
    let s3 := emitInsn s2 (mkInsn opcMov64Imm .r2 .r0 0 len.toUInt32.toInt32)
    addSyscall s3 "pipe_set_output" (100 + len / 8 + 1)
  | .setOutputBytes bytes =>
    let ba := ByteArray.mk bytes.toArray
    let (s1, off, len) := internRodata cur ba
    let s2 := emitInsn s1 (mkInsn opcMov64Imm .r1 .r0 0 off.toUInt32.toInt32)
    let s3 := emitInsn s2 (mkInsn opcMov64Imm .r2 .r0 0 len.toUInt32.toInt32)
    addSyscall s3 "pipe_set_output" (100 + len / 8 + 1)
  | .setHttpMeta status headers =>
    let metaBytes := encodeHttpMetaBytes status headers
    let (s1, off, len) := internRodata cur metaBytes
    let s2 := emitInsn s1 (mkInsn opcMov64Imm .r1 .r0 0 off.toUInt32.toInt32)
    let s3 := emitInsn s2 (mkInsn opcMov64Imm .r2 .r0 0 len.toUInt32.toInt32)
    addSyscall s3 "pipe_set_http_meta" (100 + len / 8 + 1)
  | .logText msg =>
    let (s1, off, len) := internRodata cur msg.toUTF8
    let s2 := emitInsn s1 (mkInsn opcMov64Imm .r1 .r0 0 off.toUInt32.toInt32)
    let s3 := emitInsn s2 (mkInsn opcMov64Imm .r2 .r0 0 len.toUInt32.toInt32)
    addSyscall s3 "pipe_log" (100 + len + 1)
  | .mapPutText key value =>
    let (s1, kOff, kLen) := internRodata cur key.toUTF8
    let (s2, vOff, vLen) := internRodata s1 value.toUTF8
    let s3 := emitInsn s2 (mkInsn opcMov64Imm .r1 .r0 0 kOff.toUInt32.toInt32)
    let s4 := emitInsn s3 (mkInsn opcMov64Imm .r2 .r0 0 kLen.toUInt32.toInt32)
    let s5 := emitInsn s4 (mkInsn opcMov64Imm .r3 .r0 0 vOff.toUInt32.toInt32)
    let s6 := emitInsn s5 (mkInsn opcMov64Imm .r4 .r0 0 vLen.toUInt32.toInt32)
    addSyscall s6 "pipe_map_put" (250 + kLen + vLen / 4 + 1)
  | .mapDelText key =>
    let (s1, kOff, kLen) := internRodata cur key.toUTF8
    let s2 := emitInsn s1 (mkInsn opcMov64Imm .r1 .r0 0 kOff.toUInt32.toInt32)
    let s3 := emitInsn s2 (mkInsn opcMov64Imm .r2 .r0 0 kLen.toUInt32.toInt32)
    addSyscall s3 "pipe_map_del" (100 + kLen + 1)
  | .sha256PayloadToOutput =>
    let s := emitInsn cur (mkInsn opcMov64Reg .r6 .r9)
    let s := emitInsn s (mkInsn opcAdd64Imm .r6 .r0 0 32)
    let s := emitInsn s (mkInsn opcLdWReg .r7 .r9 16 0)
    let s := emitInsn s (mkInsn opcAdd64Reg .r6 .r7)
    let s := emitInsn s (mkInsn opcLdWReg .r7 .r9 20 0)
    let s := emitInsn s (mkInsn opcAdd64Reg .r6 .r7)
    let s := emitInsn s (mkInsn opcLdWReg .r2 .r9 24 0)
    let s := emitInsn s (mkInsn opcMov64Reg .r1 .r6)
    let s := emitInsn s (mkInsn opcMov64Reg .r3 .r10)
    let s := emitInsn s (mkInsn opcAdd64Imm .r3 .r0 0 (-64))
    match addSyscall s "pipe_sha256" 1000 with
    | .error e => .error e
    | .ok s' =>
      let s' := emitInsn s' (mkInsn opcMov64Reg .r1 .r10)
      let s' := emitInsn s' (mkInsn opcAdd64Imm .r1 .r0 0 (-64))
      let s' := emitInsn s' (mkInsn opcMov64Imm .r2 .r0 0 32)
      addSyscall s' "pipe_set_output" 105
  | .blake3PayloadToOutput =>
    let s := emitInsn cur (mkInsn opcMov64Reg .r6 .r9)
    let s := emitInsn s (mkInsn opcAdd64Imm .r6 .r0 0 32)
    let s := emitInsn s (mkInsn opcLdWReg .r7 .r9 16 0)
    let s := emitInsn s (mkInsn opcAdd64Reg .r6 .r7)
    let s := emitInsn s (mkInsn opcLdWReg .r7 .r9 20 0)
    let s := emitInsn s (mkInsn opcAdd64Reg .r6 .r7)
    let s := emitInsn s (mkInsn opcLdWReg .r2 .r9 24 0)
    let s := emitInsn s (mkInsn opcMov64Reg .r1 .r6)
    let s := emitInsn s (mkInsn opcMov64Reg .r3 .r10)
    let s := emitInsn s (mkInsn opcAdd64Imm .r3 .r0 0 (-64))
    match addSyscall s "pipe_blake3" 1000 with
    | .error e => .error e
    | .ok s' =>
      let s' := emitInsn s' (mkInsn opcMov64Reg .r1 .r10)
      let s' := emitInsn s' (mkInsn opcAdd64Imm .r1 .r0 0 (-64))
      let s' := emitInsn s' (mkInsn opcMov64Imm .r2 .r0 0 32)
      addSyscall s' "pipe_set_output" 105
  | .returnCode code =>
    let s1 := emitInsn cur (mkInsn opcMov64Imm .r0 .r0 0 code.toInt32)
    .ok (emitInsn s1 (mkInsn opcExit .r0 .r0))
  | .ifInputByteEq offset expected thenBranch elseBranch =>
    let s := emitInsn cur (mkInsn opcLdBReg .r6 .r9 offset 0)
    let jmpIdx := s.insns.size
    let s := emitInsn s (mkInsn opcJne64Imm .r6 .r0 0 expected.toUInt32.toInt32)
    match compileStmts thenBranch s with
    | .error e => .error e
    | .ok s1 =>
      let jaIdx := s1.insns.size
      let s2 := emitInsn s1 (mkInsn opcJa .r0 .r0 0 0)
      let elseStart := s2.insns.size
      match compileStmts elseBranch s2 with
      | .error e => .error e
      | .ok s3 =>
        let endIdx := s3.insns.size
        let jmpOff := (elseStart - (jmpIdx + 1)).toUInt16.toInt16
        let jaOff := (endIdx - (jaIdx + 1)).toUInt16.toInt16
        let s4 := patchInsn s3 jmpIdx (mkInsn opcJne64Imm .r6 .r0 jmpOff expected.toUInt32.toInt32)
        .ok (patchInsn s4 jaIdx (mkInsn opcJa .r0 .r0 jaOff 0))
  | .ifInputByteNe offset expected thenBranch elseBranch =>
    let s := emitInsn cur (mkInsn opcLdBReg .r6 .r9 offset 0)
    let jmpIdx := s.insns.size
    let s := emitInsn s (mkInsn opcJeq64Imm .r6 .r0 0 expected.toUInt32.toInt32)
    match compileStmts thenBranch s with
    | .error e => .error e
    | .ok s1 =>
      let jaIdx := s1.insns.size
      let s2 := emitInsn s1 (mkInsn opcJa .r0 .r0 0 0)
      let elseStart := s2.insns.size
      match compileStmts elseBranch s2 with
      | .error e => .error e
      | .ok s3 =>
        let endIdx := s3.insns.size
        let jmpOff := (elseStart - (jmpIdx + 1)).toUInt16.toInt16
        let jaOff := (endIdx - (jaIdx + 1)).toUInt16.toInt16
        let s4 := patchInsn s3 jmpIdx (mkInsn opcJeq64Imm .r6 .r0 jmpOff expected.toUInt32.toInt32)
        .ok (patchInsn s4 jaIdx (mkInsn opcJa .r0 .r0 jaOff 0))
  | .forBounded bound body =>
    if bound > 64 then
      .error s!"forBounded bound {bound} exceeds maximum 64"
    else
      compileRepeat bound body cur

def compileStmts (stmts : List Stmt) (st : CompileState) : Except String CompileState :=
  match stmts with
  | [] => .ok st
  | s :: rest =>
    match compileStmt s st with
    | .error e => .error e
    | .ok st' => compileStmts rest st'
end

/-- Post-compilation filter verifying every emitted `CALL_IMM` targets a `pipe-sbpf-v1` syscall hash. -/
def allCallsAllowed (insns : List Insn) : Bool :=
  insns.all fun i =>
    if i.opc == opcCallImm then
      verifiedAllowedHashes.contains i.imm.toUInt32
    else true

/-- Deterministically compile a `PipeProg` into verified sBPF V3 instructions + `.rodata`. -/
def compile (prog : PipeProg) : Except String CompiledProgram := do
  -- Entry prologue: save input envelope pointer r1 into callee-saved r9, input len r2 into r8.
  let init : CompileState := {}
  let s1 := emitInsn init (mkInsn opcMov64Reg .r9 .r1)
  let s2 := emitInsn s1 (mkInsn opcMov64Reg .r8 .r2)
  let s3 ← compileStmts prog.body s2
  -- Ensure fallthrough always returns 0 and exits cleanly.
  let s4 := emitInsn s3 (mkInsn opcMov64Imm .r0 .r0 0 0)
  let s5 := emitInsn s4 (mkInsn opcExit .r0 .r0)
  let rodata := align8 s5.rodata
  let insns := s5.insns.toList
  if !allCallsAllowed insns then
    throw "internal compiler error: emitted disallowed syscall"
  if insns.length > 65536 then
    throw s!"program too large: {insns.length} instructions"
  pure {
    rodata
    insns
    staticCuBound := s5.cuBound + 1000
    usedSyscalls := s5.usedSyscalls
  }

end PipeSbpf
