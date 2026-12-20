import PipeSbpf.Isa

namespace PipeSbpf

/-- Mechanized fuel-bounded operational semantics for the sBPF instruction subset. -/
structure VmState where
  pc     : Nat
  regs   : Array UInt64
  halted : Bool
  ret    : UInt64
  cuUsed : Nat
  trapped : Bool
  deriving Repr

def VmState.init (r1 r2 : UInt64) : VmState :=
  let regs := (Array.replicate 11 (0 : UInt64))
    |>.set! 1 r1
    |>.set! 2 r2
    |>.set! 10 0x200001000
  { pc := 0, regs, halted := false, ret := 0, cuUsed := 0, trapped := false }

def VmState.getReg (s : VmState) (idx : Nat) : UInt64 :=
  s.regs.getD idx 0

def VmState.setReg (s : VmState) (idx : Nat) (v : UInt64) : VmState :=
  if idx < 10 then { s with regs := s.regs.set! idx v }
  else s

def signExtImm (i : Int32) : UInt64 :=
  i.toInt64.toUInt64

/-- Single-step transition (pure register/control subset with deterministic 1 CU/insn). -/
def step (prog : List Insn) (s : VmState) : VmState :=
  if s.halted || s.trapped then s
  else
    match prog[s.pc]? with
    | none => { s with trapped := true }
    | some insn =>
      let dst := insn.dst.toNat
      let src := insn.src.toNat
      let s' := { s with cuUsed := s.cuUsed + 1 }
      if insn.opc == opcMov64Imm then
        { s'.setReg dst (signExtImm insn.imm) with pc := s.pc + 1 }
      else if insn.opc == opcMov64Reg then
        { s'.setReg dst (s.getReg src) with pc := s.pc + 1 }
      else if insn.opc == opcAdd64Imm then
        { s'.setReg dst (s.getReg dst + signExtImm insn.imm) with pc := s.pc + 1 }
      else if insn.opc == opcAdd64Reg then
        { s'.setReg dst (s.getReg dst + s.getReg src) with pc := s.pc + 1 }
      else if insn.opc == opcSub64Imm then
        { s'.setReg dst (s.getReg dst - signExtImm insn.imm) with pc := s.pc + 1 }
      else if insn.opc == opcSub64Reg then
        { s'.setReg dst (s.getReg dst - s.getReg src) with pc := s.pc + 1 }
      else if insn.opc == opcAnd64Imm then
        { s'.setReg dst (s.getReg dst &&& signExtImm insn.imm) with pc := s.pc + 1 }
      else if insn.opc == opcOr64Imm then
        { s'.setReg dst (s.getReg dst ||| signExtImm insn.imm) with pc := s.pc + 1 }
      else if insn.opc == opcXor64Imm then
        { s'.setReg dst (s.getReg dst ^^^ signExtImm insn.imm) with pc := s.pc + 1 }
      else if insn.opc == opcExit then
        { s' with halted := true, ret := s.getReg 0 }
      else if insn.opc == opcJa then
        let nextPc : Int := (s.pc + 1 : Nat) + insn.off.toInt
        if nextPc >= 0 then { s' with pc := nextPc.toNat } else { s' with trapped := true }
      else if insn.opc == opcJeq64Imm then
        if s.getReg dst == signExtImm insn.imm then
          let nextPc : Int := (s.pc + 1 : Nat) + insn.off.toInt
          if nextPc >= 0 then { s' with pc := nextPc.toNat } else { s' with trapped := true }
        else { s' with pc := s.pc + 1 }
      else if insn.opc == opcJne64Imm then
        if s.getReg dst != signExtImm insn.imm then
          let nextPc : Int := (s.pc + 1 : Nat) + insn.off.toInt
          if nextPc >= 0 then { s' with pc := nextPc.toNat } else { s' with trapped := true }
        else { s' with pc := s.pc + 1 }
      else if insn.opc == opcCallImm then
        if verifiedAllowedHashes.contains insn.imm.toUInt32 then
          { s'.setReg 0 0 with pc := s.pc + 1, cuUsed := s.cuUsed + 100 }
        else
          { s' with trapped := true }
      else
        -- Memory/other ops advance pc in this abstract register/control model.
        { s' with pc := s.pc + 1 }

/-- Fuel-bounded execution. -/
def exec (prog : List Insn) : Nat → VmState → VmState
  | 0, s => s
  | fuel + 1, s =>
    if s.halted || s.trapped then s
    else exec prog fuel (step prog s)

end PipeSbpf
