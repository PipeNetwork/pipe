import PipeSbpf.Isa
import PipeSbpf.Compiler

namespace PipeSbpf

def mmRodataStart   : UInt64 := 0x0
def mmBytecodeStart : UInt64 := 0x100000000

private def encodeCode (insns : List Insn) : ByteArray := Id.run do
  let mut out := ByteArray.empty
  for i in insns do
    out := out ++ encodeInsn i
  return out

private def zeroPadElf : Nat → ByteArray
  | 0 => ByteArray.empty
  | n + 1 => (zeroPadElf n).push 0

def pad8 (b : ByteArray) : ByteArray :=
  let rem := b.size % 8
  if rem == 0 then b else b ++ zeroPadElf (8 - rem)

def mkPhdr (pFlags : UInt32) (pOffset pVaddr pSize : UInt64) : ByteArray :=
  u32ToBytesLE 1        -- PT_LOAD
  ++ u32ToBytesLE pFlags
  ++ u64ToBytesLE pOffset
  ++ u64ToBytesLE pVaddr
  ++ u64ToBytesLE pVaddr -- p_paddr
  ++ u64ToBytesLE pSize  -- p_filesz
  ++ u64ToBytesLE pSize  -- p_memsz
  ++ u64ToBytesLE 8      -- p_align

/-- Emit a minimal strict SBPFv3 ELF64 `.so` matching `solana-sbpf 0.32`'s `load_with_strict_parser`. -/
def emitElf (prog : CompiledProgram) : ByteArray :=
  let ro := pad8 prog.rodata
  let code := encodeCode prog.insns
  let hasRo := ro.size > 0
  let phnum : UInt16 := if hasRo then 2 else 1
  let ehdrLen : UInt64 := 64
  let phdrLen : UInt64 := 56
  let headersEnd : UInt64 := ehdrLen + phdrLen * phnum.toUInt64
  let roOff := headersEnd
  let textOff := roOff + ro.size.toUInt64
  let ehdr : ByteArray :=
    ByteArray.mk #[0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0] -- ELF64 LE NONE
    ++ u16ToBytesLE 3               -- ET_DYN
    ++ u16ToBytesLE 247             -- EM_BPF
    ++ u32ToBytesLE 1               -- EV_CURRENT
    ++ u64ToBytesLE mmBytecodeStart -- e_entry
    ++ u64ToBytesLE ehdrLen         -- e_phoff
    ++ u64ToBytesLE 0               -- e_shoff
    ++ u32ToBytesLE 3               -- e_flags = SBPFv3
    ++ u16ToBytesLE 64              -- e_ehsize
    ++ u16ToBytesLE 56              -- e_phentsize
    ++ u16ToBytesLE phnum           -- e_phnum
    ++ u16ToBytesLE 0               -- e_shentsize
    ++ u16ToBytesLE 0               -- e_shnum
    ++ u16ToBytesLE 0               -- e_shstrndx
  if hasRo then
    ehdr
    ++ mkPhdr 4 roOff mmRodataStart ro.size.toUInt64       -- PF_R
    ++ mkPhdr 1 textOff mmBytecodeStart code.size.toUInt64 -- PF_X
    ++ ro
    ++ code
  else
    ehdr
    ++ mkPhdr 1 textOff mmBytecodeStart code.size.toUInt64 -- PF_X
    ++ code

end PipeSbpf
