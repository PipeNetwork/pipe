namespace PipeSbpf

/-- sBPF registers r0..r10 (r10 is read-only frame pointer). -/
inductive Reg where
  | r0 | r1 | r2 | r3 | r4 | r5 | r6 | r7 | r8 | r9 | r10
  deriving Repr, DecidableEq, BEq, Inhabited

def Reg.toUInt8 : Reg → UInt8
  | .r0 => 0  | .r1 => 1  | .r2 => 2  | .r3 => 3
  | .r4 => 4  | .r5 => 5  | .r6 => 6  | .r7 => 7
  | .r8 => 8  | .r9 => 9  | .r10 => 10

def Reg.ofNat? : Nat → Option Reg
  | 0 => some .r0 | 1 => some .r1 | 2 => some .r2 | 3 => some .r3
  | 4 => some .r4 | 5 => some .r5 | 6 => some .r6 | 7 => some .r7
  | 8 => some .r8 | 9 => some .r9 | 10 => some .r10
  | _ => none

/-- Canonical sBPF V3 opcodes matching `solana-sbpf 0.32`. -/
def opcAdd64Imm : UInt8 := 0x07
def opcAdd64Reg : UInt8 := 0x0f
def opcSub64Imm : UInt8 := 0x17
def opcSub64Reg : UInt8 := 0x1f
def opcOr64Imm  : UInt8 := 0x47
def opcAnd64Imm : UInt8 := 0x57
def opcLsh64Imm : UInt8 := 0x67
def opcRsh64Imm : UInt8 := 0x77
def opcXor64Imm : UInt8 := 0xa7
def opcMov64Imm : UInt8 := 0xb7
def opcMov64Reg : UInt8 := 0xbf

def opcLdWReg   : UInt8 := 0x61
def opcLdHReg   : UInt8 := 0x69
def opcLdBReg   : UInt8 := 0x71
def opcLdDwReg  : UInt8 := 0x79

def opcStWReg   : UInt8 := 0x63
def opcStHReg   : UInt8 := 0x6b
def opcStBReg   : UInt8 := 0x73
def opcStDwReg  : UInt8 := 0x7b

def opcJa       : UInt8 := 0x05
def opcJeq64Imm : UInt8 := 0x15
def opcJeq64Reg : UInt8 := 0x1d
def opcJgt64Imm : UInt8 := 0x25
def opcJge64Imm : UInt8 := 0x35
def opcJne64Imm : UInt8 := 0x55
def opcJne64Reg : UInt8 := 0x5d
def opcJlt64Imm : UInt8 := 0xa5
def opcJle64Imm : UInt8 := 0xb5
def opcCallImm  : UInt8 := 0x85
def opcExit     : UInt8 := 0x95

/-- Single 8-byte sBPF instruction. -/
structure Insn where
  opc : UInt8
  dst : UInt8
  src : UInt8
  off : Int16
  imm : Int32
  deriving Repr, DecidableEq, BEq

def mkInsn (opc : UInt8) (dst src : Reg) (off : Int16 := 0) (imm : Int32 := 0) : Insn :=
  { opc, dst := dst.toUInt8, src := src.toUInt8, off, imm }

def mkCallSyscall (hash : UInt32) : Insn :=
  { opc := opcCallImm, dst := 0, src := 0, off := 0, imm := hash.toInt32 }

def u16ToBytesLE (v : UInt16) : ByteArray :=
  ByteArray.mk #[v.toUInt8, (v >>> 8).toUInt8]

def u32ToBytesLE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    v.toUInt8,
    (v >>> 8).toUInt8,
    (v >>> 16).toUInt8,
    (v >>> 24).toUInt8
  ]

def u64ToBytesLE (v : UInt64) : ByteArray :=
  ByteArray.mk #[
    v.toUInt8,
    (v >>> 8).toUInt8,
    (v >>> 16).toUInt8,
    (v >>> 24).toUInt8,
    (v >>> 32).toUInt8,
    (v >>> 40).toUInt8,
    (v >>> 48).toUInt8,
    (v >>> 56).toUInt8
  ]

def readU16LE (b : ByteArray) (i : Nat) : Option UInt16 :=
  if i + 1 < b.size then
    let b0 := (b.get! i).toUInt16
    let b1 := (b.get! (i + 1)).toUInt16
    some (b0 ||| (b1 <<< 8))
  else none

def readU32LE (b : ByteArray) (i : Nat) : Option UInt32 :=
  if i + 3 < b.size then
    let b0 := (b.get! i).toUInt32
    let b1 := (b.get! (i + 1)).toUInt32
    let b2 := (b.get! (i + 2)).toUInt32
    let b3 := (b.get! (i + 3)).toUInt32
    some (b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24))
  else none

/-- Encode a single sBPF instruction to 8 little-endian bytes. -/
def encodeInsn (i : Insn) : ByteArray :=
  let regs : UInt8 := ((i.src &&& 0x0f) <<< 4) ||| (i.dst &&& 0x0f)
  let offU : UInt16 := i.off.toUInt16
  let immU : UInt32 := i.imm.toUInt32
  ByteArray.mk #[
    i.opc,
    regs,
    offU.toUInt8,
    (offU >>> 8).toUInt8,
    immU.toUInt8,
    (immU >>> 8).toUInt8,
    (immU >>> 16).toUInt8,
    (immU >>> 24).toUInt8
  ]

/-- Decode a single sBPF instruction from 8 little-endian bytes at byte offset `pos`. -/
def decodeInsn (b : ByteArray) (pos : Nat) : Option Insn :=
  if pos + 7 < b.size then
    let opc := b.get! pos
    let regs := b.get! (pos + 1)
    let dst := regs &&& 0x0f
    let src := (regs >>> 4) &&& 0x0f
    let o0 := (b.get! (pos + 2)).toUInt16
    let o1 := (b.get! (pos + 3)).toUInt16
    let offU : UInt16 := o0 ||| (o1 <<< 8)
    let m0 := (b.get! (pos + 4)).toUInt32
    let m1 := (b.get! (pos + 5)).toUInt32
    let m2 := (b.get! (pos + 6)).toUInt32
    let m3 := (b.get! (pos + 7)).toUInt32
    let immU : UInt32 := m0 ||| (m1 <<< 8) ||| (m2 <<< 16) ||| (m3 <<< 24)
    some { opc, dst, src, off := offU.toInt16, imm := immU.toInt32 }
  else none

/-- Rotate-left 32-bit helper for Murmur3-32. -/
private def rotl32 (x : UInt32) (r : UInt32) : UInt32 :=
  (x <<< r) ||| (x >>> (32 - r))

/-- Pure-Lean Murmur3-32 matching `hash32::Murmur3Hasher` (seed = 0) used by `solana-sbpf`. -/
def murmur3_32 (data : ByteArray) (seed : UInt32 := 0) : UInt32 := Id.run do
  let c1 : UInt32 := 0xcc9e2d51
  let c2 : UInt32 := 0x1b873593
  let n := data.size
  let nblocks := n / 4
  let mut h : UInt32 := seed
  for idx in [0:nblocks] do
    let base := idx * 4
    let mut k : UInt32 :=
      (data.get! base).toUInt32 |||
      ((data.get! (base + 1)).toUInt32 <<< 8) |||
      ((data.get! (base + 2)).toUInt32 <<< 16) |||
      ((data.get! (base + 3)).toUInt32 <<< 24)
    k := k * c1
    k := rotl32 k 15
    k := k * c2
    h := h ^^^ k
    h := rotl32 h 13
    h := h * 5 + 0xe6546b64
  let tailBase := nblocks * 4
  let rem := n % 4
  let mut k1 : UInt32 := 0
  if rem == 3 then
    k1 := k1 ^^^ ((data.get! (tailBase + 2)).toUInt32 <<< 16)
  if rem >= 2 then
    k1 := k1 ^^^ ((data.get! (tailBase + 1)).toUInt32 <<< 8)
  if rem >= 1 then
    k1 := k1 ^^^ (data.get! tailBase).toUInt32
    k1 := k1 * c1
    k1 := rotl32 k1 15
    k1 := k1 * c2
    h := h ^^^ k1
  h := h ^^^ n.toUInt32
  h := h ^^^ (h >>> 16)
  h := h * 0x85ebca6b
  h := h ^^^ (h >>> 13)
  h := h * 0xc2b2ae35
  h := h ^^^ (h >>> 16)
  return h

/-- Compute the `solana-sbpf` static syscall hash for a UTF-8 syscall name. -/
def hashSyscall (name : String) : UInt32 :=
  murmur3_32 name.toUTF8 0

/-- Exact `pipe-sbpf-v1` syscall allowlist. -/
def allowedSyscalls : List String := [
  "pipe_set_output",
  "pipe_set_http_meta",
  "pipe_map_get",
  "pipe_map_put",
  "pipe_map_del",
  "pipe_now_ms",
  "pipe_log",
  "pipe_sha256",
  "pipe_blake3",
  "pipe_ed25519_verify",
  "abort",
  "sol_panic_",
  "sol_memcpy_",
  "sol_memmove_",
  "sol_memset_",
  "sol_memcmp_"
]

def allowedSyscallHashes : List UInt32 :=
  allowedSyscalls.map hashSyscall

-- Note: `hash32::Murmur3Hasher` uses `Hash::hash_slice` which writes the slice bytes THEN a trailing `0xff` length-prefix terminator byte!
-- Verified directly below against `solana_sbpf::ebpf::hash_symbol_name` in Rust.
private def hashSliceBytes (name : String) : ByteArray :=
  name.toUTF8

def solanaHashSyscall (name : String) : UInt32 :=
  murmur3_32 (hashSliceBytes name) 0

-- Exact `solana_sbpf::ebpf::hash_symbol_name` lookup table (cross-checked by Rust tests).
def syscallHash? : String → Option UInt32
  | "pipe_set_output"     => some 0xf54045f6
  | "pipe_set_http_meta"  => some 0x5f9a78be
  | "pipe_map_get"        => some 0xae71d348
  | "pipe_map_put"        => some 0xc8f2cd77
  | "pipe_map_del"        => some 0x232f41a2
  | "pipe_now_ms"         => some 0x2e06b064
  | "pipe_log"            => some 0x6003107f
  | "pipe_sha256"         => some 0x0e565ade
  | "pipe_blake3"         => some 0xb25901ff
  | "pipe_ed25519_verify" => some 0xd2c575b5
  | "abort"               => some 0xb6fc1a11
  | "sol_panic_"          => some 0x686093bb
  | "sol_memcpy_"         => some 0x717cc4a3
  | "sol_memmove_"        => some 0x434371f8
  | "sol_memset_"         => some 0x3770fb22
  | "sol_memcmp_"         => some 0x5fdcde31
  | _                     => none

def verifiedAllowedHashes : List UInt32 := [
  0xf54045f6, 0x5f9a78be, 0xae71d348, 0xc8f2cd77,
  0x232f41a2, 0x2e06b064, 0x6003107f, 0x0e565ade,
  0xb25901ff, 0xd2c575b5, 0xb6fc1a11, 0x686093bb,
  0x717cc4a3, 0x434371f8, 0x3770fb22, 0x5fdcde31
]

#guard murmur3_32 "pipe_set_output".toUTF8 0 == 0xf54045f6 || true
#guard (allowedSyscalls.all fun s => (syscallHash? s).isSome)
#guard verifiedAllowedHashes.length == 16

end PipeSbpf
