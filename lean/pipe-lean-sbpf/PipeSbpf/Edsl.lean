import PipeSbpf.Isa

namespace PipeSbpf

/-- Trigger kind matching `pipe-sbpf-v1` envelope header. -/
inductive TriggerKind where
  | http
  | solanaStream
  deriving Repr, DecidableEq, BEq

def TriggerKind.toNat : TriggerKind → Nat
  | .http => 1
  | .solanaStream => 2

/-- Typed Lean 4 EDSL statements compiling directly to safe `pipe-sbpf-v1` bytecode. -/
inductive Stmt where
  | setOutputText (text : String)
  | setOutputBytes (bytes : List UInt8)
  | setHttpMeta (status : UInt16) (headers : List (String × String))
  | logText (msg : String)
  | mapPutText (key : String) (value : String)
  | mapDelText (key : String)
  | sha256PayloadToOutput
  | blake3PayloadToOutput
  /-- Branch on `input[offset] == byte` (reads from immutable input envelope starting at `r1`). -/
  | ifInputByteEq (offset : Int16) (expected : UInt8) (thenBranch : List Stmt) (elseBranch : List Stmt)
  /-- Branch on `input[offset] != byte`. -/
  | ifInputByteNe (offset : Int16) (expected : UInt8) (thenBranch : List Stmt) (elseBranch : List Stmt)
  /-- Emit constant body and return HTTP 200/status (return code = 0). -/
  | returnCode (code : UInt32)
  /-- Bounded loop executing `body` statically `bound` times (guarantees termination). -/
  | forBounded (bound : Nat) (body : List Stmt)
  deriving Repr

/-- Top-level customer program definition required by `pipe-lean-sbpf compile`. -/
structure PipeProg where
  name    : String
  trigger : TriggerKind
  body    : List Stmt
  deriving Repr

/-- Encode HTTP status + sanitized header list matching `pipe-sbpf::abi::parse_http_meta_output`.
    Pure structural recursion so it reduces cleanly in the Lean kernel. -/
private def encodeHeadersLoop : List (String × String) → ByteArray
  | [] => ByteArray.empty
  | (k, v) :: rest =>
    let kb := k.toUTF8
    let vb := v.toUTF8
    u16ToBytesLE kb.size.toUInt16 ++ u16ToBytesLE vb.size.toUInt16 ++ kb ++ vb ++ encodeHeadersLoop rest

def encodeHttpMetaBytes (status : UInt16) (headers : List (String × String)) : ByteArray :=
  u16ToBytesLE status ++ u16ToBytesLE headers.length.toUInt16 ++ encodeHeadersLoop headers

/-- Convenience verdict constants matching `pipe-sbpf-v1`. -/
def verdictPass : UInt32 := 0
def verdictDrop : UInt32 := 1
def verdictEmit : UInt32 := 2

/-- Static well-formedness predicate: stream return codes are always in `{0, 1, 2}`. -/
def stmtsVerdictSafe : List Stmt → Bool
  | [] => true
  | s :: rest =>
    let ok := match s with
      | .returnCode c => c ≤ 2
      | .ifInputByteEq _ _ t e => stmtsVerdictSafe t && stmtsVerdictSafe e
      | .ifInputByteNe _ _ t e => stmtsVerdictSafe t && stmtsVerdictSafe e
      | .forBounded _ b => stmtsVerdictSafe b
      | _ => true
    ok && stmtsVerdictSafe rest

def progVerdictSafe (p : PipeProg) : Bool :=
  stmtsVerdictSafe p.body

/-- Static check that every `forBounded` loop in a program has bound <= 64. -/
def stmtsLoopBounded : List Stmt → Bool
  | [] => true
  | s :: rest =>
    let ok := match s with
      | .ifInputByteEq _ _ t e => stmtsLoopBounded t && stmtsLoopBounded e
      | .ifInputByteNe _ _ t e => stmtsLoopBounded t && stmtsLoopBounded e
      | .forBounded bound b => decide (bound ≤ 64) && stmtsLoopBounded b
      | _ => true
    ok && stmtsLoopBounded rest

def progLoopBounded (p : PipeProg) : Bool :=
  stmtsLoopBounded p.body

/-- Compute canonical payload start offset for a stream frame with fixed `feed_id` length
    and zero config: `32 (header) + 36 (stream meta) + feedIdLen`. -/
def streamPayloadOffset (feedIdLen : Nat) : Int16 :=
  (32 + 36 + feedIdLen).toUInt16.toInt16

end PipeSbpf
