import PipeSbpf.Isa
import PipeSbpf.Sha256

namespace PipeSbpf.Audit

/-- Forbidden tokens/constructs rejected during source pre-check of user Lean files. -/
def forbiddenSubstrings : List String := [
  "sorry",
  "admit",
  "unsafe ",
  "unsafe\n",
  "implemented_by",
  "@[",
  "axiom ",
  "axiom\n",
  "axiom\t",
  "opaque ",
  "opaque\n",
  "macro",
  "elab",
  "syntax",
  "initialize",
  "run_cmd",
  "set_option",
  "«",
  "sorryAx",
  "lcProof",
  "#eval",
  "#reduce",
  "#print",
  "IO.",
  "System.",
  "Lean.",
  "open IO",
  "open System",
  "open Lean",
  "partial def",
  "extern ",
  "native_decide"
]

private def containsSubstring (haystack needle : String) : Bool :=
  (haystack.splitOn needle).length > 1

private def isAllowedImportLine (line : String) : Bool :=
  let t := line.trim
  if !t.startsWith "import " then true
  else
    let rest := (t.drop 7).trim
    rest == "PipeSbpf" || rest.startsWith "PipeSbpf."

/-- Static pre-check rejecting unsafe Lean escapes, axioms, metaprogramming, and unauthorized imports. -/
def checkUserSource (src : String) : Except String Unit := do
  for tok in forbiddenSubstrings do
    if containsSubstring src tok then
      throw s!"rejected forbidden construct in user Lean source: {tok.trim}"
  for line in src.splitOn "\n" do
    if !isAllowedImportLine line then
      throw s!"rejected disallowed import: {line.trim}"
  -- Must define `def userProgram : PipeProg` or `def userProgram : PipeSbpf.PipeProg`
  if !containsSubstring src "userProgram" then
    throw "user Lean source must define `def userProgram : PipeProg`"
  pure ()

/-- Only these 3 standard Lean 4 kernel axioms are allowed in verified proof attestations. -/
def standardAxioms : List String := [
  "propext",
  "Quot.sound",
  "Classical.choice"
]

def jsonEscape (s : String) : String := Id.run do
  let mut out := ""
  for c in s.data do
    if c == '"' then out := out ++ "\\\""
    else if c == '\\' then out := out ++ "\\\\"
    else if c == '\n' then out := out ++ "\\n"
    else if c == '\r' then out := out ++ "\\r"
    else if c == '\t' then out := out ++ "\\t"
    else out := out.push c
  return out

def jsonStringArray (items : List String) : String :=
  "[" ++ String.intercalate "," (items.map fun s => "\"" ++ jsonEscape s ++ "\"") ++ "]"

/-- Build canonical `pipe.lean-attestation/v1` JSON document. -/
def buildAttestationJson
    (sourceSha256 elfSha256 : String)
    (theorems axioms usedSyscalls : List String)
    (staticCuBound insnCount elfBytes : Nat) : String :=
  "{" ++ String.intercalate "," [
    "\"schema\":\"pipe.lean-attestation/v1\"",
    "\"lean_toolchain\":\"leanprover/lean4:v4.20.0\"",
    "\"compiler_version\":\"0.1.0\"",
    s!"\"source_sha256\":\"{jsonEscape sourceSha256}\"",
    s!"\"elf_sha256\":\"{jsonEscape elfSha256}\"",
    s!"\"theorems\":{jsonStringArray theorems}",
    s!"\"axioms\":{jsonStringArray axioms}",
    s!"\"syscalls\":{jsonStringArray usedSyscalls}",
    s!"\"static_cu_bound\":{staticCuBound}",
    s!"\"insn_count\":{insnCount}",
    s!"\"elf_bytes\":{elfBytes}",
    "\"verified\":true"
  ] ++ "}"

end PipeSbpf.Audit
