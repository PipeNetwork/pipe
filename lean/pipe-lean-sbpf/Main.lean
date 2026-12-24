import PipeSbpf
import PipeSbpf.Audit
import AnonRing
import Lean

open PipeSbpf

/-- Run `lean` directly when `PIPE_LEAN_BIN` is set (for read-only no-network sandboxes),
    otherwise fall back to `lake env lean`. -/
private def invokeLean (file : System.FilePath) : IO IO.Process.Output := do
  match (← IO.getEnv "PIPE_LEAN_BIN") with
  | some leanBin =>
    IO.Process.output {
      cmd := leanBin
      args := #[file.toString]
    }
  | none =>
    IO.Process.output {
      cmd := "lake"
      args := #["env", "lean", file.toString]
    }

/-- Collect axioms of named declarations inside the current compiled `PipeSbpf` environment
    and assert every one is within `{propext, Quot.sound, Classical.choice}`. -/
private def runAuditLib : IO UInt32 := do
  let theorems := [
    `PipeSbpf.Proofs.decode_encode_insn,
    `PipeSbpf.Proofs.compile_syscalls_allowed,
    `PipeSbpf.Proofs.exec_fuel_zero,
    `PipeSbpf.Proofs.exec_halted_stable,
    `PipeSbpf.Proofs.elf_min_size,
    `AnonRing.canonical_encoding_injective,
    `AnonRing.range_check_soundness,
    `AnonRing.no_overflow_multi_asset_conservation,
    `AnonRing.no_double_spend_soundness,
    `AnonRing.no_double_spend_from_merkle_root,
    `AnonRing.poseidon_collision_exists,
    `AnonRing.diversified_owner_unlinkable_distinct,
    `AnonRing.relayer_anti_malleability,
    `AnonRing.dummy_utxo_indistinguishability,
    `AnonRing.circuit_soundness,
    `AnonRing.circuit_completeness,
    `AnonRing.SbpfBridge.verifier_model_iff_spec,
    `AnonRing.SbpfBridge.sunset_rejects_v1_groth16,
    `AnonRing.EpochNullifier.sorted_adjacent_implies_absent,
    `AnonRing.EpochNullifier.epoch_accumulator_prevents_double_spend
  ]
  -- Write a small Lean check script run through `lean` to inspect kernel axioms freshly.
  let lines := theorems.map fun t => s!"#print axioms {t}"
  let src := "import PipeSbpf\nimport AnonRing\n" ++ String.intercalate "\n" lines ++ "\n"
  let tmp := System.FilePath.mk "/tmp/pipe_lean_audit_lib.lean"
  IO.FS.writeFile tmp src
  let out ← invokeLean tmp
  let _ ← (IO.FS.removeFile tmp).toBaseIO
  if out.exitCode != 0 then
    IO.eprintln s!"audit-lib failed:\n{out.stderr}\n{out.stdout}"
    return 1
  let combined := out.stdout ++ "\n" ++ out.stderr
  if (combined.splitOn "sorryAx").length > 1 then
    IO.eprintln s!"audit-lib FAILED: sorryAx detected!\n{combined}"
    return 1
  -- Parse any axiom names listed after "depends on axioms: ["
  for line in combined.splitOn "\n" do
    if (line.splitOn "depends on axioms: [").length > 1 then
      let parts := line.splitOn "depends on axioms: ["
      if let some rhs := parts[1]? then
        let inner := (rhs.splitOn "]")[0]?.getD ""
        for ax in inner.splitOn "," do
          let name := ax.trim
          if !name.isEmpty && !Audit.standardAxioms.contains name then
            IO.eprintln s!"audit-lib FAILED: unauthorized axiom `{name}` in: {line}"
            return 1
  IO.println s!"audit-lib OK: {theorems.length} theorems verified axiom-clean"
  return 0

private def parseCompileArgs (args : List String) : Except String (String × String × String) :=
  let rec go (src out att : Option String) : List String → Except String (String × String × String)
    | [] =>
      match src, out, att with
      | some s, some o, some a => .ok (s, o, a)
      | _, _, _ => .error "usage: pipe-lean-sbpf compile <User.lean> --out <out.so> --attestation <att.json>"
    | "--out" :: o :: rest => go src (some o) att rest
    | "--attestation" :: a :: rest => go src out (some a) rest
    | s :: rest =>
      if src.isNone && !s.startsWith "--" then go (some s) out att rest
      else .error s!"unexpected argument: {s}"
  go none none none args

/-- Generate a temporary driver `.lean` that elaborates the user source, checks every theorem's
    kernel axioms strictly against `standardAxioms`, compiles `userProgram` to SBPFv3 ELF bytes,
    and writes `<out.so>` and `<att.json>`. -/
private def runCompile (srcPath outPath attPath : String) : IO UInt32 := do
  let rawBytes ← IO.FS.readBinFile srcPath
  let sourceSha := Sha256.digestHex rawBytes
  let some src := String.fromUTF8? rawBytes
    | do
      IO.eprintln "error: user Lean source is not valid UTF-8"
      return 1

  -- Step 1: Fail-closed static source pre-check.
  match Audit.checkUserSource src with
  | .error msg =>
    IO.eprintln s!"pre-check failed: {msg}"
    return 1
  | .ok () => pure ()

  -- Discover user-declared theorem names for axiom auditing.
  let mut userTheorems : List String := []
  for line in src.splitOn "\n" do
    let t := line.trim
    if t.startsWith "theorem " then
      let after := (t.drop 8).trim
      let name := (after.splitOn " ")[0]?.getD "" |>.splitOn ":" |>.headD "" |>.splitOn "(" |>.headD "" |>.trim
      if !name.isEmpty then
        userTheorems := userTheorems ++ [name]

  -- Strip leading `import PipeSbpf...` lines because the driver imports `PipeSbpf` directly.
  let strippedLines := (src.splitOn "\n").filter fun line =>
    !line.trim.startsWith "import PipeSbpf"
  let userBody := String.intercalate "\n" strippedLines

  let mut checkLines : List String := ["#print axioms userProgram"]
  for th in userTheorems do
    checkLines := checkLines ++ [s!"#print axioms {th}"]

  let driverSrc :=
    "import PipeSbpf\n" ++
    "open PipeSbpf\n\n" ++
    userBody ++ "\n\n" ++
    String.intercalate "\n" checkLines ++ "\n" ++
    "def __pipe_emit_main : IO Unit := do\n" ++
    "  let _prog : PipeSbpf.PipeProg := userProgram\n" ++
    "  match PipeSbpf.compile _prog with\n" ++
    "  | .error e => throw (IO.userError s!\"compile error: {e}\")\n" ++
    "  | .ok cp =>\n" ++
    "    let elf := PipeSbpf.emitElf cp\n" ++
    s!"    IO.FS.writeBinFile \"{Audit.jsonEscape outPath}\" elf\n" ++
    "    IO.println s!\"PIPE_META|cu={cp.staticCuBound}|insns={cp.insns.length}|bytes={elf.size}|syscalls={String.intercalate \",\" cp.usedSyscalls}\"\n" ++
    "\n#eval __pipe_emit_main\n"

  let tmpDriver := System.FilePath.mk s!"/tmp/pipe_lean_driver_{← IO.monoNanosNow}.lean"
  IO.FS.writeFile tmpDriver driverSrc
  let procOut ← invokeLean tmpDriver
  let _ ← (IO.FS.removeFile tmpDriver).toBaseIO

  if procOut.exitCode != 0 then
    -- Ensure no stale output survives a failed compile.
    let _ ← (IO.FS.removeFile outPath).toBaseIO
    IO.eprintln s!"lean verification/compile failed:\n{procOut.stderr}\n{procOut.stdout}"
    return 1

  let combined := procOut.stdout ++ "\n" ++ procOut.stderr
  if (combined.splitOn "sorryAx").length > 1 then
    let _ ← (IO.FS.removeFile outPath).toBaseIO
    IO.eprintln "proof audit FAILED: sorryAx detected"
    return 1

  let mut observedAxioms : List String := []
  for line in combined.splitOn "\n" do
    if (line.splitOn "depends on axioms: [").length > 1 then
      let parts := line.splitOn "depends on axioms: ["
      if let some rhs := parts[1]? then
        let inner := (rhs.splitOn "]")[0]?.getD ""
        for ax in inner.splitOn "," do
          let name := ax.trim
          if !name.isEmpty then
            if !Audit.standardAxioms.contains name then
              let _ ← (IO.FS.removeFile outPath).toBaseIO
              IO.eprintln s!"proof audit FAILED: unauthorized axiom `{name}`"
              return 1
            if !observedAxioms.contains name then
              observedAxioms := observedAxioms ++ [name]

  -- Parse emitted metadata from stdout.
  let mut cuBound : Nat := 0
  let mut insnCount : Nat := 0
  let mut elfBytesLen : Nat := 0
  let mut syscalls : List String := []
  let mut sawMeta := false
  for line in procOut.stdout.splitOn "\n" do
    let t := line.trim
    if t.startsWith "PIPE_META|" then
      sawMeta := true
      for kv in (t.drop 10).splitOn "|" do
        match kv.splitOn "=" with
        | ["cu", v] => cuBound := v.toNat?.getD 0
        | ["insns", v] => insnCount := v.toNat?.getD 0
        | ["bytes", v] => elfBytesLen := v.toNat?.getD 0
        | ["syscalls", v] =>
          if !v.isEmpty then syscalls := v.splitOn ","
        | _ => pure ()

  if !sawMeta then
    let _ ← (IO.FS.removeFile outPath).toBaseIO
    IO.eprintln s!"error: compiler driver did not emit ELF metadata\n{combined}"
    return 1

  let elfData ← IO.FS.readBinFile outPath
  let elfSha := Sha256.digestHex elfData
  let attJson := Audit.buildAttestationJson
    sourceSha elfSha userTheorems observedAxioms syscalls cuBound insnCount elfBytesLen
  IO.FS.writeFile attPath attJson
  IO.println s!"OK: emitted {outPath} ({elfBytesLen} bytes, sha256={elfSha}, cu_bound={cuBound})"
  return 0

def main (args : List String) : IO UInt32 := do
  match args with
  | ["audit-lib"] => runAuditLib
  | "compile" :: rest =>
    match parseCompileArgs rest with
    | .error e =>
      IO.eprintln e
      return 1
    | .ok (s, o, a) => runCompile s o a
  | _ =>
    IO.eprintln "usage:\n  pipe-lean-sbpf audit-lib\n  pipe-lean-sbpf compile <User.lean> --out <out.so> --attestation <att.json>"
    return 1
