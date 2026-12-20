import PipeSbpf

open PipeSbpf

/-- Verified HTTP responder returning 200 OK JSON `{"ok":true,"runtime":"pipe-lean-sbpf"}`. -/
def userProgram : PipeProg := {
  name := "http-hello-verified"
  trigger := .http
  body := [
    .setHttpMeta 200 [("content-type", "application/json"), ("x-verified-by", "lean4")],
    .setOutputText "{\"ok\":true,\"runtime\":\"pipe-lean-sbpf\"}",
    .logText "http-hello served",
    .returnCode 0
  ]
}

theorem userProgram_trigger_http : userProgram.trigger = .http := by rfl

theorem userProgram_verdict_safe : progVerdictSafe userProgram = true := by
  simp [progVerdictSafe, stmtsVerdictSafe, userProgram]

theorem userProgram_loops_bounded : progLoopBounded userProgram = true := by
  simp [progLoopBounded, stmtsLoopBounded, userProgram]

theorem userProgram_safe_all : Proofs.programVerifiedSafe userProgram :=
  ⟨userProgram_verdict_safe, userProgram_loops_bounded⟩
