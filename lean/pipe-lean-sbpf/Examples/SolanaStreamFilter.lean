import PipeSbpf

open PipeSbpf

/-- Verified Solana stream filter for 4-byte feed_id `"feed"` (payload starts at offset 72).
    - payload[0] == 'd' (0x64) => DROP (1)
    - payload[0] == 'e' (0x65) => EMIT "lean-emit" (2) + store marker in ephemeral map
    - otherwise                => PASS (0) with original origin_sig untouched -/
def userProgram : PipeProg := {
  name := "solana-stream-filter-verified"
  trigger := .solanaStream
  body := [
    .ifInputByteEq (streamPayloadOffset 4) 0x64
      [
        .logText "dropped frame",
        .returnCode verdictDrop
      ]
      [
        .ifInputByteEq (streamPayloadOffset 4) 0x65
          [
            .setOutputText "lean-emit",
            .mapPutText "last_event" "emit",
            .logText "emitted frame",
            .returnCode verdictEmit
          ]
          [
            .returnCode verdictPass
          ]
      ]
  ]
}

theorem userProgram_trigger_stream : userProgram.trigger = .solanaStream := by rfl

theorem userProgram_verdicts_safe : progVerdictSafe userProgram = true := by
  simp [progVerdictSafe, stmtsVerdictSafe, userProgram, verdictDrop, verdictEmit, verdictPass]

theorem userProgram_loops_bounded : progLoopBounded userProgram = true := by
  simp [progLoopBounded, stmtsLoopBounded, userProgram]

theorem userProgram_safe_all : Proofs.programVerifiedSafe userProgram :=
  ⟨userProgram_verdicts_safe, userProgram_loops_bounded⟩
