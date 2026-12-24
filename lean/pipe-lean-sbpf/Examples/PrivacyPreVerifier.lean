import PipeSbpf

open PipeSbpf

def userProgram : PipeProg := {
  name := "anon-ring-edge-preverifier"
  trigger := .solanaStream
  body := [
    .ifInputByteEq (streamPayloadOffset 4) 0x50 [
      .ifInputByteEq (streamPayloadOffset 4 + 1) 0x52 [
        .ifInputByteEq (streamPayloadOffset 4 + 2) 0x56 [
          .ifInputByteEq (streamPayloadOffset 4 + 3) 0x31 [
            .logText "privacy-envelope-v1-pass",
            .returnCode verdictPass
          ] [
            .ifInputByteEq (streamPayloadOffset 4 + 3) 0x32 [
              .logText "privacy-envelope-v2-pq-pass",
              .returnCode verdictPass
            ] [
              .logText "privacy-envelope-bad-version",
              .returnCode verdictDrop
            ]
          ]
        ] [
          .logText "privacy-envelope-bad-magic-2",
          .returnCode verdictDrop
        ]
      ] [
        .logText "privacy-envelope-bad-magic-1",
        .returnCode verdictDrop
      ]
    ] [
      .logText "privacy-envelope-bad-magic-0",
      .returnCode verdictDrop
    ]
  ]
}

theorem userProgram_verdicts_safe : progVerdictSafe userProgram = true := by
  simp [progVerdictSafe, stmtsVerdictSafe, userProgram, verdictPass, verdictDrop]

theorem userProgram_loops_bounded : progLoopBounded userProgram = true := by
  simp [progLoopBounded, stmtsLoopBounded, userProgram]

theorem userProgram_safe_all : Proofs.programVerifiedSafe userProgram :=
  ⟨userProgram_verdicts_safe, userProgram_loops_bounded⟩
