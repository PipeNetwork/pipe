import Lake
open Lake DSL

package «pipe-lean-sbpf» where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib PipeSbpf where
  roots := #[`PipeSbpf]

@[default_target]
lean_lib AnonRing where
  roots := #[`AnonRing]

lean_exe «pipe-lean-sbpf» where
  root := `Main
  supportInterpreter := true
