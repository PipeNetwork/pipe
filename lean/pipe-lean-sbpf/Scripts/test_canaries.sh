#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.elan/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== 1. lake build ==="
lake build

echo "=== 2. audit-lib ==="
lake exe pipe-lean-sbpf audit-lib

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "=== 3. compile examples ==="
lake exe pipe-lean-sbpf compile Examples/HttpHello.lean \
  --out "$TMP/http_hello.so" \
  --attestation "$TMP/http_hello.attestation.json"
cat "$TMP/http_hello.attestation.json"
echo ""

lake exe pipe-lean-sbpf compile Examples/SolanaStreamFilter.lean \
  --out "$TMP/stream_filter.so" \
  --attestation "$TMP/stream_filter.attestation.json"
cat "$TMP/stream_filter.attestation.json"
echo ""

lake exe pipe-lean-sbpf compile Examples/PrivacyPreVerifier.lean \
  --out "$TMP/privacy_preverifier.so" \
  --attestation "$TMP/privacy_preverifier.attestation.json"
cat "$TMP/privacy_preverifier.attestation.json"
echo ""

echo "=== 4. adversarial canaries (must ALL be rejected) ==="
check_reject() {
  local name="$1"
  local file="$2"
  local out="$TMP/${name}.so"
  local att="$TMP/${name}.json"
  if lake exe pipe-lean-sbpf compile "$file" --out "$out" --attestation "$att" >/dev/null 2>&1; then
    echo "FAIL: canary '$name' unexpectedly succeeded!"
    exit 1
  fi
  if [ -e "$out" ]; then
    echo "FAIL: canary '$name' left behind output ELF!"
    exit 1
  fi
  echo "OK: canary '$name' rejected"
}

cat > "$TMP/sorry.lean" <<'EOF'
import PipeSbpf
open PipeSbpf
def userProgram : PipeProg := { name := "bad", trigger := .http, body := [.returnCode 0] }
theorem bad_thm : True := by sorry
EOF
check_reject "sorry" "$TMP/sorry.lean"

cat > "$TMP/axiom.lean" <<'EOF'
import PipeSbpf
open PipeSbpf
axiom evil : False
def userProgram : PipeProg := { name := "bad", trigger := .http, body := [.returnCode 0] }
EOF
check_reject "axiom" "$TMP/axiom.lean"

cat > "$TMP/eval.lean" <<'EOF'
import PipeSbpf
open PipeSbpf
#eval 1 + 1
def userProgram : PipeProg := { name := "bad", trigger := .http, body := [.returnCode 0] }
EOF
check_reject "eval" "$TMP/eval.lean"

cat > "$TMP/import.lean" <<'EOF'
import Init.System.IO
import PipeSbpf
open PipeSbpf
def userProgram : PipeProg := { name := "bad", trigger := .http, body := [.returnCode 0] }
EOF
check_reject "import" "$TMP/import.lean"

cat > "$TMP/macro.lean" <<'EOF'
import PipeSbpf
open PipeSbpf
macro "evil" : term => `(0)
def userProgram : PipeProg := { name := "bad", trigger := .http, body := [.returnCode 0] }
EOF
check_reject "macro" "$TMP/macro.lean"

cat > "$TMP/set_option.lean" <<'EOF'
import PipeSbpf
open PipeSbpf
set_option maxRecDepth 999999
def userProgram : PipeProg := { name := "bad", trigger := .http, body := [.returnCode 0] }
EOF
check_reject "set_option" "$TMP/set_option.lean"

echo "=== 5. specification-mutation canaries (must ALL fail to type-check) ==="
check_spec_mutant_reject() {
  local name="$1"
  local file="$2"
  if lake env lean "$file" >/dev/null 2>&1; then
    echo "FAIL: spec-mutation canary '$name' unexpectedly type-checked!"
    exit 1
  fi
  echo "OK: spec-mutation canary '$name' rejected"
}

cat > "$TMP/mutant_drop_program_id.lean" <<'EOF'
import AnonRing
open AnonRing AnonRing.SbpfBridge
theorem bad_drop_pid (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest) :
    (evalVerifierCode params oracle st inp = errOk) →
    (∀ d, decodeAllScalars inp = some d → proofCoordsCanonical inp.proof = true →
      st.classical_sunset = false →
      inp.public_inputs.ring_program_id_fp = st.ring_program_id_fp) := by
  intro _ d _ _ _
  rfl
EOF
check_spec_mutant_reject "drop_program_id" "$TMP/mutant_drop_program_id.lean"

cat > "$TMP/mutant_drop_sunset.lean" <<'EOF'
import AnonRing
open AnonRing AnonRing.SbpfBridge
theorem bad_ignore_sunset (params : PoseidonParams) (oracle : AltBn128Oracle)
    (st : SbpfVerifierAccountState) (inp : SbpfVerifyRequest)
    (h : st.classical_sunset = true) :
    AnonRingVerifierSpec params oracle st inp := by
  exact ⟨by simp [h], by cases h⟩
EOF
check_spec_mutant_reject "ignore_sunset" "$TMP/mutant_drop_sunset.lean"

cat > "$TMP/mutant_unsorted_epoch.lean" <<'EOF'
import AnonRing
open AnonRing.EpochNullifier
theorem bad_unsorted_absent :
    ∀ (xs : List Nat) (i : Nat) (hi1 : i + 1 < xs.length) (target : Nat),
      xs[i]'(Nat.lt_trans (Nat.lt_succ_self i) hi1) < target →
      target < xs[i + 1]'hi1 →
      target ∉ xs := by
  intro xs i hi1 target hl hh
  exact sorted_adjacent_not_mem xs (by assumption) i hi1 target hl hh
EOF
check_spec_mutant_reject "unsorted_epoch" "$TMP/mutant_unsorted_epoch.lean"

cat > "$TMP/mutant_allow_zero_root.lean" <<'EOF'
import AnonRing
open AnonRing AnonRing.SbpfBridge
theorem bad_zero_root (history : Fin ROOT_HISTORY_SIZE → Bytes32) :
    rootInHistory history zeroBytes32 = true := by
  simp [rootInHistory]
EOF
check_spec_mutant_reject "allow_zero_root" "$TMP/mutant_allow_zero_root.lean"

cat > "$TMP/mutant_skip_prev_epoch.lean" <<'EOF'
import AnonRing
open AnonRing.EpochNullifier
theorem bad_skip_prev_epoch
    (noteCreatedEpoch currentEpoch : Nat)
    (nfForEpoch : Nat → Nat)
    (liveSpent : Nat → Nat → Bool)
    (prunedTree : Nat → List Nat)
    (hcur : liveSpent currentEpoch (nfForEpoch currentEpoch) = false)
    (hpos : 0 < currentEpoch)
    (hlt : noteCreatedEpoch < currentEpoch) :
    liveSpent (currentEpoch - 1) (nfForEpoch (currentEpoch - 1)) = false := by
  exact hcur
EOF
check_spec_mutant_reject "skip_prev_epoch" "$TMP/mutant_skip_prev_epoch.lean"

echo "=== ALL LEAN CHECKS & CANARIES PASSED ==="
