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

echo "=== ALL LEAN CHECKS & CANARIES PASSED ==="
