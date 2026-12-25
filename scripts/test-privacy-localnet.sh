#!/usr/bin/env bash
# Rehearse a Privacy Ring launch on a throwaway local Solana validator: deploy, set up, hand over
# control, move money through three Edge PoPs, handle an incident, lose every PoP, and recover the
# wallets from their seeds. Takes a few minutes. Nothing leaves this machine.
#
# Needs solana-test-validator, solana, solana-keygen and spl-token (Agave 4.x) in PATH, and the
# program from scripts/build-privacy-program.sh.
#
#   PIPE_BIN, EDGE_BIN, PROGRAM_SO   use these instead of building or the default path
#   ROUNDS=2                         private transfers to send
#   KEEP=1                           keep the working directory
#
# On devnet instead, with the real cluster's rules and load:
#
#   RPC_URL=https://... DEPLOYER=key.json WORK_DIR=DIR scripts/test-privacy-localnet.sh
#
#   RPC_URL    the node to use; no validator is started then. Mainnet is refused
#   DEPLOYER   a key with 1 SOL on devnet. A local validator charges more rent: 2 SOL there
#   WORK_DIR   a new directory for the ring's keys, which is kept
set -euo pipefail

cd "$(dirname "$0")/.."
TARGET=${CARGO_TARGET_DIR:-$PWD/target}
PROGRAM_SO=${PROGRAM_SO:-$TARGET/sbpfv3-solana-solana/release/pipe_privacy_ring_program.so}
ROUNDS=${ROUNDS:-2}
RPC_PORT=${RPC_PORT:-18899}
RPC=${RPC_URL:-http://127.0.0.1:$RPC_PORT}
FUND=10 SETTLE=10
if [ -n "${RPC_URL:-}" ]; then
  : "${DEPLOYER:?a key with SOL on that cluster}" "${WORK_DIR:?a new directory for the keys}"
  FUND=0.05 SETTLE=60 KEEP=1
  # Asked first, and without an answer nothing is sent.
  GENESIS=$(solana --url "$RPC" genesis-hash)
  if [ "$GENESIS" = 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d ]; then
    echo "this is mainnet: follow docs/privacy-ring-runbook.md instead" >&2; exit 1
  fi
fi
[ -f "$PROGRAM_SO" ] || { echo "no $PROGRAM_SO: run scripts/build-privacy-program.sh" >&2; exit 1; }
if [ -z "${PIPE_BIN:-}" ] || [ -z "${EDGE_BIN:-}" ]; then
  cargo build --locked --release -p pipe --bin pipe
  cargo build --locked --release -p pipe-edge --example privacy_edge
  PIPE_BIN=$TARGET/release/pipe
  EDGE_BIN=$TARGET/release/examples/privacy_edge
fi

umask 077
if [ -n "${WORK_DIR:-}" ]; then mkdir "$WORK_DIR"; W=$(cd "$WORK_DIR" && pwd); else W=$(mktemp -d); fi
PIDS=()
cleanup() {
  local status=$?
  [ "$status" = 0 ] || { echo "FAILED. Last edge messages:"; tail -n 5 "$W"/edge*.log || true; }
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ -n "${KEEP:-}" ]; then echo "kept $W"; else rm -rf "$W"; fi
}
trap cleanup EXIT

step() { echo; echo "== $*"; }
# get FIELD < json: a field of the CLI's `result`
get() {
  python3 -I -c '
import json, sys
raw = sys.stdin.read()
try:
    print(json.loads(raw)["result"][sys.argv[1]])
except (ValueError, KeyError, TypeError):
    sys.exit("unexpected answer: " + raw[:2000])' "$1"
}
key() { solana-keygen new --no-bip39-passphrase --silent --force -o "$W/$1.json"; }
pub() { solana-keygen pubkey "$W/$1.json"; }
sol() { solana --url "$RPC" --keypair "$W/deployer.json" "$@"; }
spl() { spl-token --url "$RPC" --fee-payer "$W/deployer.json" "$@"; }
tokens() { spl balance "$MINT" --owner "$1" 2>/dev/null || echo 0; }
pipe() {
  local wallet=$1; shift
  env PIPE_DISABLE_KEYRING=1 PIPE_PRIVACY_DATA_DIR="$W/$wallet" PIPE_PRIVACY_PASSPHRASE=localnet \
    PIPE_PRIVACY_PROGRAM_ID="$PROGRAM_ID" PIPE_PRIVACY_L1_RPC_URL="$RPC" \
    PIPE_CLI_CONFIG="$W/none.json" "$PIPE_BIN" --output json privacy "$@"
}
expect() { [ "$2" = "$3" ] || { echo "$1: expected $3, got $2" >&2; exit 1; }; echo "ok: $1 = $2"; }
refused() { if "$@" >"$W/refused" 2>&1; then echo "should have been refused: $*" >&2; exit 1; fi; }
# until_eq WHAT EXPECTED COMMAND...: poll for up to two minutes
until_eq() {
  local what=$1 want=$2 got=""; shift 2
  for _ in $(seq 60); do
    got=$("$@" 2>"$W/poll.err") || true
    [ "$got" = "$want" ] && { echo "ok: $what = $got"; return; }
    sleep 2
  done
  echo "$what: expected $want, got '$got'" >&2; tail -n 3 "$W/poll.err" >&2; exit 1
}

step "Deploy the program"
if [ -n "${RPC_URL:-}" ]; then cp "$DEPLOYER" "$W/deployer.json"; else key deployer; fi
for k in program multisig guardian relayer1 relayer2 relayer3 recipient; do key $k; done
PROGRAM_ID=$(pub program)
if [ -z "${RPC_URL:-}" ]; then
  solana-test-validator --quiet --reset --bind-address 127.0.0.1 --ledger "$W/ledger" --rpc-port "$RPC_PORT" \
    --faucet-port $((RPC_PORT + 1001)) --mint "$(pub deployer)" >"$W/validator.log" 2>&1 &
  PIDS+=($!)
fi
for _ in $(seq 60); do sol cluster-version >/dev/null 2>&1 && break; sleep 1; done
# Not with --upgradeable-program: that skips the checks a real deployment has to pass.
sol program deploy --use-rpc --program-id "$W/program.json" "$PROGRAM_SO" >/dev/null
for k in multisig guardian relayer1 relayer2 relayer3; do sol transfer --allow-unfunded-recipient "$(pub $k)" "$FUND" >/dev/null; done

step "Create a token"
MINT=$(spl create-token --decimals 0 --mint-authority "$W/deployer.json" --output json \
  | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["commandOutput"]["address"])')
LIMITS=(--max-deposit 1024 --max-total 4096 --guardian "$(pub guardian)")
VAULT=$(pipe admin admin init-vault --mint "$MINT" "${LIMITS[@]}" --dry-run | get vault_pda)
for owner in "$(pub deployer)" "$VAULT" "$(pub relayer1)" "$(pub relayer2)" "$(pub relayer3)" \
  "$(pub recipient)"; do
  spl create-account "$MINT" --owner "$owner" >/dev/null
done
spl mint "$MINT" 10000 --mint-authority "$W/deployer.json" \
  --recipient-owner "$(pub deployer)" >/dev/null
echo "mint $MINT, vault $VAULT"

step "Set up the ring and hand it to the multisig"
AS_DEPLOYER=(--payer-keypair "$W/deployer.json")
AS_MULTISIG=(--payer-keypair "$W/multisig.json")
pipe admin admin init-ring "${AS_DEPLOYER[@]}" >/dev/null
pipe admin admin init-vault --mint "$MINT" "${LIMITS[@]}" "${AS_DEPLOYER[@]}" >/dev/null
pipe admin admin propose-authority --new-authority "$(pub multisig)" "${AS_DEPLOYER[@]}" >/dev/null
pipe admin admin accept-authority "${AS_MULTISIG[@]}" >/dev/null
sol program set-upgrade-authority "$PROGRAM_ID" --new-upgrade-authority "$W/multisig.json" >/dev/null
refused pipe admin admin resume-deposits --mint "$MINT" "${AS_DEPLOYER[@]}"
AUDIT=(admin audit --mint "$MINT" --expect-authority "$(pub multisig)"
  --expect-upgrade-authority "$(pub multisig)")
audited() { pipe admin "${AUDIT[@]}" "$@" | get ok; }
until_eq "audit" True audited

step "Start three Edge PoPs"
PROGRAM_HEX=$(python3 -I - "$PROGRAM_ID" <<'PY'
import sys
n = 0
for c in sys.argv[1]:
    n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
print(n.to_bytes(32, "big").hex())
PY
)
EDGES=() HOPS=() CHECK=()
# start_edge NUMBER
start_edge() {
  local port=$((RPC_PORT + 100 + $1))
  env PIPE_PRIVACY_SOLANA_RPC_URL="$RPC" PIPE_PRIVACY_PROGRAM_ID="$PROGRAM_HEX" \
    PIPE_PRIVACY_NETWORK=devnet PIPE_PRIVACY_OPERATOR_ID="operator-$1" \
    PIPE_PRIVACY_RELAYER_KEYPAIR="$W/relayer$1.json" PIPE_PRIVACY_MIN_RELAYER_FEE="$MINT:1" \
    "$EDGE_BIN" "$port" "$W/edge$1" >>"$W/edge$1.log" 2>&1 &
  EDGES+=($!); PIDS+=($!)
}
for i in 1 2 3; do
  port=$((RPC_PORT + 100 + i))
  start_edge $i
  HOPS+=(--hop-url "http://127.0.0.1:$port"); CHECK+=(--check-edge "http://127.0.0.1:$port")
done
EDGE=http://127.0.0.1:$((RPC_PORT + 101))
until_eq "audit with edges" True audited "${CHECK[@]}"

step "Deposit"
seed() { python3 -I -c 'import secrets; print(secrets.token_hex(32))'; }
ALICE_SEED=$(seed); BOB_SEED=$(seed)
pipe alice restore --from-l1 --seed-hex "$ALICE_SEED" --wait-slots 0 >/dev/null
BOB=$(pipe bob restore --from-l1 --seed-hex "$BOB_SEED" --wait-slots 0 | get shielded_address)
SHIELD=(shield --mint "$MINT" "${AS_DEPLOYER[@]}")
expect "notes published" "$(pipe alice "${SHIELD[@]}" --amount 512 | get notes_published)" True
refused pipe alice "${SHIELD[@]}" --amount 2048
expect "vault balance" "$(tokens "$VAULT")" 512
synced() { pipe "$1" sync --edge-url "$EDGE" >/dev/null && pipe "$1" balance | get total_atoms; }
until_eq "Alice, through an edge" 512 synced alice

SPEND=(--mint "$MINT" --edge-url "$EDGE" "${HOPS[@]}" --hops 3 --allow-local-mix
  --force-immediate-spend --submit)
alice=512 bob=0
refused pipe alice send --to "$BOB" --amount 32 "${SPEND[@]}"
grep -q "relayer fee of at least 1" "$W/refused"
for i in $(seq "$ROUNDS"); do
  step "Private transfer $i: 32 to Bob, 1 to the relayer"
  pipe alice send --to "$BOB" --amount 32 --relayer-fee 1 "${SPEND[@]}" >/dev/null
  alice=$((alice - 33)) bob=$((bob + 32))
  until_eq "Alice" $alice synced alice
  until_eq "Bob" $bob synced bob
done

step "Incident: the guardian stops deposits; withdrawals continue"
pipe admin admin pause-deposits --mint "$MINT" --payer-keypair "$W/guardian.json" >/dev/null
refused pipe alice "${SHIELD[@]}" --amount 8
refused pipe admin admin resume-deposits --mint "$MINT" --payer-keypair "$W/guardian.json"
pipe bob unshield --to "$(pub recipient)" --amount 8 --relayer-fee 1 "${SPEND[@]}" >/dev/null
bob=$((bob - 9))
until_eq "withdrawn" 8 tokens "$(pub recipient)"
until_eq "Bob" $bob synced bob
until_eq "audit" True audited "${CHECK[@]}"

step "One edge crashes and comes back"
kill -9 "${EDGES[0]}"; wait "${EDGES[0]}" 2>/dev/null || true
start_edge 1
until_eq "Alice, through the restarted edge" $alice synced alice
until_eq "audit with edges" True audited "${CHECK[@]}"

step "Every edge is gone: recover both wallets from their seeds"
sleep "$SETTLE" # let the relayer's note publications become final
for p in "${EDGES[@]}"; do kill -9 "$p" 2>/dev/null || true; done
recovered() { rm -rf "$W/$1"; pipe "$1" restore --from-l1 --seed-hex "$2" | get recovered_atoms; }
until_eq "Alice, from the chain" $alice recovered alice2 "$ALICE_SEED"
until_eq "Bob, from the chain" $bob recovered bob2 "$BOB_SEED"
expect "vault balance" "$(tokens "$VAULT")" $((alice + bob))
until_eq "audit" True audited

echo; echo "PASSED"
