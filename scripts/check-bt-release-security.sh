#!/usr/bin/env bash
# Pre-release security gate for Pipe BitTorrent & Paid WebSeed.
# Verifies zero placeholder witness keys, valid optional static pins (or zero-ceremony HTTPS
# PQ-TLS JWKS auto-sync), post-quantum supply-chain invariants, formatting, clippy, and OpenAPI.
#
# Usage:
#   ./scripts/check-bt-release-security.sh
#   ./scripts/check-bt-release-security.sh --allow-placeholder-dev  # accepted for backwards compatibility
#   ./scripts/check-bt-release-security.sh --require-pins
#       Fail unless this build carries a compiled-in root of trust: strict pins
#       (PINNED_PIPE_WITNESS_KEYS) or trust anchors (PINNED_PIPE_WITNESS_ANCHOR_KEYS, or the
#       build-time PIPE_BT_BUILD_WITNESS_ANCHOR_KEYS / PIPE_BT_BUILD_PQ_WITNESS_ANCHOR_SHA256
#       environment). Without one, a fresh node trusts whoever answers its first key request.
set -euo pipefail

REQUIRE_PINS=0
for arg in "$@"; do
  case "${arg}" in
    --allow-placeholder-dev) ;;
    --require-pins) REQUIRE_PINS=1 ;;
    *)
      echo "ERROR: unrecognized argument '${arg}'" >&2
      echo "Usage: $0 [--allow-placeholder-dev] [--require-pins]" >&2
      exit 2
      ;;
  esac
done
export REQUIRE_PINS

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

echo "[1/6] Checking Pipe BitTorrent witness trust model (zero-ceremony JWKS / optional static pins)..."
python3 - crates/pipe-bittorrent/src/manifest.rs crates/pipe-bittorrent/src/catalog.rs <<'PY'
import re, sys

manifest_src = open(sys.argv[1], "r", encoding="utf-8").read()
catalog_src = open(sys.argv[2], "r", encoding="utf-8").read()

if "PLACEHOLDER_WITNESS_KEY_HEX" in manifest_src:
    sys.exit(
        "ERROR: PLACEHOLDER_WITNESS_KEY_HEX must not exist in manifest.rs.\n"
        "Pipe uses zero-ceremony HTTPS PQ-TLS JWKS auto-sync by default (PINNED_PIPE_WITNESS_KEYS = &[]), "
        "or optional explicit production pins."
    )

m_pin = re.search(r'PINNED_PIPE_WITNESS_KEYS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];', manifest_src, re.S)
if not m_pin:
    sys.exit("ERROR: could not parse PINNED_PIPE_WITNESS_KEYS in manifest.rs")
m_pq = re.search(r'PINNED_PIPE_PQ_WITNESS_SHA256\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];', manifest_src, re.S)
if not m_pq:
    sys.exit("ERROR: could not parse PINNED_PIPE_PQ_WITNESS_SHA256 in manifest.rs")

raw_ed = re.findall(r'"([^"]+)"', m_pin.group(1))
raw_pq = re.findall(r'"([^"]+)"', m_pq.group(1))

hex64 = re.compile(r'^[0-9a-fA-F]{64}$')
for k in raw_ed:
    if not hex64.match(k):
        sys.exit(f"ERROR: invalid non-64-hex entry '{k}' in PINNED_PIPE_WITNESS_KEYS")
for k in raw_pq:
    if not hex64.match(k):
        sys.exit(f"ERROR: invalid non-64-hex entry '{k}' in PINNED_PIPE_PQ_WITNESS_SHA256")

if raw_ed and not raw_pq:
    sys.exit(
        "ERROR: PINNED_PIPE_WITNESS_KEYS is statically populated without matching "
        "PINNED_PIPE_PQ_WITNESS_SHA256 ML-DSA-65 fingerprints.\n"
        "Pin both Ed25519 keys and ML-DSA-65 fingerprints with "
        "'python3 scripts/setup-bt-swarm.py pin --keys <ed25519,...> --pq-keys <mldsa65_sha256,...>'."
    )

if not raw_ed:
    if "struct TrustedWitnessKeySet" not in manifest_src or "fn resolve_trusted_witness_keys" not in catalog_src:
        sys.exit("ERROR: zero-ceremony HTTPS PQ-TLS JWKS sync helpers missing from manifest.rs / catalog.rs")

# Trust anchors: compiled-in constants plus the build-time environment.
import os

def anchor_list(const_name, env_name):
    m = re.search(const_name + r'\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];', manifest_src, re.S)
    if not m:
        sys.exit(f"ERROR: could not parse {const_name} in manifest.rs")
    keys = re.findall(r'"([^"]+)"', m.group(1))
    keys += [k.strip() for k in os.environ.get(env_name, "").split(",") if k.strip()]
    for k in keys:
        if not hex64.match(k):
            sys.exit(f"ERROR: invalid non-64-hex entry '{k}' in {const_name} / {env_name}")
    return keys

anchor_ed = anchor_list("PINNED_PIPE_WITNESS_ANCHOR_KEYS", "PIPE_BT_BUILD_WITNESS_ANCHOR_KEYS")
anchor_pq = anchor_list("PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256", "PIPE_BT_BUILD_PQ_WITNESS_ANCHOR_SHA256")
if anchor_pq and not anchor_ed:
    sys.exit("ERROR: ML-DSA-65 witness anchors are set without any Ed25519 witness anchor")
if anchor_ed and not anchor_pq:
    sys.exit(
        "ERROR: Ed25519 witness anchors are set without matching ML-DSA-65 fingerprints; "
        "an Ed25519-only anchor lets a broken Ed25519 key rotate the whole key set."
    )
if "fn check_transition" not in manifest_src or "WitnessKeysetEndorsement" not in manifest_src:
    sys.exit("ERROR: endorsed witness key rotation (check_transition) missing from manifest.rs")
if os.environ.get("REQUIRE_PINS") == "1" and not raw_ed and not anchor_ed:
    sys.exit(
        "ERROR: --require-pins: this build has no compiled-in root of trust.\n"
        "Set PIPE_BT_BUILD_WITNESS_ANCHOR_KEYS and PIPE_BT_BUILD_PQ_WITNESS_ANCHOR_SHA256 for the "
        "release build (or populate PINNED_PIPE_WITNESS_ANCHOR_KEYS / PINNED_PIPE_WITNESS_KEYS)."
    )
if not raw_ed and not anchor_ed:
    print("  note: no compiled-in root of trust; fresh nodes trust the first key response (TOFU).")
PY

echo "[2/6] Checking post-quantum cryptography supply-chain invariants..."
# Check every native target Pipe ships on (matches deny.toml [graph].targets; excludes
# wasm32-unknown-unknown where quinn-proto has an unconditional wasm32 ring dependency).
NATIVE_TARGETS=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  x86_64-unknown-linux-musl
  x86_64-apple-darwin
  aarch64-apple-darwin
  x86_64-pc-windows-msvc
  aarch64-pc-windows-msvc
)
for target in "${NATIVE_TARGETS[@]}"; do
  RING_TREE_OUT=""
  RING_TREE_RC=0
  RING_TREE_OUT="$(cargo tree --locked --workspace --target "${target}" -i ring 2>&1)" || RING_TREE_RC=$?
  if [ "${RING_TREE_RC}" -ne 0 ] && ! printf '%s\n' "${RING_TREE_OUT}" | grep -q 'did not match any packages'; then
    echo "ERROR: 'cargo tree --locked --workspace --target ${target} -i ring' failed unexpectedly:" >&2
    printf '%s\n' "${RING_TREE_OUT}" >&2
    exit 1
  fi
  if printf '%s\n' "${RING_TREE_OUT}" | grep -q '^ring '; then
    echo "ERROR: classical 'ring' crate is active for target ${target}; all TLS/PQ crypto must use aws-lc-rs via pipe-pq." >&2
    exit 1
  fi
done
if grep -nE '^name = "(cbc|secret-service|dbus-secret-service|openssl|openssl-sys)"' Cargo.lock; then
  echo "ERROR: legacy DH-1024/AES-128-CBC/OpenSSL keyring crate re-entered Cargo.lock." >&2
  exit 1
fi
if ! grep -q 'X25519MLKEM768' crates/pipe-pq/src/tls.rs; then
  echo "ERROR: pipe-pq TLS provider missing X25519MLKEM768 post-quantum hybrid KEX." >&2
  exit 1
fi
if sed '/^#\[cfg(test)\]/,$d' crates/pipe-pq/src/tls.rs | grep -q 'cipher_suite::.*AES_128'; then
  echo "ERROR: pipe-pq TLS provider enables a 128-bit AES cipher suite." >&2
  exit 1
fi

echo "[3/6] Checking deploy scripts for unsafe patterns..."
if grep -rn "urlretrieve" deploy/; then
  echo "ERROR: deploy/ contains unsafe urllib.request.urlretrieve (follows redirects / lacks size & hash bounds)." >&2
  exit 1
fi
if grep -rn "/tmp/pipe-bt-seeder" deploy/; then
  echo "ERROR: deploy/ writes logs into world-writable /tmp/." >&2
  exit 1
fi

echo "[4/6] Checking formatting..."
cargo fmt --all --check

echo "[5/6] Checking clippy (-D warnings)..."
cargo clippy --locked --workspace --all-targets -- -D warnings

echo "[6/6] Checking OpenAPI CLI coverage..."
python3 scripts/cli-coverage.py --check

echo "All Pipe BitTorrent & Post-Quantum release security checks passed."
