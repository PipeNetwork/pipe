#!/usr/bin/env bash
set -euo pipefail

# Runs the full live cross-repository Pipe <-> Lattice integration tests using the real compiled
# `pipe` and `lattice-control-plane` binaries (BEP-15 UDP tracker, bt-witness-keygen, 4-hop
# SPKI-pinned PQ TLS 1.3 Edge CDN for Solana RPC + REST + HTTP/2 unary & streaming gRPC, and
# rogue tampered-node cheater detection + telemetry demotion).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIPE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LATTICE_DIR="${LATTICE_DIR:-$(cd "$PIPE_DIR/../lattice" && pwd)}"

echo "[1/3] Building lattice-control-plane binary in $LATTICE_DIR..."
(cd "$LATTICE_DIR" && cargo build -p lattice-control-plane --bin lattice-control-plane)

LATTICE_BIN="$LATTICE_DIR/target/debug/lattice-control-plane"
if [[ ! -x "$LATTICE_BIN" ]]; then
  echo "error: expected compiled binary at $LATTICE_BIN" >&2
  exit 1
fi

echo "[2/3] Running live cross-repo Pipe CLI + UDP tracker + 4-hop Edge CDN E2E suite..."
(cd "$PIPE_DIR" && ulimit -n 4096 2>/dev/null || true; \
  REQUIRE_CROSS_REPO_E2E=1 LATTICE_CONTROL_PLANE_BIN="$LATTICE_BIN" \
  cargo test --test cross_repo_lattice_e2e -- --nocapture)

echo "[3/3] Running live cross-repo HTTP/2 gRPC + rogue-node cheater detection E2E suite..."
(cd "$PIPE_DIR" && ulimit -n 4096 2>/dev/null || true; \
  REQUIRE_CROSS_REPO_E2E=1 LATTICE_CONTROL_PLANE_BIN="$LATTICE_BIN" \
  cargo test -p pipe-edge --test cross_repo_grpc_e2e -- --nocapture)

echo "All live cross-repo Pipe <-> Lattice E2E tests PASSED."
