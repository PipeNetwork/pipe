#!/usr/bin/env bash
# Build the Privacy Ring program for Solana with a pinned toolchain.
#
# Prints the SHA-256 of the binary and the hash `solana program deploy` leaves on chain
# (trailing zeros removed), so anybody can compare a deployed program with this source.
#
#   scripts/build-privacy-program.sh            build
#   PRIVACY_TOOLS_DIR=/path scripts/build-...   reuse an unpacked platform-tools v1.59
set -euo pipefail

TOOLS_VERSION=v1.59
TOOLS_SHA256=638ec41a63206a612885bfa8622c75f175f02a39d18f37e765b77b19f3bd7e0a
# SBPF v3: mainnet refuses to deploy anything older (SIMD-0500).
TARGET=sbpfv3-solana-solana

cd "$(dirname "$0")/.."
ROOT=$PWD
TOOLS=${PRIVACY_TOOLS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/pipe-privacy/platform-tools-$TOOLS_VERSION}

if [ ! -x "$TOOLS/rust/bin/rustc" ]; then
  if [ "$(uname -sm)" != "Linux x86_64" ]; then
    echo "The pinned toolchain is for Linux x86_64. Build there (or in a container)." >&2
    exit 1
  fi
  mkdir -p "$(dirname "$TOOLS")"
  partial=$(mktemp -d "$TOOLS.XXXXXX")
  trap 'rm -rf "$partial"' EXIT
  curl --fail --location --proto '=https' --retry 3 -o "$partial/tools.tar.bz2" \
    "https://github.com/anza-xyz/platform-tools/releases/download/$TOOLS_VERSION/platform-tools-linux-x86_64.tar.bz2"
  echo "$TOOLS_SHA256  $partial/tools.tar.bz2" | sha256sum --check --quiet
  mkdir "$partial/tools"
  tar -xjf "$partial/tools.tar.bz2" -C "$partial/tools"
  mv "$partial/tools" "$TOOLS"
fi

TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}
# Paths end up in panic messages, and with them in the binary.
FLAGS="--remap-path-prefix=$ROOT=/pipe --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
FLAGS="$FLAGS --remap-path-prefix=$TOOLS=/tools"
env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
  RUSTC="$TOOLS/rust/bin/rustc" CARGO_INCREMENTAL=0 \
  CARGO_TARGET_SBPFV3_SOLANA_SOLANA_RUSTFLAGS="$FLAGS" \
  "$TOOLS/rust/bin/cargo" build --locked --release --target "$TARGET" \
  -p pipe-privacy-ring-program --no-default-features ${CARGO_BUILD_ARGS:-}

SO="$TARGET_DIR/$TARGET/release/pipe_privacy_ring_program.so"
python3 -I - "$SO" <<'PY'
import hashlib, sys
data = open(sys.argv[1], "rb").read()
version = int.from_bytes(data[48:52], "little")  # e_flags
if version != 3:
    sys.exit(f"this is SBPF v{version}; mainnet accepts only v3 in deployments")
print(f"{sys.argv[1]}  ({len(data)} bytes)")
print("sha256        ", hashlib.sha256(data).hexdigest())
print("on-chain hash ", hashlib.sha256(data.rstrip(b"\0")).hexdigest())
PY
