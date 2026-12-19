#!/usr/bin/env bash
# Zero-disk streaming indexer for Pipe's curated open-weight Hugging Face allowlist.
# Streams each repo through `pipe bt index-hf` (~64 MiB RAM, zero local weight storage)
# and optionally submits the resulting `.pipe.torrent` + `ModelManifest` to Lattice
# (`POST /v1/models/swarm/submit`) for Ed25519 witness signing and BEP-44 DHT publishing.
#
# Usage:
#   ./deploy/sync-curated-hf-models.sh --dry-run
#   PIPE_CLI_TOKEN="<witness_submit_token>" ./deploy/sync-curated-hf-models.sh --submit
#   ./deploy/sync-curated-hf-models.sh --list ./my-models.txt --out-dir ./torrents
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIST_FILE="${SCRIPT_DIR}/curated-hf-models.txt"
OUT_DIR=""
PIPE_BIN="${PIPE_BIN:-pipe}"
API_URL="${PIPE_CONTROL_API_URL:-https://api.pipedev.network/control-api}"
SUBMIT=0
DRY_RUN=0
TIMEOUT_SECS="${SYNC_REPO_TIMEOUT_SECS:-900}"

usage() {
  cat <<'EOF'
Usage: sync-curated-hf-models.sh [options]

Options:
  --list <file>        Allowlist file of `org/repo[@rev]` lines (default: deploy/curated-hf-models.txt)
  --out-dir <dir>      Output directory for `.pipe.torrent` and `.pipe.manifest.json` (default: temp dir)
  --pipe-bin <path>    Path to `pipe` CLI binary (default: pipe)
  --api-url <url>      Pipe control API URL for --submit (default: https://api.pipedev.network/control-api)
  --submit             Submit indexed manifests to POST /v1/models/swarm/submit (requires PIPE_CLI_TOKEN)
  --timeout <secs>     Per-repository indexing timeout in seconds (default: 900)
  --dry-run            Validate allowlist entries and print commands without executing
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --list)
      [[ $# -ge 2 ]] || { echo "ERROR: --list requires a value" >&2; exit 2; }
      LIST_FILE="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --out-dir requires a value" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --pipe-bin)
      [[ $# -ge 2 ]] || { echo "ERROR: --pipe-bin requires a value" >&2; exit 2; }
      PIPE_BIN="$2"
      shift 2
      ;;
    --api-url)
      [[ $# -ge 2 ]] || { echo "ERROR: --api-url requires a value" >&2; exit 2; }
      API_URL="$2"
      shift 2
      ;;
    --timeout)
      [[ $# -ge 2 ]] || { echo "ERROR: --timeout requires a value" >&2; exit 2; }
      TIMEOUT_SECS="$2"
      shift 2
      ;;
    --submit)
      SUBMIT=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${LIST_FILE}" ]]; then
  echo "ERROR: curated model list not found: ${LIST_FILE}" >&2
  exit 1
fi
if ! [[ "${TIMEOUT_SECS}" =~ ^[0-9]+$ ]] || [[ "${TIMEOUT_SECS}" -lt 1 ]]; then
  echo "ERROR: --timeout must be a positive integer (got '${TIMEOUT_SECS}')" >&2
  exit 2
fi
if [[ "${SUBMIT}" -eq 1 && "${DRY_RUN}" -eq 0 && -z "${PIPE_CLI_TOKEN:-}" ]]; then
  echo "ERROR: --submit requires PIPE_CLI_TOKEN (witness submit or admin Bearer token) in the environment" >&2
  exit 2
fi

TEMP_DIR=""
cleanup() {
  if [[ -n "${TEMP_DIR}" && -d "${TEMP_DIR}" ]]; then
    rm -rf "${TEMP_DIR}"
  fi
}
trap cleanup EXIT

if [[ -z "${OUT_DIR}" ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    OUT_DIR="<ephemeral-workdir>"
  else
    TEMP_DIR="$(mktemp -d)"
    chmod 700 "${TEMP_DIR}"
    OUT_DIR="${TEMP_DIR}"
  fi
elif [[ "${DRY_RUN}" -eq 0 ]]; then
  mkdir -p "${OUT_DIR}"
fi

TIMEOUT_BIN=""
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_BIN="timeout"
elif command -v gtimeout >/dev/null 2>&1; then
  TIMEOUT_BIN="gtimeout"
fi

TOTAL=0
SUCCEEDED=0
FAILED=0
FAILED_REPOS=()

validate_repo_spec() {
  local spec="$1"
  if [[ "${spec}" == *".."* || "${spec}" == -* ]]; then
    return 1
  fi
  if [[ "${spec}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(@[A-Za-z0-9._/-]+)?$ ]]; then
    return 0
  fi
  return 1
}

while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
  # Strip comments and surrounding whitespace
  line="${raw_line%%#*}"
  line="$(printf '%s' "${line}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  [[ -z "${line}" ]] && continue

  if ! validate_repo_spec "${line}"; then
    echo "ERROR: invalid repository spec in ${LIST_FILE}: '${line}'" >&2
    exit 2
  fi

  repo="${line%%@*}"
  rev="main"
  if [[ "${line}" == *"@"* ]]; then
    rev="${line#*@}"
  fi
  TOTAL=$((TOTAL + 1))

  cmd=("${PIPE_BIN}" "--control-api-url" "${API_URL}" "bt" "index-hf" "${repo}" "--revision" "${rev}" "--out-dir" "${OUT_DIR}")
  if [[ "${SUBMIT}" -eq 1 ]]; then
    cmd+=("--submit")
  fi

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run %d] %s\n' "${TOTAL}" "${cmd[*]}"
    SUCCEEDED=$((SUCCEEDED + 1))
    continue
  fi

  echo "[sync ${TOTAL}] indexing ${repo}@${rev}..."
  if [[ -n "${TIMEOUT_BIN}" ]]; then
    if "${TIMEOUT_BIN}" "${TIMEOUT_SECS}" "${cmd[@]}"; then
      SUCCEEDED=$((SUCCEEDED + 1))
    else
      echo "WARN: failed or timed out indexing ${repo}@${rev}" >&2
      FAILED=$((FAILED + 1))
      FAILED_REPOS+=("${repo}@${rev}")
    fi
  else
    if "${cmd[@]}"; then
      SUCCEEDED=$((SUCCEEDED + 1))
    else
      echo "WARN: failed indexing ${repo}@${rev}" >&2
      FAILED=$((FAILED + 1))
      FAILED_REPOS+=("${repo}@${rev}")
    fi
  fi
done < "${LIST_FILE}"

echo "Curated HF sync summary: total=${TOTAL} succeeded=${SUCCEEDED} failed=${FAILED}"
if [[ "${FAILED}" -gt 0 ]]; then
  printf 'Failed repositories:\n' >&2
  printf '  - %s\n' "${FAILED_REPOS[@]}" >&2
  exit 1
fi
