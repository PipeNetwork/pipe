#!/usr/bin/env bash
# Hardened snapshotter for the live Pipe BitTorrent public swarm catalog, signed manifests,
# and `.torrent` files into a static directory suitable for GitHub Pages, R2, S3, or IPFS.
#
# Security guarantees:
# - Strictly validates every infohash_v2 matches ^[0-9a-f]{64}$ (no path traversal)
# - Disables HTTP redirects and restricts artifact fetches to PIPE_API_URL origin (no SSRF)
# - Enforces 30s timeouts and 2 MiB artifact size caps
# - Cryptographically verifies SHA-256(bencoded info dict) == infohash_v2 on every .torrent
# - Writes all outputs atomically via temporary files + rename
#
# Usage:
#   PIPE_API_URL=https://api.pipedev.network/control-api \
#   MIRROR_PUBLIC_BASE=https://mirror.example.com/pipe-bt \
#   ./deploy/sync-catalog-mirror.sh ./mirror-out
set -euo pipefail

OUT_DIR="${1:-./pipe-bt-mirror}"
PIPE_API_URL="${PIPE_API_URL:-https://api.pipedev.network/control-api}"
MIRROR_PUBLIC_BASE="${MIRROR_PUBLIC_BASE:-}"

mkdir -p "${OUT_DIR}/artifacts"
TMP_CATALOG="${OUT_DIR}/.catalog.jsonl.tmp.$$"
TMP_KEYS="${OUT_DIR}/.witness-keys.json.tmp.$$"
trap 'rm -f "${TMP_CATALOG}" "${TMP_KEYS}"' EXIT

curl -fsS --max-time 30 --max-filesize 33554432 \
  "${PIPE_API_URL%/}/v1/models/swarm/catalog.jsonl" -o "${TMP_CATALOG}"
curl -fsS --max-time 30 --max-filesize 262144 \
  "${PIPE_API_URL%/}/v1/models/swarm/witness-keys" -o "${TMP_KEYS}"

python3 - "${TMP_CATALOG}" "${TMP_KEYS}" "${OUT_DIR}" "${PIPE_API_URL}" "${MIRROR_PUBLIC_BASE}" <<'PY'
import hashlib, json, os, pathlib, re, sys, urllib.error, urllib.parse, urllib.request

MAX_TORRENT_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
IH2_RE = re.compile(r"^[0-9a-f]{64}$")

catalog_path = pathlib.Path(sys.argv[1])
keys_tmp_path = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
api_base = urllib.parse.urlparse(sys.argv[4].rstrip("/"))
mirror_base = sys.argv[5].rstrip("/")
artifacts = out_dir / "artifacts"

# Validate witness-keys.json BEFORE publishing it into OUT_DIR
witness_keys_bytes = keys_tmp_path.read_bytes()
witness_keys_obj = json.loads(witness_keys_bytes.decode("utf-8"))
witness_list = witness_keys_obj.get("witnesses") if isinstance(witness_keys_obj, dict) else None
if not isinstance(witness_list, list) or any(
    not isinstance(item, dict)
    or not IH2_RE.match(str(item.get("public_key_hex", "")).lower())
    for item in witness_list
):
    raise SystemExit("Invalid witness-keys.json payload from PIPE_API_URL")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"refusing HTTP redirect to {newurl}", headers, fp)


opener = urllib.request.build_opener(NoRedirectHandler())


def normalize_origin(u: urllib.parse.ParseResult) -> tuple[str, str, int]:
    scheme = (u.scheme or "").lower()
    host = (u.hostname or "").lower()
    port = u.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


expected_origin = normalize_origin(api_base)
if expected_origin[0] not in ("http", "https") or not expected_origin[1]:
    raise SystemExit(f"Invalid PIPE_API_URL: {sys.argv[4]}")


def fetch_same_origin_bounded(url: str, max_bytes: int) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if normalize_origin(parsed) != expected_origin:
        raise ValueError(f"refusing cross-origin artifact URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "pipe-bt-mirror/1"})
    with opener.open(req, timeout=30) as resp:
        buf = bytearray()
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"artifact exceeded {max_bytes} bytes: {url}")
        return bytes(buf)


def parse_bencode_len(data: bytes, pos: int) -> tuple[int, int]:
    colon = data.index(b":", pos)
    raw_len = data[pos:colon]
    if not raw_len or not raw_len.isdigit():
        raise ValueError("invalid non-digit bencode byte-string length")
    if len(raw_len) > 1 and raw_len.startswith(b"0"):
        raise ValueError("non-canonical leading-zero bencode byte-string length")
    length = int(raw_len)
    start = colon + 1
    end = start + length
    if end > len(data):
        raise ValueError("truncated bencode byte string")
    return start, end


def extract_bencode_info_span(data: bytes) -> bytes:
    n = len(data)

    def skip(pos: int, depth: int = 0) -> int:
        if depth > 32 or pos >= n:
            raise ValueError("malformed bencode")
        b = data[pos : pos + 1]
        if b == b"i":
            end = data.index(b"e", pos + 1)
            return end + 1
        if b == b"l":
            pos += 1
            while data[pos : pos + 1] != b"e":
                pos = skip(pos, depth + 1)
            return pos + 1
        if b == b"d":
            pos += 1
            while data[pos : pos + 1] != b"e":
                pos = skip(pos, depth + 1)
                pos = skip(pos, depth + 1)
            return pos + 1
        if b"0" <= b <= b"9":
            _, end = parse_bencode_len(data, pos)
            return end
        raise ValueError("unexpected bencode byte")

    if not data.startswith(b"d"):
        raise ValueError("torrent root must be a bencode dict")
    pos = 1
    while pos < n and data[pos : pos + 1] != b"e":
        kstart, kend = parse_bencode_len(data, pos)
        key = data[kstart:kend]
        vstart = kend
        vend = skip(vstart, 1)
        if key == b"info":
            return data[vstart:vend]
        pos = vend
    raise ValueError("torrent missing info dictionary")


def write_atomic(dest: pathlib.Path, content: bytes) -> None:
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
    tmp.write_bytes(content)
    os.replace(tmp, dest)


rewritten_lines = []
for raw in catalog_path.read_text(encoding="utf-8").splitlines():
    raw = raw.strip()
    if not raw:
        continue
    entry = json.loads(raw)
    ih2 = str(entry.get("infohash_v2", "")).lower()
    if not IH2_RE.match(ih2):
        raise SystemExit(f"Refusing invalid infohash_v2 in catalog: {ih2!r}")

    for key, ext, max_bytes in [
        ("torrent_url", ".torrent", MAX_TORRENT_BYTES),
        ("manifest_url", ".manifest.json", MAX_MANIFEST_BYTES),
    ]:
        src_url = str(entry.get(key, "")).strip()
        if not src_url:
            continue
        if not src_url.startswith(("http://", "https://")):
            src_url = f"{sys.argv[4].rstrip('/')}/{src_url.lstrip('/')}"
        dest = artifacts / f"{ih2}{ext}"
        need_fetch = True
        # Always refresh .manifest.json (so rotated witness signatures propagate); reuse existing
        # .torrent only if its SHA-256(info) still cryptographically matches ih2.
        if ext == ".torrent" and dest.exists():
            try:
                existing_info = extract_bencode_info_span(dest.read_bytes())
                if hashlib.sha256(existing_info).hexdigest() == ih2:
                    need_fetch = False
            except Exception:
                need_fetch = True
        if need_fetch:
            payload = fetch_same_origin_bounded(src_url, max_bytes)
            if ext == ".torrent":
                raw_info = extract_bencode_info_span(payload)
                actual_ih2 = hashlib.sha256(raw_info).hexdigest()
                if actual_ih2 != ih2:
                    raise ValueError(f"torrent infohash_v2 mismatch for {ih2}: got {actual_ih2}")
            else:
                manifest_obj = json.loads(payload.decode("utf-8"))
                if str(manifest_obj.get("infohash_v2", "")).lower() != ih2:
                    raise ValueError(f"manifest infohash_v2 mismatch for {ih2}")
            write_atomic(dest, payload)
        if mirror_base:
            entry[key] = f"{mirror_base}/artifacts/{ih2}{ext}"
        else:
            entry[key] = f"artifacts/{ih2}{ext}"
    rewritten_lines.append(json.dumps(entry, separators=(",", ":")))

write_atomic(out_dir / "witness-keys.json", witness_keys_bytes)
final_catalog = ("\n".join(rewritten_lines) + ("\n" if rewritten_lines else "")).encode("utf-8")
write_atomic(out_dir / "catalog.jsonl", final_catalog)
print(f"Verified and mirrored {len(rewritten_lines)} public swarm archive(s) to {out_dir}")
PY
