#!/usr/bin/env python3
"""Optional witness key setup, zero-downtime rotation, manifest pinning, and live doctor
for the Pipe BitTorrent public model swarm (pipe-bt-v1).

By default, Pipe runs in zero-ceremony mode: Lattice reuses its existing
`LATTICE_CONTROL_PLANE_SIGNING_KEY_FILE` and Pipe CLI / Pipe Edge / Edge Gateway
automatically sync and cache live Ed25519 + ML-DSA-65 keys over PQ TLS 1.3 from
`GET /v1/models/swarm/witness-keys` (`PINNED_PIPE_WITNESS_KEYS = &[]`).

Zero external Python dependencies (pure stdlib + RFC 8032 Ed25519 pubkey derivation).
Private keys are created with 0600 permissions inside a 0700 directory outside git and are
NEVER printed to stdout or committed to the repository.

Subcommands:
  init    Optionally generate dedicated primary + standby Ed25519 witness keys, submit token,
          bt-swarm.env, optional systemd LoadCredential drop-in, and optionally pin manifest.rs.
  rotate  Zero-downtime rotation: archive old primary, promote standby -> primary, mint new
          standby, preserve overlap extra pubkeys, and optionally re-pin manifest.rs.
  pin     Optionally pin 64-hex Ed25519 + ML-DSA-65 witness keys into manifest.rs (from --keys
          or live --from-url, or --clear to return to zero-ceremony JWKS mode).
  doctor  Check local manifest mode (JWKS auto-sync or static pins) + live /v1/models/swarm/*.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# ---------------------------------------------------------------------------
# Pure-stdlib RFC 8032 Ed25519 public key derivation (cross-verified against ed25519-dalek)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
ML_DSA_65_PUBKEY_HEX_LEN = 1952 * 2
ML_DSA_65_SIG_HEX_LEN = 3309 * 2
WITNESS_KEYSET_MAX_FUTURE_SECS = 24 * 60 * 60


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B_EXT = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID_EXT = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(e: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _ID_EXT
    cur = pt
    while e > 0:
        if e & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        e >>= 1
    return acc


def ed25519_pubkey_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    scalar = int.from_bytes(h[:32], "little")
    x, y, z, _ = _scalar_mul(scalar, _B_EXT)
    zi = pow(z, _P - 2, _P)
    ax = (x * zi) % _P
    ay = (y * zi) % _P
    out = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        out[31] |= 0x80
    return bytes(out)


def _point_decompress(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = (b[31] >> 7) & 1
    if y >= _P:
        return None
    # Verify point lies on Twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2 (mod p)
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    if v == 0:
        return None
    xx = (u * pow(v, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
        if (x * x - xx) % _P != 0:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    a_pt = _point_decompress(pubkey)
    r_pt = _point_decompress(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    # Reject small-order public keys and R points (matching ed25519-dalek verify_strict).
    if _point_equal(_scalar_mul(8, a_pt), _ID_EXT) or _point_equal(_scalar_mul(8, r_pt), _ID_EXT):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + pubkey + message).digest(), "little") % _L
    lhs = _scalar_mul(s, _B_EXT)
    rhs = _point_add(r_pt, _scalar_mul(k, a_pt))
    return _point_equal(lhs, rhs)


def is_valid_ed25519_pubkey_hex(raw: str) -> bool:
    s = raw.strip().lower()
    if not HEX64_RE.match(s):
        return False
    return _point_decompress(bytes.fromhex(s)) is not None


# ---------------------------------------------------------------------------
# Secure filesystem helpers
# ---------------------------------------------------------------------------
def ensure_not_inside_git(path: Path) -> None:
    resolved = path.expanduser().resolve()
    for cur in (resolved, *resolved.parents):
        if (cur / ".git").exists():
            raise SystemExit(
                f"ERROR: refusing to store private witness keys inside git repository '{cur}'. "
                "Choose a private directory outside git (e.g. /etc/lattice-control-api or ~/.pipe/bt-witness-secrets)."
            )


def ensure_no_symlink_components(path: Path) -> None:
    """Reject symlinks at `path` or any user-controlled parent component without dereferencing."""
    abs_path = Path(os.path.abspath(str(path.expanduser())))
    if abs_path.is_symlink():
        raise SystemExit(f"ERROR: refusing symlink path '{abs_path}'")
    cur = abs_path.parent
    while cur != cur.parent:
        # Stop at top-level OS directories (e.g. /var, /tmp, /etc are symlinks to /private/* on macOS).
        if cur.parent == Path(cur.anchor):
            break
        if cur.is_symlink():
            raise SystemExit(f"ERROR: refusing symlink path '{cur}'")
        cur = cur.parent


def ensure_private_dir(path: Path) -> Path:
    raw = Path(os.path.abspath(str(path.expanduser())))
    ensure_no_symlink_components(raw)
    ensure_not_inside_git(raw)
    if raw.exists() or raw.is_symlink():
        if raw.is_symlink() or not raw.is_dir():
            raise SystemExit(f"ERROR: refusing symlink or non-directory secrets path '{raw}'")
    else:
        raw.mkdir(parents=True, mode=0o700)
    os.chmod(raw, 0o700)
    return raw


def write_atomic(dest: Path, content: bytes, mode: int) -> None:
    dest = Path(os.path.abspath(str(dest.expanduser())))
    ensure_no_symlink_components(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def read_seed_hex(path: Path) -> bytes:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"ERROR: refusing non-regular key file '{path}'")
    raw = path.read_text(encoding="utf-8").strip()
    if not HEX64_RE.match(raw.lower()):
        raise SystemExit(f"ERROR: key file '{path}' must contain a 64-hex Ed25519 seed")
    return bytes.fromhex(raw)


def parse_existing_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    raw = Path(os.path.abspath(str(path.expanduser())))
    if raw.is_symlink() or not raw.exists():
        return out
    for line in raw.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip().strip('"')
    return out


# ---------------------------------------------------------------------------
# Manifest pinning & verification helpers
# ---------------------------------------------------------------------------
def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def read_manifest_keys(manifest_path: Path) -> tuple[str, list[str], bool]:
    src = manifest_path.read_text(encoding="utf-8")
    m_ph = re.search(r'PLACEHOLDER_WITNESS_KEY_HEX\s*:\s*&str\s*=\s*"([0-9a-fA-F]{64})"', src)
    placeholder = m_ph.group(1).lower() if m_ph else ""
    m_pin = re.search(r"PINNED_PIPE_WITNESS_KEYS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", src, re.S)
    if not m_pin:
        raise SystemExit(f"ERROR: could not find PINNED_PIPE_WITNESS_KEYS in '{manifest_path}'")
    block = m_pin.group(1)
    uses_placeholder = "PLACEHOLDER_WITNESS_KEY_HEX" in block or (
        bool(placeholder) and placeholder in block.lower()
    )
    keys = [k.lower() for k in re.findall(r'"([0-9a-fA-F]{64})"', block)]
    if "PLACEHOLDER_WITNESS_KEY_HEX" in block and placeholder and placeholder not in keys:
        keys.append(placeholder)
    return placeholder, keys, uses_placeholder


def read_manifest_pq_keys(manifest_path: Path) -> list[str]:
    src = manifest_path.read_text(encoding="utf-8")
    m_pin = re.search(
        r"PINNED_PIPE_PQ_WITNESS_SHA256\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", src, re.S
    )
    if not m_pin:
        return []
    return [k.lower() for k in re.findall(r'"([0-9a-fA-F]{64})"', m_pin.group(1))]


def read_manifest_anchor_keys(manifest_path: Path) -> list[str]:
    src = manifest_path.read_text(encoding="utf-8")
    m_pin = re.search(
        r"PINNED_PIPE_WITNESS_ANCHOR_KEYS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", src, re.S
    )
    if not m_pin:
        return []
    return [k.lower() for k in re.findall(r'"([0-9a-fA-F]{64})"', m_pin.group(1))]


def read_manifest_anchor_pq_keys(manifest_path: Path) -> list[str]:
    src = manifest_path.read_text(encoding="utf-8")
    m_pin = re.search(
        r"PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", src, re.S
    )
    if not m_pin:
        return []
    return [k.lower() for k in re.findall(r'"([0-9a-fA-F]{64})"', m_pin.group(1))]


def _replace_manifest_const_list(src: str, manifest_path: Path, const_name: str, items: list[str]) -> str:
    pattern = re.compile(
        rf"(pub const {re.escape(const_name)}:\s*&\[&str\]\s*=\s*&\[)(.*?)(\];)",
        re.S,
    )
    if not pattern.search(src):
        raise SystemExit(f"ERROR: could not locate {const_name} in '{manifest_path}'")
    inner = ("\n" + "".join(f'    "{item}",\n' for item in items)) if items else ""
    return pattern.sub(lambda m: m.group(1) + inner + m.group(3), src, count=1)


def _write_manifest_const_lists(manifest_path: Path, updates: dict[str, list[str]]) -> None:
    src = manifest_path.read_text(encoding="utf-8")
    updated = src
    for const_name, items in updates.items():
        updated = _replace_manifest_const_list(updated, manifest_path, const_name, items)
    write_atomic(manifest_path, updated.encode("utf-8"), 0o644)


def _write_manifest_const_list(manifest_path: Path, const_name: str, items: list[str]) -> None:
    _write_manifest_const_lists(manifest_path, {const_name: items})


def _normalize_pq_keys(pq_hashes: list[str]) -> list[str]:
    normalized: list[str] = []
    for raw in pq_hashes:
        h = raw.strip().lower()
        if not h:
            continue
        if not HEX64_RE.match(h):
            raise SystemExit(
                f"ERROR: '{raw}' is not a valid 64-hex ML-DSA-65 public-key SHA-256 fingerprint"
            )
        if h not in normalized:
            normalized.append(h)
    if not normalized:
        raise SystemExit(
            "ERROR: at least one 64-hex ML-DSA-65 public-key SHA-256 fingerprint is required"
        )
    return normalized


def _normalize_ed25519_keys(manifest_path: Path, pubkeys: list[str]) -> list[str]:
    placeholder, _, _ = read_manifest_keys(manifest_path)
    normalized: list[str] = []
    for raw in pubkeys:
        k = raw.strip().lower()
        if not k:
            continue
        if not is_valid_ed25519_pubkey_hex(k):
            raise SystemExit(f"ERROR: '{raw}' is not a valid 64-hex Ed25519 public key")
        if placeholder and k == placeholder:
            raise SystemExit("ERROR: refusing to pin PLACEHOLDER_WITNESS_KEY_HEX")
        if k not in normalized:
            normalized.append(k)
    if not normalized:
        raise SystemExit("ERROR: at least one production 64-hex Ed25519 public key is required")
    return normalized


def pin_pq_keys_in_manifest(
    manifest_path: Path, pq_hashes: list[str], *, const_name: str = "PINNED_PIPE_PQ_WITNESS_SHA256"
) -> list[str]:
    normalized = _normalize_pq_keys(pq_hashes)
    _write_manifest_const_list(manifest_path, const_name, normalized)
    return normalized


def pin_keys_in_manifest(
    manifest_path: Path, pubkeys: list[str], *, const_name: str = "PINNED_PIPE_WITNESS_KEYS"
) -> list[str]:
    normalized = _normalize_ed25519_keys(manifest_path, pubkeys)
    _write_manifest_const_list(manifest_path, const_name, normalized)
    return normalized


def extract_live_pq_keys(wk: dict[str, object]) -> list[str]:
    """Collect ML-DSA-65 fingerprints from `witnesses[]` and merge any unpaired
    `keyset.pq_pubkey_sha256` entries published during PQ-only rotations (matching
    `pipe_bittorrent::catalog::CatalogClient::fetch_witness_keys`)."""
    out: list[str] = []
    seen: set[str] = set()
    live_witnesses = wk.get("witnesses", [])
    if isinstance(live_witnesses, list):
        for w in live_witnesses:
            if isinstance(w, dict) and w.get("pq_pubkey_sha256"):
                fp = str(w["pq_pubkey_sha256"]).strip().lower()
                if fp and fp not in seen:
                    seen.add(fp)
                    out.append(fp)
    keyset = wk.get("keyset")
    if isinstance(keyset, dict):
        ks_pq = keyset.get("pq_pubkey_sha256")
        if isinstance(ks_pq, list):
            for entry in ks_pq[:32]:
                if isinstance(entry, str):
                    fp = entry.strip().lower()
                    if HEX64_RE.match(fp) and fp not in seen:
                        seen.add(fp)
                        out.append(fp)
    return out


def verify_witness_keyset_endorsement(
    keyset: object,
    live_keys: list[str],
    live_pq_keys: list[str],
    anchor_keys: list[str],
    anchor_pq_keys: list[str],
) -> tuple[bool, str]:
    """Validate that `keyset` endorses the exact live Ed25519 + ML-DSA-65 witness set and
    carries a valid Ed25519 signature (plus matching ML-DSA-65 anchor metadata when PQ anchors
    are configured) from a pinned anchor key."""
    if not isinstance(keyset, dict):
        return False, "response carries no 'keyset' endorsement object"
    raw_ed = keyset.get("ed25519_pubkeys")
    raw_pq = keyset.get("pq_pubkey_sha256")
    if not isinstance(raw_ed, list) or not isinstance(raw_pq, list):
        return False, "'keyset' is missing ed25519_pubkeys or pq_pubkey_sha256 lists"
    if len(raw_ed) > 32 or len(raw_pq) > 32:
        return False, "'keyset' exceeds maximum key count"
    ks_ed: list[str] = []
    for k in raw_ed:
        if not isinstance(k, str):
            return False, "'keyset.ed25519_pubkeys' contains non-string entry"
        norm = k.strip().lower()
        if not HEX64_RE.match(norm):
            return False, "'keyset.ed25519_pubkeys' contains invalid hex entry"
        ks_ed.append(norm)
    ks_ed = sorted(set(ks_ed))
    ks_pq: list[str] = []
    for k in raw_pq:
        if not isinstance(k, str):
            return False, "'keyset.pq_pubkey_sha256' contains non-string entry"
        norm = k.strip().lower()
        if not HEX64_RE.match(norm):
            return False, "'keyset.pq_pubkey_sha256' contains invalid hex entry"
        ks_pq.append(norm)
    ks_pq = sorted(set(ks_pq))
    if ks_ed != sorted(set(live_keys)) or ks_pq != sorted(set(live_pq_keys)):
        return (
            False,
            "'keyset' ed25519_pubkeys/pq_pubkey_sha256 do not exactly match live witnesses",
        )
    sigs = keyset.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        return False, "'keyset.signatures' is empty"

    anchor_ed_set = {k.strip().lower() for k in anchor_keys}
    anchor_pq_set = {k.strip().lower() for k in anchor_pq_keys}
    now = int(time.time())
    for sig in sigs[:8]:
        if not isinstance(sig, dict):
            continue
        pk_hex = str(sig.get("public_key_hex", "")).strip().lower()
        if pk_hex not in anchor_ed_set or not HEX64_RE.match(pk_hex):
            continue
        issued_at = sig.get("issued_at")
        if isinstance(issued_at, bool) or not isinstance(issued_at, int):
            continue
        if issued_at <= 0 or issued_at > now + WITNESS_KEYSET_MAX_FUTURE_SECS:
            continue
        sig_hex = str(sig.get("signature_hex", "")).strip().lower()
        if not HEX128_RE.match(sig_hex):
            continue
        msg = (
            f"pipe-witness-keyset-v1\n{issued_at}\n"
            f"{','.join(ks_ed)}\n{','.join(ks_pq)}"
        ).encode("utf-8")
        if not ed25519_verify(bytes.fromhex(pk_hex), msg, bytes.fromhex(sig_hex)):
            continue
        if anchor_pq_set:
            pq_sig = sig.get("pq_signature")
            if not isinstance(pq_sig, dict) or pq_sig.get("algorithm") != "ML-DSA-65":
                continue
            pq_pk_hex = str(pq_sig.get("pubkey_hex", "")).strip().lower()
            pq_sig_hex = str(pq_sig.get("signature_hex", "")).strip().lower()
            if (
                len(pq_pk_hex) != ML_DSA_65_PUBKEY_HEX_LEN
                or len(pq_sig_hex) != ML_DSA_65_SIG_HEX_LEN
            ):
                continue
            try:
                pq_pk_bytes = bytes.fromhex(pq_pk_hex)
                bytes.fromhex(pq_sig_hex)
            except ValueError:
                continue
            pq_fp = hashlib.sha256(pq_pk_bytes).hexdigest()
            if pq_fp not in anchor_pq_set:
                continue
        return True, ""
    return (
        False,
        "'keyset.signatures' contains no valid Ed25519+ML-DSA-65 endorsement from a pinned anchor key",
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"refusing redirect to {newurl}", headers, fp)


def fetch_json_strict(url: str, *, allow_http_loopback: bool = False) -> dict:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme != "https" and not (allow_http_loopback and parsed.scheme == "http" and is_loopback):
        raise SystemExit(f"ERROR: refusing non-HTTPS URL '{url}' (pass --allow-http-loopback for localhost tests)")
    opener = urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": "pipe-bt-setup/1"})
    with opener.open(req, timeout=15) as resp:
        raw = resp.read(2 * 1024 * 1024)
        return json.loads(raw.decode("utf-8"))


def run_strict_release_gate(root: Path, *, require_pins: bool = False) -> None:
    subprocess.run(["cargo", "fmt", "--all"], cwd=str(root), check=True)
    cmd = ["bash", "scripts/check-bt-release-security.sh"]
    if require_pins:
        cmd.append("--require-pins")
    subprocess.run(cmd, cwd=str(root), check=True)


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------
def write_server_files(
    *,
    secrets_dir: Path,
    primary_path: Path,
    primary_pub: str,
    standby_pub: str,
    extra_pubkeys: list[str],
    submit_token: str,
    witness_id: str,
    env_out: Path,
    systemd_dropin: Path | None,
    trusted_proxy_cidrs: str | None,
    trusted_proxy_hops: int,
    tracker_udp_bind: str | None,
    egress_wallet: str | None,
) -> None:
    use_systemd_cred = systemd_dropin is not None
    lines = [
        "# Managed by `scripts/setup-bt-swarm.py` (0600)",
        f"LATTICE_MODELS_WITNESS_ID={witness_id}",
    ]
    if not use_systemd_cred:
        lines.append(f"LATTICE_MODELS_WITNESS_KEY_FILE={primary_path}")
    lines += [
        f"LATTICE_MODELS_WITNESS_EXTRA_PUBKEYS={','.join(extra_pubkeys)}",
        f"LATTICE_MODELS_WITNESS_SUBMIT_TOKEN={submit_token}",
        "LATTICE_MODELS_CHALLENGE_SEEDERS=1",
        "LATTICE_MODELS_REQUIRE_VERIFIED_SEEDERS=1",
        "LATTICE_MODELS_DHT_PUBLISH=1",
    ]
    if tracker_udp_bind:
        lines.append(f"LATTICE_MODELS_TRACKER_UDP_BIND={tracker_udp_bind}")
    if trusted_proxy_cidrs:
        lines.append("LATTICE_TRUST_PROXY_HEADERS=1")
        lines.append(f"LATTICE_TRUSTED_PROXY_CIDRS={trusted_proxy_cidrs.strip()}")
        lines.append(f"LATTICE_TRUSTED_PROXY_HOPS={max(1, min(8, trusted_proxy_hops))}")
    if egress_wallet:
        ew = egress_wallet.strip().lower()
        if not HEX64_RE.match(ew):
            raise SystemExit("ERROR: --egress-wallet must be a 64-char hex wallet")
        lines.append(f"LATTICE_MODELS_SWARM_EGRESS_WALLET={ew}")

    write_atomic(env_out, ("\n".join(lines) + "\n").encode("utf-8"), 0o600)

    if systemd_dropin is not None:
        dropin = (
            "# Managed by `scripts/setup-bt-swarm.py`\n"
            "[Service]\n"
            f"EnvironmentFile={env_out}\n"
            f"LoadCredential=bt-witness-primary-key:{primary_path}\n"
            "Environment=LATTICE_MODELS_WITNESS_KEY_FILE=%d/bt-witness-primary-key\n"
        )
        write_atomic(systemd_dropin, dropin.encode("utf-8"), 0o644)


def cmd_init_or_rotate(args: argparse.Namespace, *, rotate: bool) -> int:
    secrets_dir = ensure_private_dir(Path(args.secrets_dir))
    primary_path = secrets_dir / "bt-witness-primary.key"
    standby_path = secrets_dir / "bt-witness-standby.key"
    submit_token_path = secrets_dir / "bt-witness-submit.token"
    env_out = Path(os.path.abspath(str(Path(args.env_out).expanduser()))) if args.env_out else (secrets_dir / "bt-swarm.env")
    systemd_dropin = Path(os.path.abspath(str(Path(args.systemd_dropin).expanduser()))) if args.systemd_dropin else None
    ensure_no_symlink_components(env_out)
    if systemd_dropin is not None:
        ensure_no_symlink_components(systemd_dropin)

    prev_env = parse_existing_env(env_out)

    created_primary = False
    created_standby = False
    rotated_from: str | None = None

    if rotate:
        if not primary_path.exists() or not standby_path.exists():
            raise SystemExit(
                f"ERROR: rotate requires existing {primary_path.name} and {standby_path.name} in '{secrets_dir}'"
            )
        # Validate BOTH existing keys before displacing primary_path so a malformed or symlinked
        # standby.key can never destroy primary.key mid-rotation.
        old_seed = read_seed_hex(primary_path)
        _ = read_seed_hex(standby_path)
        rotated_from = ed25519_pubkey_from_seed(old_seed).hex()
        retired_path = secrets_dir / f"bt-witness-retired-{int(time.time())}-{secrets.token_hex(4)}.key"
        os.replace(primary_path, retired_path)
        os.chmod(retired_path, 0o600)
        os.replace(standby_path, primary_path)
        os.chmod(primary_path, 0o600)
        write_atomic(standby_path, (secrets.token_hex(32) + "\n").encode("utf-8"), 0o600)
        created_standby = True
    else:
        if not primary_path.exists():
            write_atomic(primary_path, (secrets.token_hex(32) + "\n").encode("utf-8"), 0o600)
            created_primary = True
        if not standby_path.exists():
            write_atomic(standby_path, (secrets.token_hex(32) + "\n").encode("utf-8"), 0o600)
            created_standby = True

    primary_pub = ed25519_pubkey_from_seed(read_seed_hex(primary_path)).hex()
    standby_pub = ed25519_pubkey_from_seed(read_seed_hex(standby_path)).hex()

    if submit_token_path.exists():
        st = os.lstat(submit_token_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"ERROR: refusing non-regular submit token '{submit_token_path}'")
        submit_token = submit_token_path.read_text(encoding="utf-8").strip()
    else:
        submit_token = secrets.token_hex(48)
        write_atomic(submit_token_path, (submit_token + "\n").encode("utf-8"), 0o600)

    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
    witness_id = args.witness_id or f"pipe-witness-{today}-{primary_pub[:8]}"

    extra_pubkeys = [standby_pub]
    if rotated_from and rotated_from != primary_pub and rotated_from not in extra_pubkeys:
        extra_pubkeys.append(rotated_from)

    trusted_proxy_cidrs = args.trusted_proxy_cidrs or prev_env.get("LATTICE_TRUSTED_PROXY_CIDRS")
    trusted_proxy_hops = args.trusted_proxy_hops if args.trusted_proxy_hops is not None else int(
        prev_env.get("LATTICE_TRUSTED_PROXY_HOPS", "1")
    )
    tracker_udp_bind: str | None
    if args.tracker_udp_bind is not None:
        tracker_udp_bind = None if args.tracker_udp_bind.strip().lower() in ("", "off") else args.tracker_udp_bind.strip()
    else:
        tracker_udp_bind = prev_env.get("LATTICE_MODELS_TRACKER_UDP_BIND", "0.0.0.0:6969")
    egress_wallet = args.egress_wallet or prev_env.get("LATTICE_MODELS_SWARM_EGRESS_WALLET")

    write_server_files(
        secrets_dir=secrets_dir,
        primary_path=primary_path,
        primary_pub=primary_pub,
        standby_pub=standby_pub,
        extra_pubkeys=extra_pubkeys,
        submit_token=submit_token,
        witness_id=witness_id,
        env_out=env_out,
        systemd_dropin=systemd_dropin,
        trusted_proxy_cidrs=trusted_proxy_cidrs,
        trusted_proxy_hops=trusted_proxy_hops,
        tracker_udp_bind=tracker_udp_bind,
        egress_wallet=egress_wallet,
    )

    pinned_keys = [primary_pub, standby_pub]
    if rotated_from and rotated_from not in pinned_keys:
        # During rotation overlap, keep retired key trusted in clients until archives are re-signed.
        pinned_keys.append(rotated_from)

    manifest_pinned = False
    pinned_pq_keys: list[str] = []
    if args.pin_manifest:
        manifest_path = Path(os.path.abspath(str(Path(args.manifest).expanduser())))
        ensure_no_symlink_components(manifest_path)
        raw_pq_keys = (
            re.split(r"[\s,;]+", args.pq_keys.strip())
            if getattr(args, "pq_keys", None)
            else []
        )
        raw_pq_keys = [k for k in raw_pq_keys if k]
        existing_pq = read_manifest_pq_keys(manifest_path)
        if not raw_pq_keys and (existing_pq or args.verify):
            raise SystemExit(
                "ERROR: --pin-manifest requires --pq-keys when PINNED_PIPE_PQ_WITNESS_SHA256 is "
                "already populated or --verify is set; otherwise run `pin --from-url` after restarting "
                "the control plane to pin both Ed25519 keys and matching ML-DSA-65 fingerprints"
            )
        updates: dict[str, list[str]] = {
            "PINNED_PIPE_WITNESS_KEYS": _normalize_ed25519_keys(manifest_path, pinned_keys)
        }
        if raw_pq_keys:
            pinned_pq_keys = _normalize_pq_keys(raw_pq_keys)
            updates["PINNED_PIPE_PQ_WITNESS_SHA256"] = pinned_pq_keys
        _write_manifest_const_lists(manifest_path, updates)
        manifest_pinned = True
        if args.verify:
            run_strict_release_gate(repo_root(), require_pins=True)

    print(json.dumps({
        "ok": True,
        "action": "rotate" if rotate else "init",
        "secrets_dir": str(secrets_dir),
        "env_file": str(env_out),
        "systemd_dropin": str(systemd_dropin) if systemd_dropin else None,
        "witness_id": witness_id,
        "created_primary": created_primary,
        "created_standby": created_standby,
        "rotated_from_pubkey": rotated_from,
        "primary_pubkey_hex": primary_pub,
        "standby_pubkey_hex": standby_pub,
        "extra_pubkeys": extra_pubkeys,
        "pinned_keys": pinned_keys,
        "pinned_pq_keys": pinned_pq_keys,
        "manifest_pinned": manifest_pinned,
    }, indent=2))
    return 0


def clear_manifest_pins(manifest_path: Path, *, anchors: bool = False) -> None:
    ed_const = "PINNED_PIPE_WITNESS_ANCHOR_KEYS" if anchors else "PINNED_PIPE_WITNESS_KEYS"
    pq_const = "PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256" if anchors else "PINNED_PIPE_PQ_WITNESS_SHA256"
    _write_manifest_const_lists(manifest_path, {ed_const: [], pq_const: []})


def cmd_pin(args: argparse.Namespace) -> int:
    manifest_path = Path(os.path.abspath(str(Path(args.manifest).expanduser())))
    ensure_no_symlink_components(manifest_path)
    anchors_mode = bool(getattr(args, "anchors", False))
    ed_const = "PINNED_PIPE_WITNESS_ANCHOR_KEYS" if anchors_mode else "PINNED_PIPE_WITNESS_KEYS"
    pq_const = "PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256" if anchors_mode else "PINNED_PIPE_PQ_WITNESS_SHA256"
    if getattr(args, "clear", False):
        clear_manifest_pins(manifest_path, anchors=anchors_mode)
        verified = False
        if args.verify:
            run_strict_release_gate(repo_root())
            verified = True
        print(json.dumps({
            "ok": True,
            "mode": "jwks_auto_sync",
            "target": "anchors" if anchors_mode else "strict_pins",
            "manifest": str(manifest_path),
            "pinned_keys": [],
            "pinned_pq_keys": [],
            "release_gate_passed": verified,
        }, indent=2))
        return 0
    raw_keys: list[str] = []
    raw_pq_keys: list[str] = []
    if args.keys:
        raw_keys.extend(re.split(r"[\s,;]+", args.keys.strip()))
    if getattr(args, "pq_keys", None):
        raw_pq_keys.extend(re.split(r"[\s,;]+", args.pq_keys.strip()))
    if args.from_url:
        base = args.from_url.rstrip("/")
        url = base if base.endswith("/witness-keys") else f"{base}/v1/models/swarm/witness-keys"
        data = fetch_json_strict(url, allow_http_loopback=args.allow_http_loopback)
        witnesses = data.get("witnesses")
        if not isinstance(witnesses, list) or not witnesses:
            raise SystemExit(f"ERROR: '{url}' returned no witnesses")
        for w in witnesses:
            if isinstance(w, dict) and w.get("public_key_hex"):
                raw_keys.append(str(w["public_key_hex"]))
        raw_pq_keys.extend(extract_live_pq_keys(data))

    existing_pq = (
        read_manifest_anchor_pq_keys(manifest_path)
        if anchors_mode
        else read_manifest_pq_keys(manifest_path)
    )
    if not raw_pq_keys and (anchors_mode or existing_pq or args.verify):
        raise SystemExit(
            f"ERROR: pinning {ed_const} requires matching ML-DSA-65 fingerprints (--pq-keys or --from-url) "
            f"whenever --anchors, --verify, or existing {pq_const} entries are present"
        )
    pinned = _normalize_ed25519_keys(manifest_path, raw_keys)
    updates: dict[str, list[str]] = {ed_const: pinned}
    pinned_pq: list[str] = []
    if raw_pq_keys:
        pinned_pq = _normalize_pq_keys(raw_pq_keys)
        updates[pq_const] = pinned_pq
    _write_manifest_const_lists(manifest_path, updates)
    verified = False
    if args.verify:
        run_strict_release_gate(repo_root(), require_pins=True)
        verified = True

    print(json.dumps({
        "ok": True,
        "mode": "anchored_jwks" if anchors_mode else "static_pin",
        "target": "anchors" if anchors_mode else "strict_pins",
        "manifest": str(manifest_path),
        "pinned_keys": pinned,
        "pinned_pq_keys": pinned_pq,
        "release_gate_passed": verified,
    }, indent=2))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).expanduser().resolve()
    _, pinned_keys, uses_placeholder = read_manifest_keys(manifest_path)
    pinned_pq_keys = read_manifest_pq_keys(manifest_path)
    anchor_keys = read_manifest_anchor_keys(manifest_path)
    anchor_pq_keys = read_manifest_anchor_pq_keys(manifest_path)
    static_pin_mode = bool(pinned_keys)
    anchored_mode = (not static_pin_mode) and bool(anchor_keys)
    base = args.api_url.rstrip("/")
    checks: dict[str, object] = {
        "manifest_path": str(manifest_path),
        "mode": "static_pin" if static_pin_mode else ("anchored_jwks" if anchored_mode else "jwks_auto_sync"),
        "pinned_keys": pinned_keys,
        "pinned_pq_keys": pinned_pq_keys,
        "anchor_keys": anchor_keys,
        "anchor_pq_keys": anchor_pq_keys,
        "uses_placeholder_key": uses_placeholder,
    }
    errors: list[str] = []
    if uses_placeholder:
        errors.append("PINNED_PIPE_WITNESS_KEYS still contains PLACEHOLDER_WITNESS_KEY_HEX")
    if static_pin_mode and getattr(args, "require_pq", False) and not pinned_pq_keys:
        errors.append(
            "PINNED_PIPE_PQ_WITNESS_SHA256 is empty in static_pin mode "
            "(run: python3 scripts/setup-bt-swarm.py pin --keys ... --pq-keys ...)"
        )
    if anchored_mode and not anchor_pq_keys:
        errors.append(
            "PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256 is empty in anchored_jwks mode "
            "(run: python3 scripts/setup-bt-swarm.py pin --anchors --from-url ...)"
        )
    if anchored_mode and not all(HEX64_RE.match(k) for k in anchor_pq_keys):
        errors.append("PINNED_PIPE_PQ_WITNESS_ANCHOR_SHA256 contains an invalid non-64-hex entry")

    try:
        wk = fetch_json_strict(
            f"{base}/v1/models/swarm/witness-keys",
            allow_http_loopback=args.allow_http_loopback,
        )
        live_witnesses = wk.get("witnesses", [])
        live_keys = [
            str(w.get("public_key_hex", "")).lower()
            for w in live_witnesses
            if isinstance(w, dict)
        ]
        live_pq_keys = extract_live_pq_keys(wk)
        checks["live_witness_keys"] = live_keys
        checks["live_pq_witness_keys"] = live_pq_keys
        if not live_keys or not all(is_valid_ed25519_pubkey_hex(k) for k in live_keys):
            errors.append("Live /v1/models/swarm/witness-keys returned invalid or empty keys")
        elif static_pin_mode and live_keys[0] not in pinned_keys:
            errors.append(
                f"Live primary witness key {live_keys[0]} is NOT pinned in manifest.rs "
                f"(run: python3 scripts/setup-bt-swarm.py pin --from-url {base})"
            )
        if live_pq_keys:
            if not all(HEX64_RE.match(k) for k in live_pq_keys):
                errors.append("Live /v1/models/swarm/witness-keys returned invalid pq_pubkey_sha256")
            elif (pinned_pq_keys or (static_pin_mode and getattr(args, "require_pq", False))) and live_pq_keys[0] not in pinned_pq_keys:
                errors.append(
                    f"Live primary ML-DSA-65 witness fingerprint {live_pq_keys[0]} is NOT pinned in "
                    f"PINNED_PIPE_PQ_WITNESS_SHA256 (run: python3 scripts/setup-bt-swarm.py pin --from-url {base})"
                )
        elif getattr(args, "require_pq", False) or pinned_pq_keys or anchor_pq_keys:
            errors.append("Live /v1/models/swarm/witness-keys does not advertise ML-DSA-65 pq_pubkey_sha256")

        if anchored_mode and live_keys and all(is_valid_ed25519_pubkey_hex(k) for k in live_keys):
            exact_anchor_match = (
                set(live_keys) == set(anchor_keys)
                and set(live_pq_keys) == set(anchor_pq_keys)
            )
            if not exact_anchor_match:
                ok_endorse, endorse_err = verify_witness_keyset_endorsement(
                    wk.get("keyset"),
                    live_keys,
                    live_pq_keys,
                    anchor_keys,
                    anchor_pq_keys,
                )
                checks["keyset_endorsement_verified"] = ok_endorse
                if not ok_endorse:
                    errors.append(
                        f"Live /v1/models/swarm/witness-keys differs from pinned anchors and {endorse_err}"
                    )
    except Exception as exc:
        errors.append(f"Failed fetching /v1/models/swarm/witness-keys: {exc}")

    try:
        pricing = fetch_json_strict(
            f"{base}/v1/models/swarm/pricing",
            allow_http_loopback=args.allow_http_loopback,
        )
        checks["x402_enabled"] = pricing.get("x402_enabled")
        checks["lovepipe_enabled"] = pricing.get("lovepipe_enabled")
    except Exception as exc:
        errors.append(f"Failed fetching /v1/models/swarm/pricing: {exc}")

    try:
        stats = fetch_json_strict(
            f"{base}/v1/models/swarm/stats",
            allow_http_loopback=args.allow_http_loopback,
        )
        checks["swarm_available"] = stats.get("available")
        checks["total_archives"] = stats.get("total_archives")
        checks["active_nodes"] = stats.get("active_nodes")
        checks["endangered_archives"] = stats.get("endangered_archives")
        if stats.get("available") is not True:
            errors.append("Live /v1/models/swarm/stats reports available != true (run migrate-models)")
    except Exception as exc:
        errors.append(f"Failed fetching /v1/models/swarm/stats: {exc}")

    ok = len(errors) == 0
    print(json.dumps({"ok": ok, "checks": checks, "errors": errors}, indent=2))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    default_manifest = str(repo_root() / "crates" / "pipe-bittorrent" / "src" / "manifest.rs")
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("init", "rotate"):
        p = sub.add_parser(name, help=f"{name.capitalize()} BitTorrent witness keys & server env")
        p.add_argument("--secrets-dir", required=True, help="Private 0700 directory outside any git repo")
        p.add_argument("--env-out", default=None, help="Output bt-swarm.env path (default: <secrets-dir>/bt-swarm.env)")
        p.add_argument("--systemd-dropin", default=None, help="Optional systemd LoadCredential drop-in output path")
        p.add_argument("--witness-id", default=None, help="Custom witness_id (default: pipe-witness-YYYYMMDD-<8hex>)")
        p.add_argument("--trusted-proxy-cidrs", default=None, help="Reverse proxy CIDRs for LATTICE_TRUST_PROXY_HEADERS=1")
        p.add_argument("--trusted-proxy-hops", type=int, default=None, help="X-Forwarded-For hop count (default: 1)")
        p.add_argument("--tracker-udp-bind", default=None, help="BEP-15 UDP tracker bind (default: 0.0.0.0:6969, or 'off')")
        p.add_argument("--egress-wallet", default=None, help="Optional 64-hex platform egress wallet for WebSeed S3")
        p.add_argument("--pin-manifest", action="store_true", help="Automatically update PINNED_PIPE_WITNESS_KEYS in manifest.rs")
        p.add_argument("--pq-keys", default=None, help="Comma-separated 64-hex ML-DSA-65 witness public-key SHA-256 fingerprints to pin alongside --pin-manifest")
        p.add_argument("--manifest", default=default_manifest, help="Path to manifest.rs")
        p.add_argument("--verify", action="store_true", help="Run cargo fmt + strict check-bt-release-security.sh after pinning")

    p_pin = sub.add_parser("pin", help="Pin production witness public key(s) into manifest.rs")
    p_pin.add_argument("--keys", default=None, help="Comma-separated 64-hex Ed25519 public keys")
    p_pin.add_argument(
        "--pq-keys",
        default=None,
        help="Comma-separated 64-hex ML-DSA-65 witness public-key SHA-256 fingerprints",
    )
    p_pin.add_argument("--from-url", default=None, help="Fetch public keys and PQ fingerprints from live control-plane API URL")
    p_pin.add_argument(
        "--anchors",
        action="store_true",
        help="Pin compiled-in witness trust anchors (PINNED_PIPE_WITNESS_ANCHOR_KEYS + PQ) instead of strict static pins, eliminating first-boot TOFU while preserving endorsed key rotation",
    )
    p_pin.add_argument("--clear", action="store_true", help="Clear pins (or --anchors) in manifest.rs to return to zero-ceremony HTTPS JWKS auto-sync")
    p_pin.add_argument("--allow-http-loopback", action="store_true")
    p_pin.add_argument("--manifest", default=default_manifest)
    p_pin.add_argument("--verify", action="store_true", help="Run cargo fmt + strict check-bt-release-security.sh")

    p_doc = sub.add_parser("doctor", help="Verify pinned manifest keys against live Pipe API")
    p_doc.add_argument("--api-url", default="https://api.pipedev.network/control-api")
    p_doc.add_argument("--manifest", default=default_manifest)
    p_doc.add_argument("--require-pq", action="store_true", help="Fail if PINNED_PIPE_PQ_WITNESS_SHA256 is empty or mismatches live ML-DSA-65 witness fingerprints")
    p_doc.add_argument("--allow-http-loopback", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "init":
        return cmd_init_or_rotate(args, rotate=False)
    if args.command == "rotate":
        return cmd_init_or_rotate(args, rotate=True)
    if args.command == "pin":
        return cmd_pin(args)
    if args.command == "doctor":
        return cmd_doctor(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
