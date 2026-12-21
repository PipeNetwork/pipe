#!/usr/bin/env python3
"""Reference Linux TEE attestation helper for `pipe inference attest` / `pipe bt seed`.

Collects hardware attestation evidence and emits JSON on stdout matching the
`pipe-inference/2` helper contract:
    {"measurement_hex": "<96 lower hex>", "evidence_b64": "<standard base64>"}

Supported platforms (`PIPE_TEE_PLATFORM`):
  - `sev_snp`:       Linux configfs-tsm (`/sys/kernel/config/tsm/report`) + VCEK/ASK certs
                     (`PIPE_TEE_VCEK_PEM`, optional `PIPE_TEE_ASK_PEM`, `PIPE_TEE_EXTRA_CERTS_PEM`).
  - `tdx`:           Linux configfs-tsm DCAP Quote v4 (`MRTD + RTMR0..3` composite SHA-384).
  - `nvidia_cc`:     Calls `PIPE_TEE_NVIDIA_ATTEST_CMD` (default: `nvattest attest --nonce <hex>`)
                     returning an NRAS EAT JWT.
  - `tdx_nvidia_cc`: Collects both TDX quote and NVIDIA CC EAT JWT bound to the same
                     `PIPE_TEE_REPORT_DATA_HEX`.

Canonical measurement formulas match `lattice-api inference-tee-verifier`:
  - `sev_snp`:       `report[0x90:0xC0]`
  - `tdx`:           `SHA-384(b"pipe-tdx-v1:" || mrtd || rtmr0..3)`
  - `nvidia_cc`:     `SHA-384(f"pipe-nvidia-cc-v1:{hwmodel}|{driver}|{vbios}|{rim}")`
  - `tdx_nvidia_cc`: `SHA-384(b"pipe-tdx-nvidia-cc-v1:" || tdx_meas || nv_meas)`

Run with `--selftest` to validate measurement derivation and envelope packing
on synthetic fixtures without TEE hardware.
"""

import base64
import hashlib
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TSM_REPORT_ROOT = Path("/sys/kernel/config/tsm/report")


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def tdx_composite_measurement(mrtd: bytes, rtmrs: bytes) -> bytes:
    if len(mrtd) != 48 or len(rtmrs) != 192:
        raise ValueError("TDX MRTD must be 48 bytes and RTMR0..3 must be 192 bytes")
    return hashlib.sha384(b"pipe-tdx-v1:" + mrtd + rtmrs).digest()


def nvidia_cc_measurement(hwmodel: str, driver: str, vbios: str, rim: str) -> bytes:
    if not hwmodel or not driver or not vbios:
        raise ValueError("NVIDIA EAT missing hwmodel/driver/vbios claims")
    payload = f"pipe-nvidia-cc-v1:{hwmodel}|{driver}|{vbios}|{rim}".encode("utf-8")
    return hashlib.sha384(payload).digest()


def combined_measurement(tdx_meas: bytes, nv_meas: bytes) -> bytes:
    if len(tdx_meas) != 48 or len(nv_meas) != 48:
        raise ValueError("combined measurements must be 48 bytes each")
    return hashlib.sha384(b"pipe-tdx-nvidia-cc-v1:" + tdx_meas + nv_meas).digest()


def measurement_from_sev_snp_report(report: bytes) -> bytes:
    if len(report) != 1184:
        raise ValueError(f"SEV-SNP report must be 1184 bytes (got {len(report)})")
    return report[0x90:0xC0]


def measurement_from_tdx_quote(quote: bytes, mode: str = "composite") -> bytes:
    if len(quote) < 632:
        raise ValueError(f"TDX quote too short ({len(quote)} bytes)")
    version = struct.unpack_from("<H", quote, 0)[0]
    if version != 4:
        raise ValueError(f"unsupported TDX quote version {version} (expected 4)")
    mrtd = quote[184:232]
    if mode == "mrtd":
        return mrtd
    return tdx_composite_measurement(mrtd, quote[376:568])


def measurement_from_nvidia_jwt(jwt: str) -> bytes:
    parts = jwt.strip().split(".")
    if len(parts) != 3:
        raise ValueError("NVIDIA EAT must be a compact 3-part JWS")
    claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    hwmodel = claims.get("hwmodel", "")
    driver = claims.get("x-nvidia-gpu-driver-version", "")
    vbios = claims.get("x-nvidia-gpu-vbios-version", "")
    rim = claims.get("x-nvidia-gpu-attestation-report-rim-digest") or claims.get("rim_digest") or ""
    return nvidia_cc_measurement(hwmodel, driver, vbios, rim)


def pack_sev_snp(report: bytes, vcek_pem: str, ask_pem: str = "", extra_pem: str = "") -> tuple[str, str]:
    meas = measurement_from_sev_snp_report(report).hex()
    env = {
        "report_b64": base64.b64encode(report).decode("ascii"),
        "vcek_cert_pem": vcek_pem,
    }
    if ask_pem:
        env["ask_cert_pem"] = ask_pem
    if extra_pem:
        env["extra_certs_pem"] = extra_pem
    ev = base64.b64encode(json.dumps(env).encode("utf-8")).decode("ascii")
    return meas, ev


def pack_tdx(quote: bytes, mode: str = "composite") -> tuple[str, str]:
    meas = measurement_from_tdx_quote(quote, mode=mode).hex()
    ev = base64.b64encode(quote).decode("ascii")
    return meas, ev


def pack_nvidia_cc(eat_jwt: str) -> tuple[str, str]:
    meas = measurement_from_nvidia_jwt(eat_jwt).hex()
    ev = base64.b64encode(eat_jwt.strip().encode("utf-8")).decode("ascii")
    return meas, ev


def pack_tdx_nvidia_cc(quote: bytes, eat_jwt: str, mode: str = "composite") -> tuple[str, str]:
    tdx_m = measurement_from_tdx_quote(quote, mode=mode)
    nv_m = measurement_from_nvidia_jwt(eat_jwt)
    meas = combined_measurement(tdx_m, nv_m).hex()
    env = {
        "tdx_quote_b64": base64.b64encode(quote).decode("ascii"),
        "nvidia_eat_jwt": eat_jwt.strip(),
    }
    ev = base64.b64encode(json.dumps(env).encode("utf-8")).decode("ascii")
    return meas, ev


def collect_tsm_report(report_data: bytes) -> bytes:
    if len(report_data) != 32:
        raise ValueError("PIPE_TEE_REPORT_DATA_HEX must decode to 32 bytes")
    if not TSM_REPORT_ROOT.is_dir():
        raise RuntimeError(f"configfs-tsm not available at {TSM_REPORT_ROOT}")
    padded_inblob = report_data + b"\x00" * 32
    work = Path(tempfile.mkdtemp(prefix="pipe-tsm-", dir=str(TSM_REPORT_ROOT)))
    try:
        (work / "inblob").write_bytes(padded_inblob)
        return (work / "outblob").read_bytes()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def collect_nvidia_jwt(report_data_hex: str) -> str:
    cmd_str = os.environ.get("PIPE_TEE_NVIDIA_ATTEST_CMD", "").strip()
    if cmd_str:
        cmd = shlex.split(cmd_str)
    else:
        cmd = ["nvattest", "attest", "--nonce", report_data_hex]
    env = {**os.environ, "PIPE_TEE_REPORT_DATA_HEX": report_data_hex}
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15, check=True)
    out = proc.stdout.strip()
    if out.startswith("{"):
        parsed = json.loads(out)
        if isinstance(parsed, dict) and "eat_jwt" in parsed:
            return str(parsed["eat_jwt"]).strip()
    if out.count(".") != 2:
        raise RuntimeError("NVIDIA attestation command did not output a compact JWS")
    return out


def selftest() -> int:
    # SEV-SNP synthetic 1184-byte report
    sev_report = bytearray(1184)
    sev_meas = bytes([0xAB]) * 48
    sev_report[0x90:0xC0] = sev_meas
    m, ev = pack_sev_snp(bytes(sev_report), "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
    assert m == sev_meas.hex()
    assert json.loads(base64.b64decode(ev))["report_b64"]

    # TDX synthetic quote
    tdx_quote = bytearray(636)
    struct.pack_into("<H", tdx_quote, 0, 4)
    mrtd = bytes([0x11]) * 48
    rtmrs = bytes([0x22]) * 192
    tdx_quote[184:232] = mrtd
    tdx_quote[376:568] = rtmrs
    tm, tev = pack_tdx(bytes(tdx_quote))
    assert tm == tdx_composite_measurement(mrtd, rtmrs).hex()
    assert base64.b64decode(tev) == bytes(tdx_quote)

    # NVIDIA synthetic JWT
    hdr = base64.urlsafe_b64encode(b'{"alg":"ES384","kid":"k1"}').rstrip(b"=").decode("ascii")
    claims = {
        "hwmodel": "H100_SXM5_80GB",
        "x-nvidia-gpu-driver-version": "550.54.15",
        "x-nvidia-gpu-vbios-version": "96.00.89.00.01",
        "x-nvidia-gpu-attestation-report-rim-digest": "rim123",
    }
    pay = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode("ascii")
    jwt = f"{hdr}.{pay}.sig"
    nm, nev = pack_nvidia_cc(jwt)
    assert nm == nvidia_cc_measurement("H100_SXM5_80GB", "550.54.15", "96.00.89.00.01", "rim123").hex()
    assert base64.b64decode(nev).decode("utf-8") == jwt

    # Combined tdx_nvidia_cc
    cm, cev = pack_tdx_nvidia_cc(bytes(tdx_quote), jwt)
    assert cm == combined_measurement(bytes.fromhex(tm), bytes.fromhex(nm)).hex()
    decoded_comb = json.loads(base64.b64decode(cev))
    assert decoded_comb["nvidia_eat_jwt"] == jwt
    print("TEE_HELPER_SELFTEST=PASS")
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        return selftest()

    platform = os.environ.get("PIPE_TEE_PLATFORM", "").strip()
    report_data_hex = os.environ.get("PIPE_TEE_REPORT_DATA_HEX", "").strip()
    if not platform or not report_data_hex:
        print("PIPE_TEE_PLATFORM and PIPE_TEE_REPORT_DATA_HEX are required", file=sys.stderr)
        return 2
    report_data = bytes.fromhex(report_data_hex)
    tdx_mode = os.environ.get("PIPE_TEE_TDX_MEASUREMENT_MODE", "composite").strip()

    if platform == "sev_snp":
        vcek_path = os.environ.get("PIPE_TEE_VCEK_PEM", "").strip()
        if not vcek_path:
            print("PIPE_TEE_VCEK_PEM is required for sev_snp", file=sys.stderr)
            return 2
        vcek_pem = Path(vcek_path).read_text(encoding="utf-8")
        ask_path = os.environ.get("PIPE_TEE_ASK_PEM", "").strip()
        ask_pem = Path(ask_path).read_text(encoding="utf-8") if ask_path else ""
        extra_path = os.environ.get("PIPE_TEE_EXTRA_CERTS_PEM", "").strip()
        extra_pem = Path(extra_path).read_text(encoding="utf-8") if extra_path else ""
        report = collect_tsm_report(report_data)
        meas_hex, evidence_b64 = pack_sev_snp(report, vcek_pem, ask_pem, extra_pem)
    elif platform == "tdx":
        quote = collect_tsm_report(report_data)
        meas_hex, evidence_b64 = pack_tdx(quote, mode=tdx_mode)
    elif platform == "nvidia_cc":
        jwt = collect_nvidia_jwt(report_data_hex)
        meas_hex, evidence_b64 = pack_nvidia_cc(jwt)
    elif platform == "tdx_nvidia_cc":
        quote = collect_tsm_report(report_data)
        jwt = collect_nvidia_jwt(report_data_hex)
        meas_hex, evidence_b64 = pack_tdx_nvidia_cc(quote, jwt, mode=tdx_mode)
    else:
        print(f"unsupported PIPE_TEE_PLATFORM: {platform}", file=sys.stderr)
        return 2

    print(json.dumps({"measurement_hex": meas_hex, "evidence_b64": evidence_b64}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
