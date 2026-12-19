#!/usr/bin/env python3
"""Automated unit & integration tests for scripts/setup-bt-swarm.py."""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "setup-bt-swarm.py"
MANIFEST = ROOT / "crates" / "pipe-bittorrent" / "src" / "manifest.rs"

spec = importlib.util.spec_from_file_location("setup_bt_swarm", SCRIPT)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def test_rfc8032_ed25519_vectors() -> None:
    # Official RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3 seed -> public key vectors
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        ),
    ]
    for seed_hex, expected_pub in vectors:
        actual = M.ed25519_pubkey_from_seed(bytes.fromhex(seed_hex)).hex()
        assert actual == expected_pub, f"Ed25519 mismatch: {actual} != {expected_pub}"
        assert M.is_valid_ed25519_pubkey_hex(actual)
    assert not M.is_valid_ed25519_pubkey_hex("not-hex")
    assert not M.is_valid_ed25519_pubkey_hex("ff" * 32)  # y >= p

    # RFC 8032 Section 7.1 signature verification vectors (TEST 1: empty msg, TEST 2: 0x72)
    sig_vectors = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            b"\x72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ]
    for pk_hex, msg, sig_hex in sig_vectors:
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
        assert M.ed25519_verify(pk, msg, sig), "valid RFC 8032 signature must verify"
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0x01
        assert not M.ed25519_verify(pk, msg, bytes(bad_sig)), "corrupted signature must fail"
        assert not M.ed25519_verify(pk, msg + b"x", sig), "wrong message must fail"


def _ed25519_sign_test(seed: bytes, message: bytes) -> bytes:
    """Minimal RFC 8032 Ed25519 signer for unit testing keyset endorsement verification."""
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    pub = M.ed25519_pubkey_from_seed(seed)
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % M._L
    rx, ry, rz, _ = M._scalar_mul(r, M._B_EXT)
    rzi = pow(rz, M._P - 2, M._P)
    rax = (rx * rzi) % M._P
    ray = (ry * rzi) % M._P
    r_enc = bytearray(ray.to_bytes(32, "little"))
    if rax & 1:
        r_enc[31] |= 0x80
    k = int.from_bytes(hashlib.sha512(bytes(r_enc) + pub + message).digest(), "little") % M._L
    s = (r + k * a) % M._L
    return bytes(r_enc) + s.to_bytes(32, "little")


def test_init_rotate_pin_and_doctor_end_to_end() -> None:
    # 1. Refuses writing secrets inside git repository
    bad_inside_git = ROOT / "tmp-should-fail-secrets"
    res_git = subprocess.run(
        [sys.executable, str(SCRIPT), "init", "--secrets-dir", str(bad_inside_git)],
        capture_output=True,
        text=True,
    )
    assert res_git.returncode != 0, "must refuse storing private keys inside git repo"
    assert not bad_inside_git.exists()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        secrets_dir = tmp_path / "secrets"
        dropin_path = tmp_path / "10-bt-swarm.conf"
        manifest_copy = tmp_path / "manifest.rs"
        shutil.copy2(MANIFEST, manifest_copy)

        # 2. Init generates 0600 keys, 0600 env, 0644 systemd drop-in, and pins manifest copy
        res_init = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "init",
                "--secrets-dir",
                str(secrets_dir),
                "--systemd-dropin",
                str(dropin_path),
                "--trusted-proxy-cidrs",
                "127.0.0.1/32,10.0.0.0/8",
                "--egress-wallet",
                "ab" * 32,
                "--pin-manifest",
                "--manifest",
                str(manifest_copy),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out1 = json.loads(res_init.stdout)
        assert out1["ok"] is True
        assert out1["created_primary"] is True
        assert out1["created_standby"] is True
        assert out1["manifest_pinned"] is True
        pk1 = out1["primary_pubkey_hex"]
        sk1 = out1["standby_pubkey_hex"]
        assert pk1 != sk1 and len(pk1) == 64 and len(sk1) == 64

        # Verify strict permissions and that no private seed/token leaked into stdout!
        primary_seed = (secrets_dir / "bt-witness-primary.key").read_text().strip()
        submit_tok = (secrets_dir / "bt-witness-submit.token").read_text().strip()
        assert primary_seed not in res_init.stdout
        assert submit_tok not in res_init.stdout
        assert stat.S_IMODE(os.lstat(secrets_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(secrets_dir / "bt-witness-primary.key").st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(secrets_dir / "bt-swarm.env").st_mode) == 0o600
        dropin_text = dropin_path.read_text()
        assert "LoadCredential=bt-witness-primary-key:" in dropin_text
        assert "LATTICE_MODELS_WITNESS_KEY_FILE=%d/bt-witness-primary-key" in dropin_text

        # Verify manifest copy no longer references placeholder and contains both pinned keys
        _, pinned, uses_ph = M.read_manifest_keys(manifest_copy)
        assert not uses_ph
        assert pinned == [pk1, sk1]

        # 3. Re-running init is idempotent (keeps existing keys)
        res_again = subprocess.run(
            [sys.executable, str(SCRIPT), "init", "--secrets-dir", str(secrets_dir)],
            capture_output=True,
            text=True,
            check=True,
        )
        out2 = json.loads(res_again.stdout)
        assert out2["created_primary"] is False
        assert out2["created_standby"] is False
        assert out2["primary_pubkey_hex"] == pk1
        assert out2["standby_pubkey_hex"] == sk1

        # 4. Rotate promotes standby -> primary, archives old primary, mints fresh standby, keeps overlap
        res_rot = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "rotate",
                "--secrets-dir",
                str(secrets_dir),
                "--pin-manifest",
                "--manifest",
                str(manifest_copy),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out_rot = json.loads(res_rot.stdout)
        assert out_rot["primary_pubkey_hex"] == sk1
        assert out_rot["rotated_from_pubkey"] == pk1
        assert out_rot["standby_pubkey_hex"] not in (pk1, sk1)
        assert pk1 in out_rot["extra_pubkeys"]
        assert sk1 in out_rot["pinned_keys"] and pk1 in out_rot["pinned_keys"]
        assert list(secrets_dir.glob("bt-witness-retired-*.key"))

        # 5. Doctor passes against mock API serving rotated primary key, fails on mismatched key
        pq_fp_1 = "2d23ab2ac431ca04bdc9f8c849cc47c7728d4014a543a3002f8cc61c6d39b343"
        pq_fp_2 = "14f9d59a0bcdd5f1ebd602f0a6b0524d5773e559678dc1e4cca46d08cb6c4e12"
        live_state: dict[str, object] = {"pk": sk1, "pq": pq_fp_1, "extra_witnesses": [], "keyset": None}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/v1/models/swarm/witness-keys":
                    witnesses = [
                        {
                            "witness_id": "w1",
                            "public_key_hex": live_state["pk"],
                            "pq_algorithm": "ML-DSA-65",
                            "pq_pubkey_sha256": live_state["pq"],
                        }
                    ] + list(live_state["extra_witnesses"])
                    body: dict[str, object] = {"witnesses": witnesses}
                    if live_state["keyset"] is not None:
                        body["keyset"] = live_state["keyset"]
                elif self.path == "/v1/models/swarm/pricing":
                    body = {"x402_enabled": True, "lovepipe_enabled": True}
                elif self.path == "/v1/models/swarm/stats":
                    body = {"available": True, "total_archives": 2, "active_nodes": 5, "endangered_archives": 0}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res_doc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc.returncode == 0, f"doctor should pass: {res_doc.stdout} {res_doc.stderr}"
            assert json.loads(res_doc.stdout)["ok"] is True

            # Mismatched live key MUST fail doctor!
            live_state["pk"] = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            res_doc_bad = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc_bad.returncode != 0
            assert json.loads(res_doc_bad.stdout)["ok"] is False

            # `pin --from-url` pins BOTH live Ed25519 key AND ML-DSA-65 pq_pubkey_sha256!
            res_pin_url = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--from-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            pin_url_out = json.loads(res_pin_url.stdout)
            assert pin_url_out["pinned_keys"] == [live_state["pk"]]
            assert pin_url_out["pinned_pq_keys"] == [pq_fp_1]
            assert M.read_manifest_pq_keys(manifest_copy) == [pq_fp_1]

            res_doc2 = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--require-pq",
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc2.returncode == 0, f"doctor --require-pq should pass: {res_doc2.stdout}"

            # Mismatched live ML-DSA-65 fingerprint MUST fail doctor even when Ed25519 key matches!
            live_state["pq"] = pq_fp_2
            res_doc_pq_bad = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--require-pq",
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc_pq_bad.returncode != 0
            assert json.loads(res_doc_pq_bad.stdout)["ok"] is False

            # Explicit `--pq-keys` pins the rotated PQ fingerprint cleanly
            res_pin_pq = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--keys",
                    live_state["pk"],
                    "--pq-keys",
                    f"{pq_fp_2},{pq_fp_1}",
                    "--manifest",
                    str(manifest_copy),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            assert json.loads(res_pin_pq.stdout)["pinned_pq_keys"] == [pq_fp_2, pq_fp_1]
            res_doc3 = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--require-pq",
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc3.returncode == 0

            # `pin --clear` returns manifest to zero-ceremony JWKS auto-sync mode and doctor passes!
            res_clear = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--clear",
                    "--manifest",
                    str(manifest_copy),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            clear_out = json.loads(res_clear.stdout)
            assert clear_out["mode"] == "jwks_auto_sync"
            assert clear_out["pinned_keys"] == []
            assert clear_out["pinned_pq_keys"] == []

            res_doc_jwks = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--require-pq",
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc_jwks.returncode == 0, f"zero-ceremony doctor should pass: {res_doc_jwks.stdout}"
            doc_jwks_out = json.loads(res_doc_jwks.stdout)
            assert doc_jwks_out["ok"] is True
            assert doc_jwks_out["checks"]["mode"] == "jwks_auto_sync"

            # `pin --anchors --from-url` populates PINNED_PIPE_WITNESS_ANCHOR_KEYS + PQ while
            # keeping strict PINNED_PIPE_WITNESS_KEYS empty so endorsed rotation still works.
            live_state["pq"] = pq_fp_2
            res_anchor = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--anchors",
                    "--from-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            anchor_out = json.loads(res_anchor.stdout)
            assert anchor_out["mode"] == "anchored_jwks"
            assert anchor_out["target"] == "anchors"
            assert anchor_out["pinned_keys"] == [live_state["pk"]]
            assert anchor_out["pinned_pq_keys"] == [pq_fp_2]
            assert M.read_manifest_anchor_keys(manifest_copy) == [live_state["pk"]]
            assert M.read_manifest_anchor_pq_keys(manifest_copy) == [pq_fp_2]
            assert M.read_manifest_keys(manifest_copy)[1] == []

            res_doc_anchor = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--require-pq",
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc_anchor.returncode == 0, f"anchored doctor should pass: {res_doc_anchor.stdout}"
            assert json.loads(res_doc_anchor.stdout)["checks"]["mode"] == "anchored_jwks"

            # Atomic pin validation: invalid --pq-keys must NOT mutate Ed25519 anchor keys!
            res_bad_pq_pin = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--anchors",
                    "--keys",
                    sk1,
                    "--pq-keys",
                    "not-a-valid-pq-fp",
                    "--manifest",
                    str(manifest_copy),
                ],
                capture_output=True,
                text=True,
            )
            assert res_bad_pq_pin.returncode != 0
            assert M.read_manifest_anchor_keys(manifest_copy) == [live_state["pk"]]
            assert M.read_manifest_anchor_pq_keys(manifest_copy) == [pq_fp_2]

            # Anchored rotation: adding an unendorsed extra key (overlap attack) MUST fail doctor!
            anchor_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            anchor_pk = M.ed25519_pubkey_from_seed(anchor_seed).hex()
            assert anchor_pk == live_state["pk"]
            fake_pq_pk_bytes = bytes([0x42] * 1952)
            anchor_pq_fp = hashlib.sha256(fake_pq_pk_bytes).hexdigest()
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--anchors",
                    "--keys",
                    anchor_pk,
                    "--pq-keys",
                    anchor_pq_fp,
                    "--manifest",
                    str(manifest_copy),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            live_state["pq"] = anchor_pq_fp
            rotated_pk = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
            live_state["extra_witnesses"] = [
                {
                    "witness_id": "w2",
                    "public_key_hex": rotated_pk,
                    "pq_algorithm": "ML-DSA-65",
                    "pq_pubkey_sha256": pq_fp_1,
                }
            ]
            live_state["keyset"] = None
            res_overlap_unendorsed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_overlap_unendorsed.returncode != 0, "unendorsed anchor superset must fail doctor"

            # Valid signed `keyset` endorsement by the anchor key MUST pass doctor!
            issued_at = int(time.time())
            ks_ed = sorted([anchor_pk, rotated_pk])
            ks_pq = sorted([anchor_pq_fp, pq_fp_1])
            ks_msg = f"pipe-witness-keyset-v1\n{issued_at}\n{','.join(ks_ed)}\n{','.join(ks_pq)}".encode("utf-8")
            ks_sig = _ed25519_sign_test(anchor_seed, ks_msg).hex()
            live_state["keyset"] = {
                "ed25519_pubkeys": ks_ed,
                "pq_pubkey_sha256": ks_pq,
                "signatures": [
                    {
                        "public_key_hex": anchor_pk,
                        "issued_at": issued_at,
                        "signature_hex": ks_sig,
                        "pq_signature": {
                            "algorithm": "ML-DSA-65",
                            "pubkey_hex": fake_pq_pk_bytes.hex(),
                            "signature_hex": ("ab" * 3309),
                        },
                    }
                ],
            }
            res_endorsed_ok = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_endorsed_ok.returncode == 0, f"valid endorsed rotation must pass: {res_endorsed_ok.stdout}"
            assert json.loads(res_endorsed_ok.stdout)["checks"]["keyset_endorsement_verified"] is True

            # PQ-only rotation: an unpaired extra fingerprint in `keyset.pq_pubkey_sha256`
            # (not attached to any `witnesses[]` item) MUST be accepted by doctor and captured
            # by `pin --anchors --from-url` (matching Rust `CatalogClient`).
            pq_fp_3 = "cc" * 32
            ks_pq_unpaired = sorted([anchor_pq_fp, pq_fp_1, pq_fp_3])
            ks_msg_unpaired = (
                f"pipe-witness-keyset-v1\n{issued_at}\n{','.join(ks_ed)}\n{','.join(ks_pq_unpaired)}"
            ).encode("utf-8")
            ks_sig_unpaired = _ed25519_sign_test(anchor_seed, ks_msg_unpaired).hex()
            live_state["keyset"]["pq_pubkey_sha256"] = ks_pq_unpaired
            live_state["keyset"]["signatures"][0]["signature_hex"] = ks_sig_unpaired
            res_unpaired_ok = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_unpaired_ok.returncode == 0, (
                f"unpaired keyset.pq_pubkey_sha256 entry must pass doctor: {res_unpaired_ok.stdout}"
            )
            assert pq_fp_3 in json.loads(res_unpaired_ok.stdout)["checks"]["live_pq_witness_keys"]

            # Forged signature inside `keyset` MUST fail doctor!
            live_state["keyset"]["signatures"][0]["signature_hex"] = "00" * 64
            res_endorsed_forged = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_endorsed_forged.returncode != 0, "forged keyset endorsement must fail doctor"
            live_state["extra_witnesses"] = []
            live_state["keyset"] = None
            live_state["pq"] = pq_fp_2

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "pin",
                    "--anchors",
                    "--clear",
                    "--manifest",
                    str(manifest_copy),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            assert M.read_manifest_anchor_keys(manifest_copy) == []
            assert M.read_manifest_anchor_pq_keys(manifest_copy) == []

            # Zero-ceremony `doctor --require-pq` still fails if live API omits ML-DSA-65 fingerprint!
            live_state["pq"] = ""
            res_doc_jwks_nopq = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "doctor",
                    "--api-url",
                    f"http://127.0.0.1:{port}",
                    "--manifest",
                    str(manifest_copy),
                    "--require-pq",
                    "--allow-http-loopback",
                ],
                capture_output=True,
                text=True,
            )
            assert res_doc_jwks_nopq.returncode != 0
            assert json.loads(res_doc_jwks_nopq.stdout)["ok"] is False
        finally:
            srv.shutdown()


def test_default_repo_manifest_is_zero_ceremony_and_placeholder_free() -> None:
    placeholder, pinned_keys, uses_ph = M.read_manifest_keys(MANIFEST)
    assert placeholder == ""
    assert uses_ph is False
    assert pinned_keys == []
    assert M.read_manifest_pq_keys(MANIFEST) == []


if __name__ == "__main__":
    test_rfc8032_ed25519_vectors()
    test_default_repo_manifest_is_zero_ceremony_and_placeholder_free()
    test_init_rotate_pin_and_doctor_end_to_end()
    print("ALL setup-bt-swarm.py tests PASSED")
