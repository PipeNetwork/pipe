"""Cryptographic verification, ephemeral in-memory Ed25519 mTLS identity, SPKI pinning,
and Solana leader shred Ed25519 signature verification."""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Iterable, Optional, Set, Tuple

from .proto import DeliveryReceiptMsg, SignedFrame, SlotSummary

STREAM_POP_SIGNING_DOMAIN = "pipe-solana-stream-pop-v1\n"
STREAM_RECEIPT_SIGNING_DOMAIN = "pipe-edge-stream-receipt-v1\n"
STREAM_FRAME_SIGNING_DOMAIN = "pipe-edge-stream-frame-v1\n"
STREAM_SLOT_SUMMARY_SIGNING_DOMAIN = "pipe-edge-stream-slot-v1\n"

# ASN.1 DER prefix for SubjectPublicKeyInfo with OID 1.3.101.112 (id-Ed25519)
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

try:
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _CryptoEd25519Priv,
        Ed25519PublicKey as _CryptoEd25519Pub,
    )

    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    _HAS_CRYPTOGRAPHY = False

# Pure-Python RFC 8032 Ed25519 implementation used cleanly when `cryptography` is not installed.
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _Q:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_Q + 3) // 8, _Q)
    if (x * x - x2) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - x2) % _Q != 0:
        return None
    if (x & 1) != sign:
        x = _Q - x
    return x


def _ed_point_add(p: Tuple[int, int, int, int], q: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * t1 * t2 * _D % _Q
    d = 2 * z1 * z2 % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _ed_scalarmult(p: Tuple[int, int, int, int], e: int) -> Tuple[int, int, int, int]:
    r = (0, 1, 1, 0)
    cur = p
    while e > 0:
        if e & 1:
            r = _ed_point_add(r, cur)
        cur = _ed_point_add(cur, cur)
        e >>= 1
    return r


def _ed_encode_point(p: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _Q - 2, _Q)
    x = (x * zi) % _Q
    y = (y * zi) % _Q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _ed_decode_point(raw: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(raw) != 32:
        return None
    v = int.from_bytes(raw, "little")
    y = v & ((1 << 255) - 1)
    sign = (v >> 255) & 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _Q)


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BX = _ed_recover_x(_BY, 0)
assert _BX is not None
_BASE = (_BX, _BY, 1, (_BX * _BY) % _Q)


def _ed_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if _HAS_CRYPTOGRAPHY:
        priv = _CryptoEd25519Priv.from_private_bytes(seed)
        return priv.public_key().public_bytes(_ser.Encoding.Raw, _ser.PublicFormat.Raw)
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return _ed_encode_point(_ed_scalarmult(_BASE, a))


def _ed_sign_seed(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if _HAS_CRYPTOGRAPHY:
        return _CryptoEd25519Priv.from_private_bytes(seed).sign(message)
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    pub = _ed_encode_point(_ed_scalarmult(_BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _ed_encode_point(_ed_scalarmult(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify_ed25519_strict(pubkey_32: bytes, sig_64: bytes, message: bytes) -> None:
    if len(pubkey_32) != 32 or len(sig_64) != 64:
        raise ValueError("Ed25519 pubkey must be 32 bytes and signature 64 bytes")
    # Strict canonical S < L check (blocks malleable signatures across all backends).
    s = int.from_bytes(sig_64[32:], "little")
    if s >= _L:
        raise ValueError("non-canonical Ed25519 signature scalar S >= L")
    if _HAS_CRYPTOGRAPHY:
        pub = _CryptoEd25519Pub.from_public_bytes(pubkey_32)
        pub.verify(sig_64, message)
        return
    a_pt = _ed_decode_point(pubkey_32)
    r_pt = _ed_decode_point(sig_64[:32])
    if a_pt is None or r_pt is None:
        raise ValueError("invalid Ed25519 curve point")
    # Reject small-order torsion keys: 8*A must not equal identity (0, 1, 1, 0).
    a8 = _ed_scalarmult(a_pt, 8)
    if (a8[0] % _Q) == 0 and ((a8[1] - a8[2]) % _Q) == 0:
        raise ValueError("weak small-order Ed25519 public key rejected")
    k = int.from_bytes(hashlib.sha512(sig_64[:32] + pubkey_32 + message).digest(), "little") % _L
    lhs = _ed_scalarmult(_BASE, s)
    rhs = _ed_point_add(r_pt, _ed_scalarmult(a_pt, k))
    if _ed_encode_point(lhs) != _ed_encode_point(rhs):
        raise ValueError("Ed25519 signature verification failed")


def extract_ed25519_spki_pubkey(cert_der: bytes) -> Optional[bytes]:
    """Extract the 32-byte raw Ed25519 public key from a DER-encoded X.509 certificate."""
    idx = cert_der.find(_ED25519_SPKI_PREFIX)
    if idx < 0:
        return None
    start = idx + len(_ED25519_SPKI_PREFIX)
    if start + 32 > len(cert_der):
        return None
    return cert_der[start : start + 32]


def stream_pop_signing_message(client_pubkey_hex: str, ts_unix: int) -> str:
    return f"{STREAM_POP_SIGNING_DOMAIN}{client_pubkey_hex.lower()}\n{ts_unix}"


def stream_receipt_signing_message(
    session_id: str,
    node_pubkey: str,
    feed_id: str,
    seq_high_water: int,
    frames_received: int,
    bytes_received: int,
    ts_ms: int,
) -> str:
    return (
        f"{STREAM_RECEIPT_SIGNING_DOMAIN}{session_id}\n{node_pubkey.lower()}\n"
        f"{feed_id}\n{seq_high_water}\n{frames_received}\n{bytes_received}\n{ts_ms}"
    )


def stream_frame_signing_bytes(
    feed_id: str,
    slot: int,
    seq_no: int,
    origin_ts_ms: int,
    payload_kind: int,
    payload: bytes,
) -> bytes:
    payload_hash = hashlib.sha256(payload).digest()
    return (
        STREAM_FRAME_SIGNING_DOMAIN.encode("utf-8")
        + feed_id.encode("utf-8")
        + b"\n"
        + struct.pack(">QQqI", slot, seq_no, origin_ts_ms, payload_kind)
        + payload_hash
    )


def stream_slot_summary_signing_bytes(
    feed_id: str,
    slot: int,
    last_seq_no: int,
    total_items: int,
    items_root: bytes,
) -> bytes:
    if len(items_root) != 32:
        raise ValueError("items_root must be 32 bytes")
    return (
        STREAM_SLOT_SUMMARY_SIGNING_DOMAIN.encode("utf-8")
        + feed_id.encode("utf-8")
        + b"\n"
        + struct.pack(">QQI", slot, last_seq_no, total_items)
        + items_root
    )


def verify_signed_frame_origin_sig(
    frame: SignedFrame,
    trusted_origin_pubkeys: Optional[Iterable[str]] = None,
) -> None:
    pk_norm = frame.origin_pubkey.strip().lower()
    if trusted_origin_pubkeys is not None:
        allowed: Set[str] = {k.strip().lower() for k in trusted_origin_pubkeys if k.strip()}
        if allowed and pk_norm not in allowed:
            raise ValueError(f"untrusted origin_pubkey '{pk_norm}'")
    pk = bytes.fromhex(pk_norm)
    msg = stream_frame_signing_bytes(
        frame.feed_id,
        frame.slot,
        frame.seq_no,
        frame.origin_ts_ms,
        frame.payload_kind,
        frame.payload,
    )
    verify_ed25519_strict(pk, frame.origin_sig, msg)


def verify_slot_summary_origin_sig(
    summary: SlotSummary,
    trusted_origin_pubkeys: Optional[Iterable[str]] = None,
) -> None:
    pk_norm = summary.origin_pubkey.strip().lower()
    if trusted_origin_pubkeys is not None:
        allowed: Set[str] = {k.strip().lower() for k in trusted_origin_pubkeys if k.strip()}
        if allowed and pk_norm not in allowed:
            raise ValueError(f"untrusted origin_pubkey '{pk_norm}'")
    pk = bytes.fromhex(pk_norm)
    msg = stream_slot_summary_signing_bytes(
        summary.feed_id,
        summary.slot,
        summary.last_seq_no,
        summary.total_items,
        summary.items_root,
    )
    verify_ed25519_strict(pk, summary.origin_sig, msg)


def verify_solana_shred_signature(shred_bytes: bytes, leader_pubkey_32: bytes) -> None:
    if len(shred_bytes) <= 64:
        raise ValueError("Solana shred payload too short (< 65 bytes)")
    verify_ed25519_strict(leader_pubkey_32, shred_bytes[:64], shred_bytes[64:])


class EphemeralClientIdentity:
    """Ephemeral in-memory Ed25519 mTLS identity. Never persists private keys to disk."""

    def __init__(self, seed: Optional[bytes] = None) -> None:
        self._seed = seed if seed is not None else os.urandom(32)
        if len(self._seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self.pubkey_bytes = _ed_public_from_seed(self._seed)
        self.pubkey_hex = self.pubkey_bytes.hex()

    def sign(self, message: bytes) -> bytes:
        return _ed_sign_seed(self._seed, message)

    def sign_pop(self, ts_unix: int) -> str:
        msg = stream_pop_signing_message(self.pubkey_hex, ts_unix).encode("utf-8")
        return self.sign(msg).hex()

    def sign_delivery_receipt(
        self,
        session_id: str,
        node_pubkey: str,
        feed_id: str,
        seq_high_water: int,
        frames_received: int,
        bytes_received: int,
        ts_ms: int,
    ) -> DeliveryReceiptMsg:
        node_norm = node_pubkey.strip().lower()
        msg = stream_receipt_signing_message(
            session_id,
            node_norm,
            feed_id,
            seq_high_water,
            frames_received,
            bytes_received,
            ts_ms,
        ).encode("utf-8")
        return DeliveryReceiptMsg(
            session_id=session_id,
            node_pubkey=node_norm,
            feed_id=feed_id,
            seq_high_water=seq_high_water,
            frames_received=frames_received,
            bytes_received=bytes_received,
            ts_ms=ts_ms,
            client_sig=self.sign(msg),
        )

    def generate_self_signed_pem_pair(self) -> Tuple[bytes, bytes]:
        """Generate a self-signed Ed25519 X.509 client cert + PKCS#8 key PEM pair in memory."""
        if not _HAS_CRYPTOGRAPHY:
            raise RuntimeError("cryptography package required for TLS 1.3 mTLS cert generation")
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        priv = _CryptoEd25519Priv.from_private_bytes(self._seed)
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pipe-client")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=24))
            .sign(priv, None)
        )
        cert_pem = cert.public_bytes(_ser.Encoding.PEM)
        key_pem = priv.private_bytes(
            _ser.Encoding.PEM,
            _ser.PrivateFormat.PKCS8,
            _ser.NoEncryption(),
        )
        return cert_pem, key_pem
