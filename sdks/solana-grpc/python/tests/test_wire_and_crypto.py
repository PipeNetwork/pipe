"""Cross-language golden wire & cryptographic verification tests for pipe-solana-grpc (Python)."""

import json
import pathlib
import unittest

from pipe_solana_grpc import (
    BoundedDedup,
    CanonicalSeqVerifier,
    EphemeralClientIdentity,
    GeyserFilter,
    SignedFrame,
    SlotSummary,
    SubscribeRequest,
    decode_stream_server_message,
    drain_grpc_server_messages,
    encode_grpc_frame,
    encode_stream_client_message,
    encode_stream_server_message,
    extract_ed25519_spki_pubkey,
    stream_frame_signing_bytes,
    stream_receipt_signing_message,
    stream_slot_summary_signing_bytes,
    verify_signed_frame_origin_sig,
    verify_slot_summary_origin_sig,
    verify_solana_shred_signature,
)


class TestPipeSolanaGrpcGoldenVectors(unittest.TestCase):
    def setUp(self) -> None:
        vec_path = pathlib.Path(__file__).resolve().parents[2] / "golden-vectors.json"
        self.v = json.loads(vec_path.read_text("utf-8"))

    def test_cross_language_golden_vectors_match_rust_byte_for_byte(self) -> None:
        v = self.v
        origin = EphemeralClientIdentity(bytes.fromhex(v["origin_seed_hex"]))
        client = EphemeralClientIdentity(bytes.fromhex(v["client_seed_hex"]))

        self.assertEqual(origin.pubkey_hex, v["origin_pubkey"])
        self.assertEqual(client.pubkey_hex, v["client_pubkey"])
        self.assertEqual(client.sign_pop(v["pop_ts_unix"]), v["pop_sig_hex"])

        # SignedFrame signing bytes + signature
        payload = v["payload_utf8"].encode("utf-8")
        sign_bytes = stream_frame_signing_bytes(
            v["feed_id"],
            v["slot"],
            v["seq_no"],
            v["origin_ts_ms"],
            v["payload_kind"],
            payload,
        )
        self.assertEqual(sign_bytes.hex(), v["frame_sign_bytes_hex"])
        sig = origin.sign(sign_bytes)
        self.assertEqual(sig.hex(), v["frame_origin_sig_hex"])

        frame = SignedFrame(
            feed_id=v["feed_id"],
            slot=v["slot"],
            seq_no=v["seq_no"],
            origin_ts_ms=v["origin_ts_ms"],
            payload_kind=v["payload_kind"],
            payload=payload,
            origin_pubkey=v["origin_pubkey"],
            origin_sig=sig,
            flags=v["flags"],
        )
        verify_signed_frame_origin_sig(frame, [v["origin_pubkey"]])

        # Tampered frame MUST fail verification!
        tampered = SignedFrame(**{**frame.__dict__, "payload": b"X" + payload[1:]})
        with self.assertRaises(Exception):
            verify_signed_frame_origin_sig(tampered, [v["origin_pubkey"]])

        # SlotSummary signing bytes + signature
        root = bytes.fromhex(v["summary_items_root_hex"])
        sum_bytes = stream_slot_summary_signing_bytes(
            v["feed_id"], v["slot"], v["seq_no"], v["summary_total_items"], root
        )
        self.assertEqual(sum_bytes.hex(), v["summary_sign_bytes_hex"])
        sum_sig = origin.sign(sum_bytes)
        self.assertEqual(sum_sig.hex(), v["summary_sig_hex"])
        verify_slot_summary_origin_sig(
            SlotSummary(
                feed_id=v["feed_id"],
                slot=v["slot"],
                last_seq_no=v["seq_no"],
                total_items=v["summary_total_items"],
                items_root=root,
                origin_pubkey=v["origin_pubkey"],
                origin_sig=sum_sig,
            ),
            [v["origin_pubkey"]],
        )

        # DeliveryReceipt signing message + signature
        r_msg = stream_receipt_signing_message(
            v["receipt_session_id"],
            v["receipt_node_pubkey"],
            v["feed_id"],
            v["seq_no"],
            v["receipt_frames_received"],
            v["receipt_bytes_received"],
            v["receipt_ts_ms"],
        )
        self.assertEqual(r_msg, v["receipt_sign_msg"])
        rec = client.sign_delivery_receipt(
            v["receipt_session_id"],
            v["receipt_node_pubkey"],
            v["feed_id"],
            v["seq_no"],
            v["receipt_frames_received"],
            v["receipt_bytes_received"],
            v["receipt_ts_ms"],
        )
        self.assertEqual(rec.client_sig.hex(), v["receipt_client_sig_hex"])

        # Proto3 wire encoding MUST match Rust byte-for-byte!
        sub_wire = encode_stream_client_message(
            SubscribeRequest.geyser_filtered(
                GeyserFilter(
                    accounts=["11111111111111111111111111111111"],
                    programs=["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"],
                    slots=True,
                    transactions=True,
                    account_updates=True,
                    commitment="confirmed",
                )
            )
        )
        self.assertEqual(sub_wire.hex(), v["sub_client_msg_hex"])

        srv_wire = encode_stream_server_message(frame)
        self.assertEqual(srv_wire.hex(), v["frame_server_msg_hex"])
        decoded = decode_stream_server_message(srv_wire)
        self.assertEqual(decoded, frame)

        # gRPC frame framing roundtrip
        grpc_buf = bytearray(encode_grpc_frame(srv_wire, want_zstd=False))
        msgs = drain_grpc_server_messages(grpc_buf, zstd_enabled=False)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0][0], frame)

    def test_shred_verification_spki_extraction_censorship_and_dedup(self) -> None:
        leader = EphemeralClientIdentity(b"\x33" * 32)
        body = b"SOLANA_SHRED_ENTRIES_PAYLOAD"
        shred = leader.sign(body) + body
        verify_solana_shred_signature(shred, leader.pubkey_bytes)
        with self.assertRaises(Exception):
            verify_solana_shred_signature(shred[:-1] + b"!", leader.pubkey_bytes)

        # SPKI extraction from DER blob
        fake_der = b"\x30\x82\x01\x00" + bytes.fromhex("302a300506032b6570032100") + leader.pubkey_bytes + b"\x00"
        self.assertEqual(extract_ed25519_spki_pubkey(fake_der), leader.pubkey_bytes)

        # Canonical monotonic seq_no censorship detector
        seq = CanonicalSeqVerifier(True)
        seq.check(1)
        seq.check(2)
        with self.assertRaises(ValueError):
            seq.check(4)

        # Bounded dedup
        dedup = BoundedDedup(cap=2)
        self.assertTrue(dedup.insert_if_new((100, 1)))
        self.assertFalse(dedup.insert_if_new((100, 1)))
        self.assertTrue(dedup.insert_if_new((100, 2)))
        self.assertTrue(dedup.insert_if_new((100, 3)))
        # (100, 1) evicted after cap=2
        self.assertTrue(dedup.insert_if_new((100, 1)))


if __name__ == "__main__":
    unittest.main()
