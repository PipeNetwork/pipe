import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  BoundedDedup,
  CanonicalSeqVerifier,
  decodeStreamServerMessage,
  drainGrpcServerMessages,
  encodeGrpcFrame,
  encodeStreamClientMessage,
  encodeStreamServerMessage,
  EphemeralClientIdentity,
  extractEd25519SpkiPubkey,
  streamFrameSigningBytes,
  streamReceiptSigningMessage,
  streamSlotSummarySigningBytes,
  SubscribeRequests,
  verifySignedFrameOriginSig,
  verifySlotSummaryOriginSig,
  verifySolanaShredSignature,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const goldenCompiled = path.resolve(__dirname, "../../../golden-vectors.json");
const goldenSource = path.resolve(__dirname, "../../golden-vectors.json");
const goldenPath = fs.existsSync(goldenCompiled) ? goldenCompiled : goldenSource;
const v = JSON.parse(fs.readFileSync(goldenPath, "utf8"));

test("cross-language golden wire and signing vectors match Rust byte-for-byte", () => {
  const origin = EphemeralClientIdentity.fromSeed(Buffer.from(v.origin_seed_hex, "hex"));
  const client = EphemeralClientIdentity.fromSeed(Buffer.from(v.client_seed_hex, "hex"));

  assert.equal(origin.pubkeyHex, v.origin_pubkey);
  assert.equal(client.pubkeyHex, v.client_pubkey);
  assert.equal(client.signPop(v.pop_ts_unix), v.pop_sig_hex);

  // Self-signed ephemeral mTLS cert embeds exact Ed25519 SPKI pubkey
  const certDer = Buffer.from(
    client.certPem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, ""),
    "base64",
  );
  assert.deepEqual(extractEd25519SpkiPubkey(certDer), client.publicKeyBytes);

  // SignedFrame signing bytes + signature
  const payload = Buffer.from(v.payload_utf8, "utf8");
  const frameSignBytes = streamFrameSigningBytes(
    v.feed_id,
    BigInt(v.slot),
    BigInt(v.seq_no),
    BigInt(v.origin_ts_ms),
    v.payload_kind,
    payload,
  );
  assert.equal(frameSignBytes.toString("hex"), v.frame_sign_bytes_hex);
  const frameSig = origin.sign(frameSignBytes);
  assert.equal(frameSig.toString("hex"), v.frame_origin_sig_hex);

  const frame = {
    feedId: v.feed_id,
    slot: BigInt(v.slot),
    seqNo: BigInt(v.seq_no),
    originTsMs: BigInt(v.origin_ts_ms),
    payloadKind: v.payload_kind,
    payload,
    originPubkey: v.origin_pubkey,
    originSig: frameSig,
    flags: v.flags,
  };
  verifySignedFrameOriginSig(frame, [v.origin_pubkey]);
  assert.throws(() =>
    verifySignedFrameOriginSig(
      { ...frame, payload: Buffer.from("TAMPERED" + v.payload_utf8, "utf8") },
      [v.origin_pubkey],
    ),
  );

  // SlotSummary signing bytes + signature
  const root = Buffer.from(v.summary_items_root_hex, "hex");
  const sumBytes = streamSlotSummarySigningBytes(
    v.feed_id,
    BigInt(v.slot),
    BigInt(v.seq_no),
    v.summary_total_items,
    root,
  );
  assert.equal(sumBytes.toString("hex"), v.summary_sign_bytes_hex);
  const sumSig = origin.sign(sumBytes);
  assert.equal(sumSig.toString("hex"), v.summary_sig_hex);
  verifySlotSummaryOriginSig(
    {
      feedId: v.feed_id,
      slot: BigInt(v.slot),
      lastSeqNo: BigInt(v.seq_no),
      totalItems: v.summary_total_items,
      itemsRoot: root,
      originPubkey: v.origin_pubkey,
      originSig: sumSig,
    },
    [v.origin_pubkey],
  );

  // DeliveryReceipt signing message + signature
  const rMsg = streamReceiptSigningMessage(
    v.receipt_session_id,
    v.receipt_node_pubkey,
    v.feed_id,
    BigInt(v.seq_no),
    BigInt(v.receipt_frames_received),
    BigInt(v.receipt_bytes_received),
    BigInt(v.receipt_ts_ms),
  );
  assert.equal(rMsg, v.receipt_sign_msg);
  const rec = client.signDeliveryReceipt(
    v.receipt_session_id,
    v.receipt_node_pubkey,
    v.feed_id,
    BigInt(v.seq_no),
    BigInt(v.receipt_frames_received),
    BigInt(v.receipt_bytes_received),
    BigInt(v.receipt_ts_ms),
  );
  assert.equal(Buffer.from(rec.clientSig).toString("hex"), v.receipt_client_sig_hex);

  // Proto3 wire encoding matches Rust byte-for-byte
  const subWire = encodeStreamClientMessage({
    kind: "subscribe",
    subscribe: SubscribeRequests.geyserFiltered({
      accounts: ["11111111111111111111111111111111"],
      programs: ["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"],
      slots: true,
      transactions: true,
      accountUpdates: true,
      commitment: "confirmed",
    }),
  });
  assert.equal(Buffer.from(subWire).toString("hex"), v.sub_client_msg_hex);

  const srvWire = encodeStreamServerMessage({ kind: "frame", frame });
  assert.equal(Buffer.from(srvWire).toString("hex"), v.frame_server_msg_hex);
  const decoded = decodeStreamServerMessage(srvWire);
  assert.equal(decoded.kind, "frame");
  if (decoded.kind === "frame") {
    assert.equal(decoded.frame.slot, BigInt(v.slot));
    assert.equal(decoded.frame.seqNo, BigInt(v.seq_no));
  }

  const grpcBuf = Buffer.from(encodeGrpcFrame(srvWire));
  const drained = drainGrpcServerMessages(grpcBuf, false);
  assert.equal(drained.messages.length, 1);
  assert.equal(drained.remaining.length, 0);
});

test("shred verification, canonical seq censorship detection, and bounded dedup", () => {
  const leader = EphemeralClientIdentity.fromSeed(Buffer.alloc(32, 0x33));
  const body = Buffer.from("SOLANA_SHRED_ENTRIES_PAYLOAD", "utf8");
  const shred = Buffer.concat([leader.sign(body), body]);
  verifySolanaShredSignature(shred, leader.publicKeyBytes);
  assert.throws(() => verifySolanaShredSignature(Buffer.concat([shred.subarray(0, 65), Buffer.from("X")]), leader.publicKeyBytes));

  const seq = new CanonicalSeqVerifier(true);
  seq.check(1n);
  seq.check(2n);
  assert.throws(() => seq.check(4n));

  const dedup = new BoundedDedup(2);
  assert.equal(dedup.insertIfNew(100n, 1n), true);
  assert.equal(dedup.insertIfNew(100n, 1n), false);
  assert.equal(dedup.insertIfNew(100n, 2n), true);
  assert.equal(dedup.insertIfNew(100n, 3n), true);
  assert.equal(dedup.insertIfNew(100n, 1n), true);
});
