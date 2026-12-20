/**
 * Ephemeral in-memory Ed25519 mTLS identity (zero disk writes), self-signed RFC 8410 Ed25519
 * X.509 certificate generator, SPKI node pinning, SignedFrame/SlotSummary verification, and
 * Solana leader shred Ed25519 verification using Node.js built-in `node:crypto`.
 */

import crypto from "node:crypto";
import type { DeliveryReceiptMsg, SignedFrame, SlotSummary } from "./proto.js";

export const STREAM_POP_SIGNING_DOMAIN = "pipe-solana-stream-pop-v1\n";
export const STREAM_RECEIPT_SIGNING_DOMAIN = "pipe-edge-stream-receipt-v1\n";
export const STREAM_FRAME_SIGNING_DOMAIN = "pipe-edge-stream-frame-v1\n";
export const STREAM_SLOT_SUMMARY_SIGNING_DOMAIN = "pipe-edge-stream-slot-v1\n";

// PKCS#8 DER prefix for a raw 32-byte Ed25519 private seed (RFC 8410)
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
// SubjectPublicKeyInfo DER prefix for a raw 32-byte Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function extractEd25519SpkiPubkey(certDer: Uint8Array): Buffer | null {
  const buf = Buffer.from(certDer);
  const idx = buf.indexOf(ED25519_SPKI_PREFIX);
  if (idx < 0 || idx + ED25519_SPKI_PREFIX.length + 32 > buf.length) {
    return null;
  }
  return buf.subarray(idx + ED25519_SPKI_PREFIX.length, idx + ED25519_SPKI_PREFIX.length + 32);
}

export function streamPopSigningMessage(clientPubkeyHex: string, tsUnix: bigint | number): string {
  return `${STREAM_POP_SIGNING_DOMAIN}${clientPubkeyHex.toLowerCase()}\n${tsUnix.toString()}`;
}

export function streamReceiptSigningMessage(
  sessionId: string,
  nodePubkey: string,
  feedId: string,
  seqHighWater: bigint,
  framesReceived: bigint,
  bytesReceived: bigint,
  tsMs: bigint,
): string {
  return `${STREAM_RECEIPT_SIGNING_DOMAIN}${sessionId}\n${nodePubkey.toLowerCase()}\n${feedId}\n${seqHighWater.toString()}\n${framesReceived.toString()}\n${bytesReceived.toString()}\n${tsMs.toString()}`;
}

export function streamFrameSigningBytes(
  feedId: string,
  slot: bigint,
  seqNo: bigint,
  originTsMs: bigint,
  payloadKind: number,
  payload: Uint8Array,
): Buffer {
  const payloadHash = crypto.createHash("sha256").update(payload).digest();
  const header = Buffer.from(`${STREAM_FRAME_SIGNING_DOMAIN}${feedId}\n`, "utf8");
  const meta = Buffer.alloc(28);
  meta.writeBigUInt64BE(slot, 0);
  meta.writeBigUInt64BE(seqNo, 8);
  meta.writeBigInt64BE(originTsMs, 16);
  meta.writeUInt32BE(payloadKind >>> 0, 24);
  return Buffer.concat([header, meta, payloadHash]);
}

export function streamSlotSummarySigningBytes(
  feedId: string,
  slot: bigint,
  lastSeqNo: bigint,
  totalItems: number,
  itemsRoot: Uint8Array,
): Buffer {
  if (itemsRoot.length !== 32) throw new Error("itemsRoot must be 32 bytes");
  const header = Buffer.from(`${STREAM_SLOT_SUMMARY_SIGNING_DOMAIN}${feedId}\n`, "utf8");
  const meta = Buffer.alloc(20);
  meta.writeBigUInt64BE(slot, 0);
  meta.writeBigUInt64BE(lastSeqNo, 8);
  meta.writeUInt32BE(totalItems >>> 0, 16);
  return Buffer.concat([header, meta, Buffer.from(itemsRoot)]);
}

const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

export function verifyEd25519Strict(
  pubkey32: Uint8Array,
  sig64: Uint8Array,
  message: Uint8Array,
): void {
  if (pubkey32.length !== 32 || sig64.length !== 64) {
    throw new Error("Ed25519 pubkey must be 32 bytes and signature 64 bytes");
  }
  // Canonical scalar check S < L (rejects malleable signatures).
  let s = 0n;
  for (let i = 63; i >= 32; i--) {
    s = (s << 8n) | BigInt(sig64[i]);
  }
  if (s >= ED25519_L) {
    throw new Error("non-canonical Ed25519 signature scalar S >= L");
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkey32)]);
  const pubKeyObj = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
  const ok = crypto.verify(null, message, pubKeyObj, sig64);
  if (!ok) {
    throw new Error("Ed25519 signature verification failed");
  }
}

export function verifySignedFrameOriginSig(
  frame: SignedFrame,
  trustedOriginPubkeys?: Iterable<string>,
): void {
  const pkNorm = frame.originPubkey.trim().toLowerCase();
  if (trustedOriginPubkeys) {
    const allowed = new Set(
      Array.from(trustedOriginPubkeys)
        .map((k) => k.trim().toLowerCase())
        .filter(Boolean),
    );
    if (allowed.size > 0 && !allowed.has(pkNorm)) {
      throw new Error(`untrusted origin_pubkey '${pkNorm}'`);
    }
  }
  const msg = streamFrameSigningBytes(
    frame.feedId,
    frame.slot,
    frame.seqNo,
    frame.originTsMs,
    frame.payloadKind,
    frame.payload,
  );
  verifyEd25519Strict(Buffer.from(pkNorm, "hex"), frame.originSig, msg);
}

export function verifySlotSummaryOriginSig(
  summary: SlotSummary,
  trustedOriginPubkeys?: Iterable<string>,
): void {
  const pkNorm = summary.originPubkey.trim().toLowerCase();
  if (trustedOriginPubkeys) {
    const allowed = new Set(
      Array.from(trustedOriginPubkeys)
        .map((k) => k.trim().toLowerCase())
        .filter(Boolean),
    );
    if (allowed.size > 0 && !allowed.has(pkNorm)) {
      throw new Error(`untrusted origin_pubkey '${pkNorm}'`);
    }
  }
  const msg = streamSlotSummarySigningBytes(
    summary.feedId,
    summary.slot,
    summary.lastSeqNo,
    summary.totalItems,
    summary.itemsRoot,
  );
  verifyEd25519Strict(Buffer.from(pkNorm, "hex"), summary.originSig, msg);
}

export function verifySolanaShredSignature(
  shredBytes: Uint8Array,
  leaderPubkey32: Uint8Array,
): void {
  if (shredBytes.length <= 64) {
    throw new Error("Solana shred payload too short (< 65 bytes)");
  }
  verifyEd25519Strict(leaderPubkey32, shredBytes.subarray(0, 64), shredBytes.subarray(64));
}

// Minimal DER helpers to mint a valid self-signed RFC 8410 Ed25519 X.509 client cert purely in RAM.
function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function formatUtcTime(d: Date): Buffer {
  const pad = (n: number) => n.toString().padStart(2, "0");
  const yy = (d.getUTCFullYear() % 100).toString().padStart(2, "0");
  const s = `${yy}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(s, "ascii"));
}

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

export class EphemeralClientIdentity {
  readonly privateKey: crypto.KeyObject;
  readonly publicKeyBytes: Buffer;
  readonly pubkeyHex: string;
  readonly certPem: string;
  readonly keyPem: string;

  private constructor(seed: Buffer) {
    if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
    const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    this.privateKey = crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
    const spki = crypto
      .createPublicKey(this.privateKey)
      .export({ format: "der", type: "spki" }) as Buffer;
    this.publicKeyBytes = Buffer.from(spki.subarray(spki.length - 32));
    this.pubkeyHex = this.publicKeyBytes.toString("hex");
    this.keyPem = toPem("PRIVATE KEY", pkcs8);
    this.certPem = this.buildSelfSignedCertPem(spki);
  }

  static generate(): EphemeralClientIdentity {
    return new EphemeralClientIdentity(crypto.randomBytes(32));
  }

  static fromSeed(seed: Uint8Array): EphemeralClientIdentity {
    return new EphemeralClientIdentity(Buffer.from(seed));
  }

  sign(message: Uint8Array): Buffer {
    return crypto.sign(null, message, this.privateKey);
  }

  signPop(tsUnix: bigint | number): string {
    const msg = Buffer.from(streamPopSigningMessage(this.pubkeyHex, tsUnix), "utf8");
    return this.sign(msg).toString("hex");
  }

  signDeliveryReceipt(
    sessionId: string,
    nodePubkey: string,
    feedId: string,
    seqHighWater: bigint,
    framesReceived: bigint,
    bytesReceived: bigint,
    tsMs: bigint,
  ): DeliveryReceiptMsg {
    const nodeNorm = nodePubkey.trim().toLowerCase();
    const msg = Buffer.from(
      streamReceiptSigningMessage(
        sessionId,
        nodeNorm,
        feedId,
        seqHighWater,
        framesReceived,
        bytesReceived,
        tsMs,
      ),
      "utf8",
    );
    return {
      sessionId,
      nodePubkey: nodeNorm,
      feedId,
      seqHighWater,
      framesReceived,
      bytesReceived,
      tsMs,
      clientSig: this.sign(msg),
    };
  }

  private buildSelfSignedCertPem(spkiDer: Buffer): string {
    const version = derTlv(0xa0, derTlv(0x02, Buffer.from([0x02]))); // v3
    const serialBytes = crypto.randomBytes(16);
    serialBytes[0] &= 0x7f;
    if (serialBytes[0] === 0) serialBytes[0] = 1;
    const serial = derTlv(0x02, serialBytes);
    const sigAlg = Buffer.from("300506032b6570", "hex"); // Ed25519
    // Subject / Issuer: CN=pipe-client
    const cnOid = Buffer.from("0603550403", "hex");
    const cnVal = derTlv(0x0c, Buffer.from("pipe-client", "utf8"));
    const name = derTlv(0x30, derTlv(0x31, derTlv(0x30, Buffer.concat([cnOid, cnVal]))));
    const now = Date.now();
    const validity = derTlv(
      0x30,
      Buffer.concat([
        formatUtcTime(new Date(now - 5 * 60 * 1000)),
        formatUtcTime(new Date(now + 24 * 60 * 60 * 1000)),
      ]),
    );
    const tbs = derTlv(
      0x30,
      Buffer.concat([version, serial, sigAlg, name, validity, name, spkiDer]),
    );
    const sig = this.sign(tbs);
    const sigBitString = derTlv(0x03, Buffer.concat([Buffer.from([0x00]), sig]));
    const certDer = derTlv(0x30, Buffer.concat([tbs, sigAlg, sigBitString]));
    return toPem("CERTIFICATE", certDer);
  }
}
