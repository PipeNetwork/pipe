/**
 * Canonical Proto3 wire codec matching `/proto/pipe_edge_stream.proto` + bounded zstd/identity
 * gRPC framing (`MAX_GRPC_FRAME_BYTES = 16 MiB` zip-bomb guard).
 */

export const STREAM_ROUTER_PATH = "/pipe.edge.v1.StreamRouter/Subscribe";
export const HDR_STREAM_GRANT = "x-pipe-stream-grant";
export const MAX_GRPC_FRAME_BYTES = 16 * 1024 * 1024;

export const PAYLOAD_KIND_SHRED = 1;
export const PAYLOAD_KIND_TRADER_SIGNAL = 2;
export const PAYLOAD_KIND_GEYSER_UPDATE = 3;

export const FRAME_FLAG_FILTERED_SUBSET = 0x01;
export const FRAME_FLAG_LEADER_SIGNED_SHRED = 0x02;

export interface GeyserFilter {
  accounts?: string[];
  programs?: string[];
  owners?: string[];
  slots?: boolean;
  transactions?: boolean;
  accountUpdates?: boolean;
  blocks?: boolean;
  includeVotes?: boolean;
  includeFailed?: boolean;
  commitment?: string;
}

export interface SubscribeRequest {
  feedKind: "shredstream" | "trader_signals" | "geyser_shared" | "geyser_filtered" | string;
  upstreamPath?: string;
  initialSubscribePayload?: Uint8Array;
  filter?: GeyserFilter;
  fromSlot?: bigint;
  wantZstd?: boolean;
  streamSlot?: number;
}

export const SubscribeRequests = {
  shredstream(): SubscribeRequest {
    return {
      feedKind: "shredstream",
      upstreamPath: "/shredstream.ShredstreamProxy/SubscribeEntries",
      wantZstd: true,
    };
  },
  traderSignals(): SubscribeRequest {
    return {
      feedKind: "trader_signals",
      upstreamPath: "/pipe.trader.v1.PipeTraderSignals/Subscribe",
      wantZstd: true,
    };
  },
  geyserShared(): SubscribeRequest {
    return {
      feedKind: "geyser_shared",
      upstreamPath: "/geyser.Geyser/Subscribe",
      wantZstd: true,
    };
  },
  geyserFiltered(filter: GeyserFilter): SubscribeRequest {
    return {
      feedKind: "geyser_filtered",
      upstreamPath: "/geyser.Geyser/Subscribe",
      filter,
      wantZstd: true,
    };
  },
};

export function isCanonicalMonotonicFeed(feedKind: string): boolean {
  return feedKind.trim().toLowerCase() !== "geyser_filtered";
}

export interface PingMsg {
  id: bigint;
  clientTsMs: bigint;
}

export interface DeliveryReceiptMsg {
  sessionId: string;
  nodePubkey: string;
  feedId: string;
  seqHighWater: bigint;
  framesReceived: bigint;
  bytesReceived: bigint;
  tsMs: bigint;
  clientSig: Uint8Array;
}

export type StreamClientMessage =
  | { kind: "subscribe"; subscribe: SubscribeRequest }
  | { kind: "filter_update"; filter: GeyserFilter }
  | { kind: "ping"; ping: PingMsg }
  | { kind: "receipt"; receipt: DeliveryReceiptMsg };

export interface SignedFrame {
  feedId: string;
  slot: bigint;
  seqNo: bigint;
  originTsMs: bigint;
  payloadKind: number;
  payload: Uint8Array;
  originPubkey: string;
  originSig: Uint8Array;
  flags: number;
}

export interface PongMsg {
  id: bigint;
  clientTsMs: bigint;
  nodeTsMs: bigint;
  headSlot: bigint;
  originLagMs: bigint;
}

export interface SlotSummary {
  feedId: string;
  slot: bigint;
  lastSeqNo: bigint;
  totalItems: number;
  itemsRoot: Uint8Array;
  originPubkey: string;
  originSig: Uint8Array;
}

export interface StreamErrorMsg {
  code: number;
  message: string;
  fatal: boolean;
}

export type StreamServerMessage =
  | { kind: "frame"; frame: SignedFrame }
  | { kind: "pong"; pong: PongMsg }
  | { kind: "slot_summary"; summary: SlotSummary }
  | { kind: "error"; error: StreamErrorMsg };

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8", { fatal: true });

class PbWriter {
  private chunks: Uint8Array[] = [];

  varint(val: bigint): void {
    let v = BigInt.asUintN(64, val);
    const out: number[] = [];
    while (true) {
      const b = Number(v & 0x7fn);
      v >>= 7n;
      if (v === 0n) {
        out.push(b);
        break;
      }
      out.push(b | 0x80);
    }
    this.chunks.push(Uint8Array.from(out));
  }

  tag(field: number, wireType: number): void {
    this.varint((BigInt(field) << 3n) | BigInt(wireType));
  }

  bytes(field: number, data?: Uint8Array): void {
    if (!data || data.length === 0) return;
    this.tag(field, 2);
    this.varint(BigInt(data.length));
    this.chunks.push(data);
  }

  str(field: number, s?: string): void {
    if (!s) return;
    this.bytes(field, utf8Enc.encode(s));
  }

  submsg(field: number, sub: Uint8Array): void {
    this.tag(field, 2);
    this.varint(BigInt(sub.length));
    this.chunks.push(sub);
  }

  u64(field: number, v?: bigint): void {
    if (!v || v === 0n) return;
    this.tag(field, 0);
    this.varint(v);
  }

  u32(field: number, v?: number): void {
    if (!v) return;
    this.tag(field, 0);
    this.varint(BigInt(v >>> 0));
  }

  bool(field: number, v?: boolean): void {
    if (!v) return;
    this.tag(field, 0);
    this.chunks.push(Uint8Array.of(1));
  }

  finish(): Uint8Array {
    let total = 0;
    for (const c of this.chunks) total += c.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of this.chunks) {
      out.set(c, offset);
      offset += c.length;
    }
    return out;
  }
}

class PbReader {
  pos = 0;
  constructor(private readonly data: Uint8Array) {}

  eof(): boolean {
    return this.pos >= this.data.length;
  }

  varint(): bigint {
    let val = 0n;
    let shift = 0n;
    while (this.pos < this.data.length) {
      const b = this.data[this.pos++];
      val |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return val;
      shift += 7n;
      if (shift >= 64n) throw new Error("protobuf varint overflow");
    }
    throw new Error("truncated protobuf varint");
  }

  lenDelim(): Uint8Array {
    const len = Number(this.varint());
    const end = this.pos + len;
    if (len < 0 || end > this.data.length) {
      throw new Error("truncated protobuf length-delimited field");
    }
    const slice = this.data.subarray(this.pos, end);
    this.pos = end;
    return slice;
  }

  skip(wt: number): void {
    if (wt === 0) {
      this.varint();
    } else if (wt === 1) {
      if (this.pos + 8 > this.data.length) throw new Error("truncated 64-bit field");
      this.pos += 8;
    } else if (wt === 2) {
      this.lenDelim();
    } else if (wt === 5) {
      if (this.pos + 4 > this.data.length) throw new Error("truncated 32-bit field");
      this.pos += 4;
    } else {
      throw new Error(`unsupported wire type ${wt}`);
    }
  }
}

export function encodeGeyserFilter(f: GeyserFilter): Uint8Array {
  const w = new PbWriter();
  for (const a of f.accounts ?? []) w.str(1, a);
  for (const p of f.programs ?? []) w.str(2, p);
  for (const o of f.owners ?? []) w.str(3, o);
  w.bool(4, f.slots);
  w.bool(5, f.transactions);
  w.bool(6, f.accountUpdates);
  w.bool(7, f.blocks);
  w.bool(8, f.includeVotes);
  w.bool(9, f.includeFailed);
  w.str(10, f.commitment);
  return w.finish();
}

export function encodeStreamClientMessage(msg: StreamClientMessage): Uint8Array {
  const out = new PbWriter();
  switch (msg.kind) {
    case "subscribe": {
      const s = msg.subscribe;
      const w = new PbWriter();
      w.str(1, s.feedKind);
      w.str(2, s.upstreamPath);
      w.bytes(3, s.initialSubscribePayload);
      if (s.filter) w.submsg(4, encodeGeyserFilter(s.filter));
      w.u64(5, s.fromSlot);
      w.bool(6, s.wantZstd);
      w.u32(7, s.streamSlot);
      out.submsg(1, w.finish());
      break;
    }
    case "filter_update": {
      const w = new PbWriter();
      w.submsg(1, encodeGeyserFilter(msg.filter));
      out.submsg(2, w.finish());
      break;
    }
    case "ping": {
      const w = new PbWriter();
      w.u64(1, msg.ping.id);
      w.u64(2, msg.ping.clientTsMs);
      out.submsg(3, w.finish());
      break;
    }
    case "receipt": {
      const r = msg.receipt;
      const w = new PbWriter();
      w.str(1, r.sessionId);
      w.str(2, r.nodePubkey);
      w.str(3, r.feedId);
      w.u64(4, r.seqHighWater);
      w.u64(5, r.framesReceived);
      w.u64(6, r.bytesReceived);
      w.u64(7, r.tsMs);
      w.bytes(8, r.clientSig);
      out.submsg(4, w.finish());
      break;
    }
  }
  return out.finish();
}

export function encodeStreamServerMessage(msg: StreamServerMessage): Uint8Array {
  const out = new PbWriter();
  switch (msg.kind) {
    case "frame": {
      const f = msg.frame;
      const w = new PbWriter();
      w.str(1, f.feedId);
      w.u64(2, f.slot);
      w.u64(3, f.seqNo);
      w.u64(4, f.originTsMs);
      w.u32(5, f.payloadKind);
      w.bytes(6, f.payload);
      w.str(7, f.originPubkey);
      w.bytes(8, f.originSig);
      w.u32(9, f.flags);
      out.submsg(1, w.finish());
      break;
    }
    case "pong": {
      const p = msg.pong;
      const w = new PbWriter();
      w.u64(1, p.id);
      w.u64(2, p.clientTsMs);
      w.u64(3, p.nodeTsMs);
      w.u64(4, p.headSlot);
      w.u64(5, p.originLagMs);
      out.submsg(2, w.finish());
      break;
    }
    case "slot_summary": {
      const s = msg.summary;
      const w = new PbWriter();
      w.str(1, s.feedId);
      w.u64(2, s.slot);
      w.u64(3, s.lastSeqNo);
      w.u32(4, s.totalItems);
      w.bytes(5, s.itemsRoot);
      w.str(6, s.originPubkey);
      w.bytes(7, s.originSig);
      out.submsg(3, w.finish());
      break;
    }
    case "error": {
      const e = msg.error;
      const w = new PbWriter();
      w.u32(1, e.code);
      w.str(2, e.message);
      w.bool(3, e.fatal);
      out.submsg(4, w.finish());
      break;
    }
  }
  return out.finish();
}

export function decodeStreamServerMessage(data: Uint8Array): StreamServerMessage {
  const r = new PbReader(data);
  let parsed: StreamServerMessage | null = null;
  while (!r.eof()) {
    const tag = r.varint();
    const field = Number(tag >> 3n);
    const wt = Number(tag & 7n);
    if (field === 1 && wt === 2) {
      const sr = new PbReader(r.lenDelim());
      const frame: SignedFrame = {
        feedId: "",
        slot: 0n,
        seqNo: 0n,
        originTsMs: 0n,
        payloadKind: 0,
        payload: new Uint8Array(0),
        originPubkey: "",
        originSig: new Uint8Array(0),
        flags: 0,
      };
      while (!sr.eof()) {
        const stag = sr.varint();
        const sf = Number(stag >> 3n);
        const swt = Number(stag & 7n);
        if (sf === 1 && swt === 2) frame.feedId = utf8Dec.decode(sr.lenDelim());
        else if (sf === 2 && swt === 0) frame.slot = sr.varint();
        else if (sf === 3 && swt === 0) frame.seqNo = sr.varint();
        else if (sf === 4 && swt === 0) frame.originTsMs = BigInt.asIntN(64, sr.varint());
        else if (sf === 5 && swt === 0) frame.payloadKind = Number(sr.varint());
        else if (sf === 6 && swt === 2) frame.payload = Uint8Array.from(sr.lenDelim());
        else if (sf === 7 && swt === 2) frame.originPubkey = utf8Dec.decode(sr.lenDelim());
        else if (sf === 8 && swt === 2) frame.originSig = Uint8Array.from(sr.lenDelim());
        else if (sf === 9 && swt === 0) frame.flags = Number(sr.varint());
        else sr.skip(swt);
      }
      parsed = { kind: "frame", frame };
    } else if (field === 2 && wt === 2) {
      const sr = new PbReader(r.lenDelim());
      const pong: PongMsg = { id: 0n, clientTsMs: 0n, nodeTsMs: 0n, headSlot: 0n, originLagMs: 0n };
      while (!sr.eof()) {
        const stag = sr.varint();
        const sf = Number(stag >> 3n);
        const swt = Number(stag & 7n);
        if (sf === 1 && swt === 0) pong.id = BigInt.asIntN(64, sr.varint());
        else if (sf === 2 && swt === 0) pong.clientTsMs = BigInt.asIntN(64, sr.varint());
        else if (sf === 3 && swt === 0) pong.nodeTsMs = BigInt.asIntN(64, sr.varint());
        else if (sf === 4 && swt === 0) pong.headSlot = sr.varint();
        else if (sf === 5 && swt === 0) pong.originLagMs = BigInt.asIntN(64, sr.varint());
        else sr.skip(swt);
      }
      parsed = { kind: "pong", pong };
    } else if (field === 3 && wt === 2) {
      const sr = new PbReader(r.lenDelim());
      const summary: SlotSummary = {
        feedId: "",
        slot: 0n,
        lastSeqNo: 0n,
        totalItems: 0,
        itemsRoot: new Uint8Array(0),
        originPubkey: "",
        originSig: new Uint8Array(0),
      };
      while (!sr.eof()) {
        const stag = sr.varint();
        const sf = Number(stag >> 3n);
        const swt = Number(stag & 7n);
        if (sf === 1 && swt === 2) summary.feedId = utf8Dec.decode(sr.lenDelim());
        else if (sf === 2 && swt === 0) summary.slot = sr.varint();
        else if (sf === 3 && swt === 0) summary.lastSeqNo = sr.varint();
        else if (sf === 4 && swt === 0) summary.totalItems = Number(sr.varint());
        else if (sf === 5 && swt === 2) summary.itemsRoot = Uint8Array.from(sr.lenDelim());
        else if (sf === 6 && swt === 2) summary.originPubkey = utf8Dec.decode(sr.lenDelim());
        else if (sf === 7 && swt === 2) summary.originSig = Uint8Array.from(sr.lenDelim());
        else sr.skip(swt);
      }
      parsed = { kind: "slot_summary", summary };
    } else if (field === 4 && wt === 2) {
      const sr = new PbReader(r.lenDelim());
      const error: StreamErrorMsg = { code: 0, message: "", fatal: false };
      while (!sr.eof()) {
        const stag = sr.varint();
        const sf = Number(stag >> 3n);
        const swt = Number(stag & 7n);
        if (sf === 1 && swt === 0) error.code = Number(sr.varint());
        else if (sf === 2 && swt === 2) error.message = utf8Dec.decode(sr.lenDelim());
        else if (sf === 3 && swt === 0) error.fatal = sr.varint() !== 0n;
        else sr.skip(swt);
      }
      parsed = { kind: "error", error };
    } else {
      r.skip(wt);
    }
  }
  if (!parsed) throw new Error("empty StreamServerMessage");
  return parsed;
}

export function encodeGrpcFrame(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  out[0] = 0;
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint32(1, payload.length, false);
  out.set(payload, 5);
  return out;
}

export type ZstdDecompressor = (input: Uint8Array) => Uint8Array;

export function drainGrpcServerMessages(
  buf: Buffer,
  zstdEnabled: boolean,
  zstdDecompress?: ZstdDecompressor,
): { messages: Array<{ msg: StreamServerMessage; wireBytes: number }>; remaining: Buffer } {
  const messages: Array<{ msg: StreamServerMessage; wireBytes: number }> = [];
  let offset = 0;
  while (buf.length - offset >= 5) {
    const compressed = buf[offset];
    if (compressed > 1 || (compressed === 1 && !zstdEnabled)) {
      throw new Error(`unsupported gRPC compression flag ${compressed}`);
    }
    const len = buf.readUInt32BE(offset + 1);
    if (len > MAX_GRPC_FRAME_BYTES) {
      throw new Error(`gRPC frame length ${len} exceeds ${MAX_GRPC_FRAME_BYTES} cap`);
    }
    const total = 5 + len;
    if (buf.length - offset < total) break;
    let payload: Uint8Array = buf.subarray(offset + 5, offset + total);
    if (compressed === 1) {
      if (!zstdDecompress) {
        throw new Error("install optional dependency 'fzstd' to decode zstd gRPC frames");
      }
      payload = zstdDecompress(payload);
      if (payload.length > MAX_GRPC_FRAME_BYTES) {
        throw new Error("decompressed zstd frame exceeded 16 MiB zip-bomb cap");
      }
    }
    messages.push({ msg: decodeStreamServerMessage(payload), wireBytes: total });
    offset += total;
  }
  return { messages, remaining: buf.subarray(offset) };
}
