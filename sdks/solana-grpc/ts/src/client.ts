/**
 * Direct-to-Edge Solana gRPC Streaming Client (TypeScript / Node.js).
 *
 * Uses built-in `node:http2` + `node:tls` with mutual TLS 1.3, exact Ed25519 node SPKI pinning,
 * top-3 startup tip-latency racing, sub-50ms warm-standby hot failover, opt-in dual-stream
 * deduplication, live `updateFilter`, and automatic client-countersigned `DeliveryReceipt`s.
 */

import http2 from "node:http2";
import tls from "node:tls";
import {
  EphemeralClientIdentity,
  extractEd25519SpkiPubkey,
  verifySignedFrameOriginSig,
  verifySlotSummaryOriginSig,
} from "./crypto.js";
import {
  drainGrpcServerMessages,
  encodeGrpcFrame,
  encodeStreamClientMessage,
  GeyserFilter,
  HDR_STREAM_GRANT,
  isCanonicalMonotonicFeed,
  SignedFrame,
  SlotSummary,
  STREAM_ROUTER_PATH,
  StreamClientMessage,
  StreamServerMessage,
  SubscribeRequest,
  ZstdDecompressor,
} from "./proto.js";

const DEDUP_WINDOW_CAP = 16384;

export interface EdgeNodeCandidate {
  node_pubkey: string;
  region: string;
  edge_ip: string;
  edge_port: number;
  rtt_ms?: number | null;
  upstream_pop?: string;
}

export interface StreamSessionGrant {
  v: number;
  session_id: string;
  client_pubkey: string;
  allowed_nodes: string[];
  allowed_feeds: string[];
  max_streams: number;
  max_bytes: number;
  dual_stream: boolean;
  issued_at_ms: number;
  expires_at_ms: number;
  witness_id: string;
  public_key_hex: string;
  signature_hex: string;
  pq_signature?: {
    algorithm: string;
    pubkey_hex: string;
    signature_hex: string;
  };
}

export interface SessionEnrollmentResponse {
  grant: StreamSessionGrant;
  nodes: EdgeNodeCandidate[];
  gateway_fallback_url?: string;
  trusted_origin_pubkeys?: string[];
}

export interface PipeSolanaStreamConfig {
  apiKey: string;
  latticeUrl?: string;
  region?: string;
  trustedOriginPubkeys?: string[];
  dualStream?: boolean;
  wantZstd?: boolean;
  connectTimeoutMs?: number;
  receiptIntervalBytes?: number;
}

export type StreamEvent =
  | { kind: "frame"; frame: SignedFrame; nodePubkey: string }
  | { kind: "slot_summary"; summary: SlotSummary; nodePubkey: string }
  | { kind: "failover"; fromNode: string; toNode: string; reason: string };

export class BoundedDedup {
  private readonly seen = new Set<string>();
  private readonly order: string[] = [];

  constructor(private readonly cap = DEDUP_WINDOW_CAP) {}

  insertIfNew(slot: bigint, seqNo: bigint): boolean {
    const key = `${slot.toString()}:${seqNo.toString()}`;
    if (this.seen.has(key)) return false;
    this.seen.add(key);
    this.order.push(key);
    if (this.order.length > this.cap) {
      const old = this.order.shift();
      if (old) this.seen.delete(old);
    }
    return true;
  }
}

export class CanonicalSeqVerifier {
  private lastSeq: bigint | null = null;
  constructor(private readonly canonical: boolean) {}

  check(seqNo: bigint): void {
    if (!this.canonical) return;
    if (this.lastSeq !== null && seqNo !== this.lastSeq + 1n) {
      throw new Error(
        `non-monotonic seq_no gap detected (expected ${(this.lastSeq + 1n).toString()}, got ${seqNo.toString()})`,
      );
    }
    this.lastSeq = seqNo;
  }
}

export function encodeGrantHeader(grant: StreamSessionGrant): string {
  return Buffer.from(JSON.stringify(grant), "utf8").toString("base64url");
}

export async function enrollStreamSession(
  latticeUrl: string,
  apiKey: string,
  identity: EphemeralClientIdentity,
  region?: string,
  dualStream = false,
): Promise<SessionEnrollmentResponse> {
  if (!apiKey.trim()) throw new Error("apiKey must not be empty");
  const nowUnix = Math.floor(Date.now() / 1000);
  const body: Record<string, unknown> = {
    client_pubkey: identity.pubkeyHex,
    pop_ts_unix: nowUnix,
    pop_sig_hex: identity.signPop(nowUnix),
    dual_stream: dualStream,
  };
  if (region?.trim()) body.region = region.trim();

  const url = `${latticeUrl.replace(/\/+$/, "")}/v1/solana/stream/session`;
  const resp = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey.trim()}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    throw new Error(`Lattice session enrollment failed HTTP ${resp.status}: ${await resp.text()}`);
  }
  return (await resp.json()) as SessionEnrollmentResponse;
}

interface LiveNodeLink {
  node: EdgeNodeCandidate;
  session: http2.ClientHttp2Session;
  stream: http2.ClientHttp2Stream;
  tipScoreMs: number;
  edgeRttMs: number;
  headSlot: bigint;
  zstdEnabled: boolean;
  earlyQueue: Array<{ msg: StreamServerMessage; wireBytes: number }>;
  onMessage: (cb: (msg: StreamServerMessage, wireBytes: number) => void) => void;
  onErrorOrClose: (cb: (reason: string) => void) => void;
  sendClientMsg: (msg: StreamClientMessage) => void;
  close: () => void;
}

async function tryLoadZstd(): Promise<ZstdDecompressor | undefined> {
  try {
    const mod = (await import("fzstd")) as { decompress: ZstdDecompressor };
    return mod.decompress;
  } catch {
    return undefined;
  }
}

async function dialPinnedNode(
  node: EdgeNodeCandidate,
  grant: StreamSessionGrant,
  identity: EphemeralClientIdentity,
  subReq: SubscribeRequest,
  connectTimeoutMs: number,
  zstdDecompress?: ZstdDecompressor,
): Promise<LiveNodeLink> {
  const expectedPk = Buffer.from(node.node_pubkey.trim().toLowerCase(), "hex");
  const host = node.edge_ip.replace(/^\[|\]$/g, "");
  const authority = host.includes(":") ? `[${host}]:${node.edge_port}` : `${host}:${node.edge_port}`;
  const wantZstd = Boolean(subReq.wantZstd && zstdDecompress);

  return await new Promise<LiveNodeLink>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`timeout connecting to Pipe Edge node ${authority}`));
    }, connectTimeoutMs);

    const session = http2.connect(`https://${authority}`, {
      createConnection: () =>
        tls.connect({
          host,
          port: node.edge_port,
          minVersion: "TLSv1.3",
          ALPNProtocols: ["h2"],
          cert: identity.certPem,
          key: identity.keyPem,
          rejectUnauthorized: false, // Enforced strictly by exact Ed25519 SPKI pin below!
          checkServerIdentity: () => undefined,
        }),
    });

    session.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    session.once("connect", (_sess, socket) => {
      const tlsSock = socket as tls.TLSSocket;
      const peerCert = tlsSock.getPeerCertificate(false);
      const peerPk = peerCert?.raw ? extractEd25519SpkiPubkey(peerCert.raw) : null;
      if (!peerPk || !peerPk.equals(expectedPk)) {
        clearTimeout(timer);
        session.destroy();
        reject(new Error(`node SPKI pin mismatch for ${authority} (possible MITM)`));
        return;
      }

      const stream = session.request(
        {
          ":method": "POST",
          ":path": STREAM_ROUTER_PATH,
          "content-type": "application/grpc",
          te: "trailers",
          "grpc-accept-encoding": wantZstd ? "zstd,identity" : "identity",
          [HDR_STREAM_GRANT]: encodeGrantHeader(grant),
        },
        { endStream: false },
      );

      let zstdEnabled = false;
      let buf: Buffer = Buffer.alloc(0);
      const earlyQueue: Array<{ msg: StreamServerMessage; wireBytes: number }> = [];
      let msgCb: ((msg: StreamServerMessage, wireBytes: number) => void) | null = null;
      let errCb: ((reason: string) => void) | null = null;
      let settled = false;
      const pingSentAt = Date.now();

      const finishProbe = (edgeRttMs: number, originLagMs: number, headSlot: bigint) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({
          node,
          session,
          stream,
          tipScoreMs: edgeRttMs + Math.max(0, originLagMs),
          edgeRttMs,
          headSlot,
          zstdEnabled,
          earlyQueue,
          onMessage: (cb) => {
            msgCb = cb;
            while (earlyQueue.length > 0) {
              const item = earlyQueue.shift()!;
              cb(item.msg, item.wireBytes);
            }
          },
          onErrorOrClose: (cb) => {
            errCb = cb;
          },
          sendClientMsg: (msg) => {
            const wire = encodeGrpcFrame(encodeStreamClientMessage(msg));
            stream.write(wire);
          },
          close: () => {
            try {
              stream.close();
              session.close();
            } catch {
              // ignore teardown errors
            }
          },
        });
      };

      stream.on("response", (headers) => {
        const gs = headers["grpc-status"];
        if (gs && String(gs) !== "0") {
          const gm = String(headers["grpc-message"] ?? "gRPC error");
          const errMsg = `node rejected stream grpc-status=${gs}: ${gm}`;
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            session.destroy();
            reject(new Error(errMsg));
          } else {
            errCb?.(errMsg);
          }
          return;
        }
        zstdEnabled = String(headers["grpc-encoding"] ?? "").trim().toLowerCase() === "zstd";
      });

      stream.on("data", (chunk: Buffer) => {
        try {
          buf = Buffer.concat([buf, chunk]);
          const res = drainGrpcServerMessages(buf, zstdEnabled, zstdDecompress);
          buf = res.remaining;
          for (const item of res.messages) {
            if (!settled && item.msg.kind === "pong" && item.msg.pong.id === 1n) {
              const rtt = Math.max(1, Date.now() - pingSentAt);
              finishProbe(rtt, Number(item.msg.pong.originLagMs), item.msg.pong.headSlot);
              continue;
            }
            if (msgCb) msgCb(item.msg, item.wireBytes);
            else earlyQueue.push(item);
          }
        } catch (err) {
          const reason = err instanceof Error ? err.message : String(err);
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            session.destroy();
            reject(err);
          } else {
            errCb?.(reason);
          }
        }
      });

      stream.on("error", (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        } else {
          errCb?.(err.message);
        }
      });

      stream.on("close", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error("stream closed during probe"));
        } else {
          errCb?.("remote stream closed");
        }
      });

      const subWire = encodeGrpcFrame(
        encodeStreamClientMessage({ kind: "subscribe", subscribe: { ...subReq, wantZstd } }),
      );
      const pingWire = encodeGrpcFrame(
        encodeStreamClientMessage({
          kind: "ping",
          ping: { id: 1n, clientTsMs: BigInt(Date.now()) },
        }),
      );
      stream.write(Buffer.concat([Buffer.from(subWire), Buffer.from(pingWire)]));
    });
  });
}

export class PipeStreamHandle implements AsyncIterable<StreamEvent> {
  private readonly queue: StreamEvent[] = [];
  private waiter: ((res: IteratorResult<StreamEvent>) => void) | null = null;
  private closed = false;
  private readonly dedup = new BoundedDedup();
  private primarySeq: CanonicalSeqVerifier;
  private standbySeq: CanonicalSeqVerifier;
  private readonly bytesByNode = new Map<string, bigint>();
  private readonly receiptedByNode = new Map<string, bigint>();
  private readonly framesByNode = new Map<string, bigint>();
  private readonly seqHwByNode = new Map<string, bigint>();
  private readonly feedByNode = new Map<string, string>();

  constructor(
    private primary: LiveNodeLink,
    private standby: LiveNodeLink | null,
    private readonly identity: EphemeralClientIdentity,
    private readonly grant: StreamSessionGrant,
    private readonly subReq: SubscribeRequest,
    private readonly trustedOrigins: Set<string>,
    private readonly dualStream: boolean,
    private readonly receiptIntervalBytes: bigint,
  ) {
    const mono = isCanonicalMonotonicFeed(subReq.feedKind);
    this.primarySeq = new CanonicalSeqVerifier(mono);
    this.standbySeq = new CanonicalSeqVerifier(mono);
    this.attachLink(this.primary, true);
    if (this.standby) this.attachLink(this.standby, false);
  }

  private push(ev: StreamEvent): void {
    if (this.closed) return;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w({ value: ev, done: false });
    } else {
      this.queue.push(ev);
    }
  }

  private maybeSendReceipt(link: LiveNodeLink, force = false): void {
    const pk = link.node.node_pubkey;
    const feedId = this.feedByNode.get(pk);
    const total = this.bytesByNode.get(pk) ?? 0n;
    const prev = this.receiptedByNode.get(pk) ?? 0n;
    if (!feedId || total <= prev) return;
    if (!force && total - prev < this.receiptIntervalBytes) return;
    const rec = this.identity.signDeliveryReceipt(
      this.grant.session_id,
      pk,
      feedId,
      this.seqHwByNode.get(pk) ?? 0n,
      this.framesByNode.get(pk) ?? 0n,
      total,
      BigInt(Date.now()),
    );
    link.sendClientMsg({ kind: "receipt", receipt: rec });
    this.receiptedByNode.set(pk, total);
  }

  private triggerFailover(reason: string): void {
    if (this.closed) return;
    const failedPk = this.primary.node.node_pubkey;
    this.primary.close();
    if (this.standby) {
      const promoted = this.standby;
      this.standby = null;
      this.primary = promoted;
      this.primarySeq = this.standbySeq;
      this.standbySeq = new CanonicalSeqVerifier(isCanonicalMonotonicFeed(this.subReq.feedKind));
      this.attachLink(this.primary, true);
      this.push({
        kind: "failover",
        fromNode: failedPk,
        toNode: promoted.node.node_pubkey,
        reason,
      });
    } else {
      this.close();
    }
  }

  private attachLink(link: LiveNodeLink, isPrimary: boolean): void {
    const pk = link.node.node_pubkey;
    const seqVer = () => (isPrimary ? this.primarySeq : this.standbySeq);

    link.onMessage((msg, wireBytes) => {
      if (this.closed) return;
      try {
        if (msg.kind === "frame") {
          verifySignedFrameOriginSig(msg.frame, this.trustedOrigins);
          seqVer().check(msg.frame.seqNo);
          if (msg.frame.feedId) this.feedByNode.set(pk, msg.frame.feedId);
          const prevHw = this.seqHwByNode.get(pk) ?? 0n;
          if (msg.frame.seqNo > prevHw) this.seqHwByNode.set(pk, msg.frame.seqNo);
          this.framesByNode.set(pk, (this.framesByNode.get(pk) ?? 0n) + 1n);
          this.bytesByNode.set(pk, (this.bytesByNode.get(pk) ?? 0n) + BigInt(wireBytes));
          this.maybeSendReceipt(link);
          if ((isPrimary || this.dualStream) && this.dedup.insertIfNew(msg.frame.slot, msg.frame.seqNo)) {
            this.push({ kind: "frame", frame: msg.frame, nodePubkey: pk });
          }
        } else if (msg.kind === "slot_summary") {
          verifySlotSummaryOriginSig(msg.summary, this.trustedOrigins);
          if (isPrimary || this.dualStream) {
            this.push({ kind: "slot_summary", summary: msg.summary, nodePubkey: pk });
          }
        } else if (msg.kind === "error" && msg.error.fatal) {
          throw new Error(`node fatal error ${msg.error.code}: ${msg.error.message}`);
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        if (isPrimary) this.triggerFailover(reason);
        else {
          link.close();
          if (this.standby === link) this.standby = null;
        }
      }
    });

    link.onErrorOrClose((reason) => {
      if (this.closed) return;
      if (isPrimary && this.primary === link) this.triggerFailover(reason);
      else if (this.standby === link) {
        link.close();
        this.standby = null;
      }
    });
  }

  updateFilter(filter: GeyserFilter): void {
    this.subReq.filter = filter;
    const msg: StreamClientMessage = { kind: "filter_update", filter };
    this.primary.sendClientMsg(msg);
    this.standby?.sendClientMsg(msg);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.maybeSendReceipt(this.primary, true);
    if (this.standby) this.maybeSendReceipt(this.standby, true);
    this.primary.close();
    this.standby?.close();
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w({ value: undefined as unknown as StreamEvent, done: true });
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<StreamEvent> {
    return {
      next: (): Promise<IteratorResult<StreamEvent>> => {
        if (this.queue.length > 0) {
          return Promise.resolve({ value: this.queue.shift()!, done: false });
        }
        if (this.closed) {
          return Promise.resolve({ value: undefined as unknown as StreamEvent, done: true });
        }
        return new Promise((resolve) => {
          this.waiter = resolve;
        });
      },
    };
  }
}

export class PipeSolanaStreamClient {
  private readonly trustedOrigins: Set<string>;
  private readonly dualStream: boolean;
  private readonly connectTimeoutMs: number;
  private readonly receiptIntervalBytes: bigint;

  constructor(
    readonly identity: EphemeralClientIdentity,
    readonly enrollment: SessionEnrollmentResponse,
    cfg: PipeSolanaStreamConfig,
  ) {
    this.trustedOrigins = new Set(
      [...(cfg.trustedOriginPubkeys ?? []), ...(enrollment.trusted_origin_pubkeys ?? [])]
        .map((k) => k.trim().toLowerCase())
        .filter(Boolean),
    );
    this.dualStream = Boolean(cfg.dualStream && enrollment.grant.dual_stream);
    this.connectTimeoutMs = cfg.connectTimeoutMs ?? 5000;
    this.receiptIntervalBytes = BigInt(cfg.receiptIntervalBytes ?? 1024 * 1024);
  }

  static async connect(cfg: PipeSolanaStreamConfig): Promise<PipeSolanaStreamClient> {
    const identity = EphemeralClientIdentity.generate();
    const enrollment = await enrollStreamSession(
      cfg.latticeUrl ?? "https://api.pipe.network",
      cfg.apiKey,
      identity,
      cfg.region,
      Boolean(cfg.dualStream),
    );
    return new PipeSolanaStreamClient(identity, enrollment, cfg);
  }

  async subscribe(req: SubscribeRequest): Promise<PipeStreamHandle> {
    const candidates = this.enrollment.nodes.slice(0, 3);
    if (candidates.length === 0) {
      throw new Error("no Pipe Edge nodes returned by Lattice session enrollment");
    }
    const zstdDecompress = req.wantZstd !== false ? await tryLoadZstd() : undefined;
    const settled = await Promise.allSettled(
      candidates.map((cand, idx) =>
        dialPinnedNode(
          cand,
          this.enrollment.grant,
          this.identity,
          { ...req, streamSlot: idx },
          this.connectTimeoutMs,
          zstdDecompress,
        ),
      ),
    );
    const links = settled
      .filter((r): r is PromiseFulfilledResult<LiveNodeLink> => r.status === "fulfilled")
      .map((r) => r.value);
    if (links.length === 0) {
      const firstErr = settled.find((r): r is PromiseRejectedResult => r.status === "rejected");
      throw new Error(`all candidate Pipe Edge nodes failed: ${firstErr?.reason}`);
    }
    links.sort((a, b) => {
      if (a.tipScoreMs !== b.tipScoreMs) return a.tipScoreMs - b.tipScoreMs;
      if (a.headSlot !== b.headSlot) return a.headSlot > b.headSlot ? -1 : 1;
      return a.edgeRttMs - b.edgeRttMs;
    });
    const primary = links[0];
    const standby = links[1] ?? null;
    for (const extra of links.slice(2)) extra.close();

    return new PipeStreamHandle(
      primary,
      standby,
      this.identity,
      this.enrollment.grant,
      req,
      this.trustedOrigins,
      this.dualStream && standby !== null,
      this.receiptIntervalBytes,
    );
  }
}
