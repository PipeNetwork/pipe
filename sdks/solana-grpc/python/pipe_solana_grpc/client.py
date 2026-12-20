"""Direct-to-Edge Solana gRPC Streaming Client (Python async)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
import tempfile
import time
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Deque, Dict, List, Optional, Set, Tuple

from .crypto import (
    EphemeralClientIdentity,
    extract_ed25519_spki_pubkey,
    verify_signed_frame_origin_sig,
    verify_slot_summary_origin_sig,
)
from .proto import (
    FilterUpdate,
    GeyserFilter,
    HDR_STREAM_GRANT,
    PingMsg,
    PongMsg,
    SignedFrame,
    SlotSummary,
    STREAM_ROUTER_PATH,
    StreamErrorMsg,
    SubscribeRequest,
    drain_grpc_server_messages,
    encode_grpc_frame,
    encode_stream_client_message,
)

DEDUP_WINDOW_CAP = 16384


@dataclass
class EdgeNodeCandidate:
    node_pubkey: str
    region: str
    edge_ip: str
    edge_port: int
    rtt_ms: Optional[int] = None
    upstream_pop: str = ""


@dataclass
class SessionEnrollment:
    grant: Dict[str, Any]
    nodes: List[EdgeNodeCandidate]
    gateway_fallback_url: Optional[str] = None
    trusted_origin_pubkeys: List[str] = field(default_factory=list)

    def grant_header_value(self) -> str:
        raw = json.dumps(self.grant, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


@dataclass
class StreamEvent:
    kind: str  # "frame" | "slot_summary" | "failover"
    node_pubkey: str
    frame: Optional[SignedFrame] = None
    slot_summary: Optional[SlotSummary] = None
    failover_from: Optional[str] = None
    failover_reason: Optional[str] = None

    @property
    def slot(self) -> int:
        if self.frame is not None:
            return self.frame.slot
        if self.slot_summary is not None:
            return self.slot_summary.slot
        return 0

    @property
    def seq_no(self) -> int:
        if self.frame is not None:
            return self.frame.seq_no
        if self.slot_summary is not None:
            return self.slot_summary.last_seq_no
        return 0


class BoundedDedup:
    """Bounded deduplication window keyed by (slot, seq_no) for dual-stream racing."""

    def __init__(self, cap: int = DEDUP_WINDOW_CAP) -> None:
        self._cap = cap
        self._seen: Set[Tuple[int, int]] = set()
        self._order: Deque[Tuple[int, int]] = deque()

    def insert_if_new(self, key: Tuple[int, int]) -> bool:
        if key in self._seen:
            return False
        self._seen.add(key)
        self._order.append(key)
        if len(self._order) > self._cap:
            old = self._order.popleft()
            self._seen.discard(old)
        return True


class CanonicalSeqVerifier:
    """Strict monotonic seq_no censorship detector for shared canonical feeds."""

    def __init__(self, canonical_monotonic: bool) -> None:
        self._canonical = canonical_monotonic
        self._last_seq: Optional[int] = None

    def check(self, seq_no: int) -> None:
        if not self._canonical:
            return
        if self._last_seq is not None and seq_no != self._last_seq + 1:
            raise ValueError(
                f"non-monotonic seq_no gap detected (expected {self._last_seq + 1}, got {seq_no})"
            )
        self._last_seq = seq_no


def enroll_stream_session_sync(
    lattice_url: str,
    api_key: str,
    identity: EphemeralClientIdentity,
    region: Optional[str] = None,
    dual_stream: bool = False,
) -> SessionEnrollment:
    """Exchange customer psol_ API key strictly with Lattice for a short-lived mTLS grant."""
    if not api_key.strip():
        raise ValueError("api_key must not be empty")
    now_unix = int(time.time())
    payload: Dict[str, Any] = {
        "client_pubkey": identity.pubkey_hex,
        "pop_ts_unix": now_unix,
        "pop_sig_hex": identity.sign_pop(now_unix),
        "dual_stream": dual_stream,
    }
    if region:
        payload["region"] = region.strip()
    url = f"{lattice_url.rstrip('/')}/v1/solana/stream/session"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    nodes = [
        EdgeNodeCandidate(
            node_pubkey=n["node_pubkey"],
            region=n.get("region", ""),
            edge_ip=n["edge_ip"],
            edge_port=int(n["edge_port"]),
            rtt_ms=n.get("rtt_ms"),
            upstream_pop=n.get("upstream_pop", ""),
        )
        for n in data.get("nodes", [])
    ]
    return SessionEnrollment(
        grant=data["grant"],
        nodes=nodes,
        gateway_fallback_url=data.get("gateway_fallback_url"),
        trusted_origin_pubkeys=data.get("trusted_origin_pubkeys", []),
    )


class _H2EdgeLink:
    """Single mutual TLS 1.3 + HTTP/2 bidi stream to a SPKI-pinned Pipe Edge node."""

    def __init__(
        self,
        node: EdgeNodeCandidate,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        h2_conn: Any,
        stream_id: int,
        zstd_enabled: bool,
        edge_rtt_ms: int,
        origin_lag_ms: int,
        head_slot: int,
        early_msgs: List[Tuple[Any, int]],
    ) -> None:
        self.node = node
        self.reader = reader
        self.writer = writer
        self.h2_conn = h2_conn
        self.stream_id = stream_id
        self.zstd_enabled = zstd_enabled
        self.edge_rtt_ms = edge_rtt_ms
        self.origin_lag_ms = origin_lag_ms
        self.tip_score_ms = edge_rtt_ms + origin_lag_ms
        self.head_slot = head_slot
        self.buf = bytearray()
        self.queue: Deque[Tuple[Any, int]] = deque(early_msgs)
        self.closed = False

    async def send_client_msg(self, msg: Any) -> None:
        wire = encode_grpc_frame(encode_stream_client_message(msg), want_zstd=False)
        self.h2_conn.send_data(self.stream_id, wire, end_stream=False)
        self.writer.write(self.h2_conn.data_to_send())
        await self.writer.drain()

    async def recv_msg(self) -> Optional[Tuple[Any, int]]:
        import h2.events

        while not self.queue:
            if self.closed:
                return None
            chunk = await self.reader.read(65536)
            if not chunk:
                self.closed = True
                return None
            events = self.h2_conn.receive_data(chunk)
            for ev in events:
                if isinstance(ev, h2.events.DataReceived):
                    self.h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    self.buf.extend(ev.data)
                    for item in drain_grpc_server_messages(self.buf, self.zstd_enabled):
                        self.queue.append(item)
                elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                    self.closed = True
            pending = self.h2_conn.data_to_send()
            if pending:
                self.writer.write(pending)
                await self.writer.drain()
        return self.queue.popleft()

    async def close(self) -> None:
        self.closed = True
        try:
            self.writer.close()
        except Exception:
            pass


async def _dial_pinned_h2_node(
    node: EdgeNodeCandidate,
    enrollment: SessionEnrollment,
    identity: EphemeralClientIdentity,
    sub_req: SubscribeRequest,
    connect_timeout: float,
) -> _H2EdgeLink:
    import h2.config
    import h2.connection
    import h2.events

    expected_pk = bytes.fromhex(node.node_pubkey.strip().lower())
    cert_pem, key_pem = identity.generate_self_signed_pem_pair()

    # Load ephemeral client cert into an SSLContext (files unlinked immediately after load).
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Verified strictly by exact Ed25519 SPKI pin below!
    ctx.set_alpn_protocols(["h2"])

    with tempfile.NamedTemporaryFile(delete=False) as cf, tempfile.NamedTemporaryFile(delete=False) as kf:
        cf.write(cert_pem)
        kf.write(key_pem)
        cert_path, key_path = cf.name, kf.name
    try:
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        os.unlink(cert_path)
        os.unlink(key_path)

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(node.edge_ip, node.edge_port, ssl=ctx, server_hostname=""),
        timeout=connect_timeout,
    )
    ssl_obj = writer.get_extra_info("ssl_object")
    peer_der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
    peer_pk = extract_ed25519_spki_pubkey(peer_der) if peer_der else None
    if peer_pk != expected_pk:
        writer.close()
        raise PermissionError(
            f"node SPKI pin mismatch for {node.edge_ip}:{node.edge_port} (possible MITM)"
        )

    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    stream_id = conn.get_next_available_stream_id()
    accept_enc = "zstd,identity" if sub_req.want_zstd else "identity"
    conn.send_headers(
        stream_id,
        [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", f"{node.edge_ip}:{node.edge_port}"),
            (":path", STREAM_ROUTER_PATH),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
            ("grpc-accept-encoding", accept_enc),
            (HDR_STREAM_GRANT, enrollment.grant_header_value()),
        ],
    )
    sub_wire = encode_grpc_frame(encode_stream_client_message(sub_req), want_zstd=False)
    ping_sent = time.monotonic()
    ping_wire = encode_grpc_frame(
        encode_stream_client_message(PingMsg(id=1, client_ts_ms=int(time.time() * 1000))),
        want_zstd=False,
    )
    conn.send_data(stream_id, sub_wire + ping_wire, end_stream=False)
    writer.write(conn.data_to_send())
    await writer.drain()

    zstd_enabled = False
    early_msgs: List[Tuple[Any, int]] = []
    buf = bytearray()
    edge_rtt_ms = 500
    origin_lag_ms = 0
    head_slot = 0
    deadline = time.monotonic() + 2.0

    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        chunk = await asyncio.wait_for(reader.read(65536), timeout=rem)
        if not chunk:
            writer.close()
            raise ConnectionError("edge node closed during probe")
        for ev in conn.receive_data(chunk):
            if isinstance(ev, h2.events.ResponseReceived):
                hdrs = {k.decode().lower(): v.decode() for k, v in ev.headers}
                if hdrs.get("grpc-status") and hdrs["grpc-status"] != "0":
                    writer.close()
                    raise PermissionError(
                        f"node rejected stream grpc-status={hdrs['grpc-status']}: {hdrs.get('grpc-message', '')}"
                    )
                zstd_enabled = hdrs.get("grpc-encoding", "").strip().lower() == "zstd"
            elif isinstance(ev, h2.events.DataReceived):
                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                buf.extend(ev.data)
                for msg, wire_len in drain_grpc_server_messages(buf, zstd_enabled):
                    if isinstance(msg, PongMsg) and msg.id == 1:
                        edge_rtt_ms = max(1, int((time.monotonic() - ping_sent) * 1000))
                        origin_lag_ms = max(0, msg.origin_lag_ms)
                        head_slot = msg.head_slot
                        return _H2EdgeLink(
                            node, reader, writer, conn, stream_id, zstd_enabled,
                            edge_rtt_ms, origin_lag_ms, head_slot, early_msgs,
                        )
                    early_msgs.append((msg, wire_len))
        out = conn.data_to_send()
        if out:
            writer.write(out)
            await writer.drain()

    return _H2EdgeLink(
        node, reader, writer, conn, stream_id, zstd_enabled,
        edge_rtt_ms, origin_lag_ms, head_slot, early_msgs,
    )


class PipeStreamHandle:
    """Async iterator over cryptographically verified Solana stream events."""

    def __init__(
        self,
        primary: _H2EdgeLink,
        standby: Optional[_H2EdgeLink],
        identity: EphemeralClientIdentity,
        enrollment: SessionEnrollment,
        sub_req: SubscribeRequest,
        trusted_origins: Set[str],
        dual_stream: bool,
        receipt_interval_bytes: int = 1024 * 1024,
    ) -> None:
        self._primary = primary
        self._standby = standby
        self._identity = identity
        self._enrollment = enrollment
        self._sub_req = sub_req
        self._trusted_origins = trusted_origins
        self._dual_stream = dual_stream and standby is not None
        self._receipt_interval_bytes = receipt_interval_bytes
        self._dedup = BoundedDedup()
        self._seq_primary = CanonicalSeqVerifier(sub_req.is_canonical_monotonic())
        self._seq_standby = CanonicalSeqVerifier(sub_req.is_canonical_monotonic())
        self._queue: asyncio.Queue[Optional[StreamEvent]] = asyncio.Queue(maxsize=256)
        self._bytes_by_node: Dict[str, int] = {}
        self._receipted_by_node: Dict[str, int] = {}
        self._frames_by_node: Dict[str, int] = {}
        self._seq_hw_by_node: Dict[str, int] = {}
        self._feed_by_node: Dict[str, str] = {}
        self._task = asyncio.create_task(self._run())

    async def update_filter(self, flt: GeyserFilter) -> None:
        self._sub_req.filter = flt
        msg = FilterUpdate(filter=flt)
        await self._primary.send_client_msg(msg)
        if self._standby is not None:
            await self._standby.send_client_msg(msg)

    async def _maybe_send_receipt(self, link: _H2EdgeLink, force: bool = False) -> None:
        pk = link.node.node_pubkey
        feed_id = self._feed_by_node.get(pk, "")
        total_b = self._bytes_by_node.get(pk, 0)
        prev_b = self._receipted_by_node.get(pk, 0)
        if not feed_id or total_b <= prev_b:
            return
        if not force and (total_b - prev_b) < self._receipt_interval_bytes:
            return
        rec = self._identity.sign_delivery_receipt(
            self._enrollment.grant["session_id"],
            pk,
            feed_id,
            self._seq_hw_by_node.get(pk, 0),
            self._frames_by_node.get(pk, 0),
            total_b,
            int(time.time() * 1000),
        )
        await link.send_client_msg(rec)
        self._receipted_by_node[pk] = total_b

    async def _pump_link(
        self,
        link: _H2EdgeLink,
        seq_verifier: CanonicalSeqVerifier,
        is_primary: bool,
    ) -> str:
        pk = link.node.node_pubkey
        while True:
            item = await link.recv_msg()
            if item is None:
                return "remote closed"
            msg, wire_len = item
            if isinstance(msg, SignedFrame):
                verify_signed_frame_origin_sig(msg, self._trusted_origins)
                seq_verifier.check(msg.seq_no)
                if msg.feed_id:
                    self._feed_by_node[pk] = msg.feed_id
                self._seq_hw_by_node[pk] = max(self._seq_hw_by_node.get(pk, 0), msg.seq_no)
                self._frames_by_node[pk] = self._frames_by_node.get(pk, 0) + 1
                self._bytes_by_node[pk] = self._bytes_by_node.get(pk, 0) + wire_len
                await self._maybe_send_receipt(link)
                if (is_primary or self._dual_stream) and self._dedup.insert_if_new((msg.slot, msg.seq_no)):
                    await self._queue.put(StreamEvent(kind="frame", node_pubkey=pk, frame=msg))
            elif isinstance(msg, SlotSummary):
                verify_slot_summary_origin_sig(msg, self._trusted_origins)
                if is_primary or self._dual_stream:
                    await self._queue.put(
                        StreamEvent(kind="slot_summary", node_pubkey=pk, slot_summary=msg)
                    )
            elif isinstance(msg, StreamErrorMsg) and msg.fatal:
                return f"fatal node error {msg.code}: {msg.message}"

    async def _run(self) -> None:
        try:
            while True:
                p_task = asyncio.create_task(self._pump_link(self._primary, self._seq_primary, True))
                s_task = (
                    asyncio.create_task(self._pump_link(self._standby, self._seq_standby, False))
                    if self._standby is not None
                    else None
                )
                tasks = [t for t in (p_task, s_task) if t is not None]
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                if p_task in done:
                    reason = str(p_task.exception() or p_task.result())
                    failed_pk = self._primary.node.node_pubkey
                    await self._primary.close()
                    if self._standby is not None:
                        if s_task is not None and not s_task.done():
                            s_task.cancel()
                        promoted = self._standby
                        self._standby = None
                        self._primary = promoted
                        self._seq_primary = self._seq_standby
                        self._seq_standby = CanonicalSeqVerifier(self._sub_req.is_canonical_monotonic())
                        await self._queue.put(
                            StreamEvent(
                                kind="failover",
                                node_pubkey=promoted.node.node_pubkey,
                                failover_from=failed_pk,
                                failover_reason=reason,
                            )
                        )
                        continue
                    break
                if s_task is not None and s_task in done:
                    if self._standby is not None:
                        await self._standby.close()
                        self._standby = None
        finally:
            await self._queue.put(None)

    def __aiter__(self) -> AsyncIterator[StreamEvent]:
        return self

    async def __anext__(self) -> StreamEvent:
        item = await self._queue.get()
        if item is None:
            raise StopAsyncIteration
        return item

    async def close(self) -> None:
        self._task.cancel()
        await self._primary.close()
        if self._standby is not None:
            await self._standby.close()


class PipeSolanaStreamClient:
    """Zero-sidecar direct-to-edge Solana gRPC client."""

    def __init__(
        self,
        identity: EphemeralClientIdentity,
        enrollment: SessionEnrollment,
        trusted_origin_pubkeys: Optional[List[str]] = None,
        dual_stream: bool = False,
        connect_timeout: float = 5.0,
    ) -> None:
        self.identity = identity
        self.enrollment = enrollment
        self.trusted_origins: Set[str] = {
            k.strip().lower()
            for k in (trusted_origin_pubkeys or []) + enrollment.trusted_origin_pubkeys
            if k.strip()
        }
        self.dual_stream = dual_stream and bool(enrollment.grant.get("dual_stream", False))
        self.connect_timeout = connect_timeout

    @classmethod
    async def connect(
        cls,
        api_key: str,
        lattice_url: str = "https://api.pipe.network",
        region: Optional[str] = None,
        trusted_origin_pubkeys: Optional[List[str]] = None,
        dual_stream: bool = False,
        connect_timeout: float = 5.0,
    ) -> "PipeSolanaStreamClient":
        identity = EphemeralClientIdentity()
        enrollment = await asyncio.to_thread(
            enroll_stream_session_sync, lattice_url, api_key, identity, region, dual_stream
        )
        return cls(
            identity=identity,
            enrollment=enrollment,
            trusted_origin_pubkeys=trusted_origin_pubkeys,
            dual_stream=dual_stream,
            connect_timeout=connect_timeout,
        )

    async def subscribe(self, req: SubscribeRequest) -> PipeStreamHandle:
        candidates = self.enrollment.nodes[:3]
        if not candidates:
            raise RuntimeError("no Pipe Edge nodes returned in session enrollment")
        results = await asyncio.gather(
            *[
                _dial_pinned_h2_node(c, self.enrollment, self.identity, req, self.connect_timeout)
                for c in candidates
            ],
            return_exceptions=True,
        )
        links = [r for r in results if isinstance(r, _H2EdgeLink)]
        if not links:
            raise RuntimeError(f"all candidate Pipe Edge nodes failed: {results[0]}")
        links.sort(key=lambda l: (l.tip_score_ms, -l.head_slot, l.edge_rtt_ms))
        primary = links[0]
        standby = links[1] if len(links) > 1 else None
        for extra in links[2:]:
            await extra.close()
        return PipeStreamHandle(
            primary=primary,
            standby=standby,
            identity=self.identity,
            enrollment=self.enrollment,
            sub_req=req,
            trusted_origins=self.trusted_origins,
            dual_stream=self.dual_stream,
        )
