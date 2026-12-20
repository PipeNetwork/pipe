"""Canonical Proto3 wire codec matching proto/pipe_edge_stream.proto + bounded zstd gRPC framing."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union

try:
    import zstandard as _zstd
except ImportError:  # pragma: no cover - optional in bare stdlib test environments
    _zstd = None

STREAM_ROUTER_PATH = "/pipe.edge.v1.StreamRouter/Subscribe"
HDR_STREAM_GRANT = "x-pipe-stream-grant"
MAX_GRPC_FRAME_BYTES = 16 * 1024 * 1024

PAYLOAD_KIND_SHRED = 1
PAYLOAD_KIND_TRADER_SIGNAL = 2
PAYLOAD_KIND_GEYSER_UPDATE = 3

FRAME_FLAG_FILTERED_SUBSET = 0x01
FRAME_FLAG_LEADER_SIGNED_SHRED = 0x02


@dataclass
class GeyserFilter:
    accounts: List[str] = field(default_factory=list)
    programs: List[str] = field(default_factory=list)
    owners: List[str] = field(default_factory=list)
    slots: bool = False
    transactions: bool = False
    account_updates: bool = False
    blocks: bool = False
    include_votes: bool = False
    include_failed: bool = False
    commitment: str = ""


@dataclass
class SubscribeRequest:
    feed_kind: str = ""
    upstream_path: str = ""
    initial_subscribe_payload: bytes = b""
    filter: Optional[GeyserFilter] = None
    from_slot: int = 0
    want_zstd: bool = True
    stream_slot: int = 0

    @classmethod
    def shredstream(cls) -> "SubscribeRequest":
        return cls(
            feed_kind="shredstream",
            upstream_path="/shredstream.ShredstreamProxy/SubscribeEntries",
            want_zstd=True,
        )

    @classmethod
    def trader_signals(cls) -> "SubscribeRequest":
        return cls(
            feed_kind="trader_signals",
            upstream_path="/pipe.trader.v1.PipeTraderSignals/Subscribe",
            want_zstd=True,
        )

    @classmethod
    def geyser_shared(cls) -> "SubscribeRequest":
        return cls(
            feed_kind="geyser_shared",
            upstream_path="/geyser.Geyser/Subscribe",
            want_zstd=True,
        )

    @classmethod
    def geyser_filtered(cls, flt: GeyserFilter) -> "SubscribeRequest":
        return cls(
            feed_kind="geyser_filtered",
            upstream_path="/geyser.Geyser/Subscribe",
            filter=flt,
            want_zstd=True,
        )

    def is_canonical_monotonic(self) -> bool:
        return self.feed_kind.lower() != "geyser_filtered"


@dataclass
class FilterUpdate:
    filter: GeyserFilter


@dataclass
class PingMsg:
    id: int = 0
    client_ts_ms: int = 0


@dataclass
class DeliveryReceiptMsg:
    session_id: str = ""
    node_pubkey: str = ""
    feed_id: str = ""
    seq_high_water: int = 0
    frames_received: int = 0
    bytes_received: int = 0
    ts_ms: int = 0
    client_sig: bytes = b""


@dataclass
class SignedFrame:
    feed_id: str = ""
    slot: int = 0
    seq_no: int = 0
    origin_ts_ms: int = 0
    payload_kind: int = 0
    payload: bytes = b""
    origin_pubkey: str = ""
    origin_sig: bytes = b""
    flags: int = 0


@dataclass
class PongMsg:
    id: int = 0
    client_ts_ms: int = 0
    node_ts_ms: int = 0
    head_slot: int = 0
    origin_lag_ms: int = 0


@dataclass
class SlotSummary:
    feed_id: str = ""
    slot: int = 0
    last_seq_no: int = 0
    total_items: int = 0
    items_root: bytes = b""
    origin_pubkey: str = ""
    origin_sig: bytes = b""


@dataclass
class StreamErrorMsg:
    code: int = 0
    message: str = ""
    fatal: bool = False


StreamClientMessage = Union[SubscribeRequest, FilterUpdate, PingMsg, DeliveryReceiptMsg]
StreamServerMessage = Union[SignedFrame, PongMsg, SlotSummary, StreamErrorMsg]


def _pb_varint(val: int) -> bytes:
    val &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val == 0:
            out.append(b)
            break
        out.append(b | 0x80)
    return bytes(out)


def _pb_tag(field_no: int, wire_type: int) -> bytes:
    return _pb_varint((field_no << 3) | wire_type)


def _pb_bytes(buf: bytearray, field_no: int, data: bytes) -> None:
    if not data:
        return
    buf.extend(_pb_tag(field_no, 2))
    buf.extend(_pb_varint(len(data)))
    buf.extend(data)


def _pb_submsg(buf: bytearray, field_no: int, sub: bytes) -> None:
    buf.extend(_pb_tag(field_no, 2))
    buf.extend(_pb_varint(len(sub)))
    buf.extend(sub)


def _pb_uint(buf: bytearray, field_no: int, val: int) -> None:
    if val == 0:
        return
    buf.extend(_pb_tag(field_no, 0))
    buf.extend(_pb_varint(val))


def _pb_bool(buf: bytearray, field_no: int, val: bool) -> None:
    if not val:
        return
    buf.extend(_pb_tag(field_no, 0))
    buf.append(1)


def _pb_read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift >= 64:
            raise ValueError("protobuf varint overflow")
    raise ValueError("truncated protobuf varint")


def _pb_read_len_delim(data: bytes, pos: int) -> Tuple[bytes, int]:
    length, pos = _pb_read_varint(data, pos)
    end = pos + length
    if end > len(data):
        raise ValueError("truncated protobuf length-delimited field")
    return data[pos:end], end


def _pb_skip(data: bytes, pos: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _pb_read_varint(data, pos)
        return pos
    if wire_type == 1:
        if pos + 8 > len(data):
            raise ValueError("truncated 64-bit field")
        return pos + 8
    if wire_type == 2:
        _, pos = _pb_read_len_delim(data, pos)
        return pos
    if wire_type == 5:
        if pos + 4 > len(data):
            raise ValueError("truncated 32-bit field")
        return pos + 4
    raise ValueError(f"unsupported protobuf wire type {wire_type}")


def _to_signed_i64(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


def encode_geyser_filter(f: GeyserFilter) -> bytes:
    buf = bytearray()
    for a in f.accounts:
        _pb_bytes(buf, 1, a.encode("utf-8"))
    for p in f.programs:
        _pb_bytes(buf, 2, p.encode("utf-8"))
    for o in f.owners:
        _pb_bytes(buf, 3, o.encode("utf-8"))
    _pb_bool(buf, 4, f.slots)
    _pb_bool(buf, 5, f.transactions)
    _pb_bool(buf, 6, f.account_updates)
    _pb_bool(buf, 7, f.blocks)
    _pb_bool(buf, 8, f.include_votes)
    _pb_bool(buf, 9, f.include_failed)
    _pb_bytes(buf, 10, f.commitment.encode("utf-8"))
    return bytes(buf)


def encode_stream_client_message(msg: StreamClientMessage) -> bytes:
    out = bytearray()
    if isinstance(msg, SubscribeRequest):
        sub = bytearray()
        _pb_bytes(sub, 1, msg.feed_kind.encode("utf-8"))
        _pb_bytes(sub, 2, msg.upstream_path.encode("utf-8"))
        _pb_bytes(sub, 3, msg.initial_subscribe_payload)
        if msg.filter is not None:
            _pb_submsg(sub, 4, encode_geyser_filter(msg.filter))
        _pb_uint(sub, 5, msg.from_slot)
        _pb_bool(sub, 6, msg.want_zstd)
        _pb_uint(sub, 7, msg.stream_slot)
        _pb_submsg(out, 1, bytes(sub))
    elif isinstance(msg, FilterUpdate):
        upd = bytearray()
        _pb_submsg(upd, 1, encode_geyser_filter(msg.filter))
        _pb_submsg(out, 2, bytes(upd))
    elif isinstance(msg, PingMsg):
        sub = bytearray()
        _pb_uint(sub, 1, msg.id)
        _pb_uint(sub, 2, msg.client_ts_ms)
        _pb_submsg(out, 3, bytes(sub))
    elif isinstance(msg, DeliveryReceiptMsg):
        rec = bytearray()
        _pb_bytes(rec, 1, msg.session_id.encode("utf-8"))
        _pb_bytes(rec, 2, msg.node_pubkey.encode("utf-8"))
        _pb_bytes(rec, 3, msg.feed_id.encode("utf-8"))
        _pb_uint(rec, 4, msg.seq_high_water)
        _pb_uint(rec, 5, msg.frames_received)
        _pb_uint(rec, 6, msg.bytes_received)
        _pb_uint(rec, 7, msg.ts_ms)
        _pb_bytes(rec, 8, msg.client_sig)
        _pb_submsg(out, 4, bytes(rec))
    else:
        raise TypeError(f"unsupported StreamClientMessage: {type(msg)}")
    return bytes(out)


def encode_stream_server_message(msg: StreamServerMessage) -> bytes:
    out = bytearray()
    if isinstance(msg, SignedFrame):
        sub = bytearray()
        _pb_bytes(sub, 1, msg.feed_id.encode("utf-8"))
        _pb_uint(sub, 2, msg.slot)
        _pb_uint(sub, 3, msg.seq_no)
        _pb_uint(sub, 4, msg.origin_ts_ms)
        _pb_uint(sub, 5, msg.payload_kind)
        _pb_bytes(sub, 6, msg.payload)
        _pb_bytes(sub, 7, msg.origin_pubkey.encode("utf-8"))
        _pb_bytes(sub, 8, msg.origin_sig)
        _pb_uint(sub, 9, msg.flags)
        _pb_submsg(out, 1, bytes(sub))
    elif isinstance(msg, PongMsg):
        sub = bytearray()
        _pb_uint(sub, 1, msg.id)
        _pb_uint(sub, 2, msg.client_ts_ms)
        _pb_uint(sub, 3, msg.node_ts_ms)
        _pb_uint(sub, 4, msg.head_slot)
        _pb_uint(sub, 5, msg.origin_lag_ms)
        _pb_submsg(out, 2, bytes(sub))
    elif isinstance(msg, SlotSummary):
        sub = bytearray()
        _pb_bytes(sub, 1, msg.feed_id.encode("utf-8"))
        _pb_uint(sub, 2, msg.slot)
        _pb_uint(sub, 3, msg.last_seq_no)
        _pb_uint(sub, 4, msg.total_items)
        _pb_bytes(sub, 5, msg.items_root)
        _pb_bytes(sub, 6, msg.origin_pubkey.encode("utf-8"))
        _pb_bytes(sub, 7, msg.origin_sig)
        _pb_submsg(out, 3, bytes(sub))
    elif isinstance(msg, StreamErrorMsg):
        sub = bytearray()
        _pb_uint(sub, 1, msg.code)
        _pb_bytes(sub, 2, msg.message.encode("utf-8"))
        _pb_bool(sub, 3, msg.fatal)
        _pb_submsg(out, 4, bytes(sub))
    else:
        raise TypeError(f"unsupported StreamServerMessage: {type(msg)}")
    return bytes(out)


def decode_stream_server_message(data: bytes) -> StreamServerMessage:
    pos = 0
    parsed: Optional[StreamServerMessage] = None
    while pos < len(data):
        tag, pos = _pb_read_varint(data, pos)
        field_no = tag >> 3
        wt = tag & 7
        if field_no == 1 and wt == 2:
            sub, pos = _pb_read_len_delim(data, pos)
            sp = 0
            f = SignedFrame()
            while sp < len(sub):
                stag, sp = _pb_read_varint(sub, sp)
                sf, swt = stag >> 3, stag & 7
                if sf == 1 and swt == 2:
                    raw, sp = _pb_read_len_delim(sub, sp)
                    f.feed_id = raw.decode("utf-8")
                elif sf == 2 and swt == 0:
                    f.slot, sp = _pb_read_varint(sub, sp)
                elif sf == 3 and swt == 0:
                    f.seq_no, sp = _pb_read_varint(sub, sp)
                elif sf == 4 and swt == 0:
                    v, sp = _pb_read_varint(sub, sp)
                    f.origin_ts_ms = _to_signed_i64(v)
                elif sf == 5 and swt == 0:
                    f.payload_kind, sp = _pb_read_varint(sub, sp)
                elif sf == 6 and swt == 2:
                    f.payload, sp = _pb_read_len_delim(sub, sp)
                elif sf == 7 and swt == 2:
                    raw, sp = _pb_read_len_delim(sub, sp)
                    f.origin_pubkey = raw.decode("utf-8")
                elif sf == 8 and swt == 2:
                    f.origin_sig, sp = _pb_read_len_delim(sub, sp)
                elif sf == 9 and swt == 0:
                    f.flags, sp = _pb_read_varint(sub, sp)
                else:
                    sp = _pb_skip(sub, sp, swt)
            parsed = f
        elif field_no == 2 and wt == 2:
            sub, pos = _pb_read_len_delim(data, pos)
            sp = 0
            p = PongMsg()
            while sp < len(sub):
                stag, sp = _pb_read_varint(sub, sp)
                sf, swt = stag >> 3, stag & 7
                if sf == 1 and swt == 0:
                    v, sp = _pb_read_varint(sub, sp)
                    p.id = _to_signed_i64(v)
                elif sf == 2 and swt == 0:
                    v, sp = _pb_read_varint(sub, sp)
                    p.client_ts_ms = _to_signed_i64(v)
                elif sf == 3 and swt == 0:
                    v, sp = _pb_read_varint(sub, sp)
                    p.node_ts_ms = _to_signed_i64(v)
                elif sf == 4 and swt == 0:
                    p.head_slot, sp = _pb_read_varint(sub, sp)
                elif sf == 5 and swt == 0:
                    v, sp = _pb_read_varint(sub, sp)
                    p.origin_lag_ms = _to_signed_i64(v)
                else:
                    sp = _pb_skip(sub, sp, swt)
            parsed = p
        elif field_no == 3 and wt == 2:
            sub, pos = _pb_read_len_delim(data, pos)
            sp = 0
            s = SlotSummary()
            while sp < len(sub):
                stag, sp = _pb_read_varint(sub, sp)
                sf, swt = stag >> 3, stag & 7
                if sf == 1 and swt == 2:
                    raw, sp = _pb_read_len_delim(sub, sp)
                    s.feed_id = raw.decode("utf-8")
                elif sf == 2 and swt == 0:
                    s.slot, sp = _pb_read_varint(sub, sp)
                elif sf == 3 and swt == 0:
                    s.last_seq_no, sp = _pb_read_varint(sub, sp)
                elif sf == 4 and swt == 0:
                    s.total_items, sp = _pb_read_varint(sub, sp)
                elif sf == 5 and swt == 2:
                    s.items_root, sp = _pb_read_len_delim(sub, sp)
                elif sf == 6 and swt == 2:
                    raw, sp = _pb_read_len_delim(sub, sp)
                    s.origin_pubkey = raw.decode("utf-8")
                elif sf == 7 and swt == 2:
                    s.origin_sig, sp = _pb_read_len_delim(sub, sp)
                else:
                    sp = _pb_skip(sub, sp, swt)
            parsed = s
        elif field_no == 4 and wt == 2:
            sub, pos = _pb_read_len_delim(data, pos)
            sp = 0
            e = StreamErrorMsg()
            while sp < len(sub):
                stag, sp = _pb_read_varint(sub, sp)
                sf, swt = stag >> 3, stag & 7
                if sf == 1 and swt == 0:
                    e.code, sp = _pb_read_varint(sub, sp)
                elif sf == 2 and swt == 2:
                    raw, sp = _pb_read_len_delim(sub, sp)
                    e.message = raw.decode("utf-8")
                elif sf == 3 and swt == 0:
                    v, sp = _pb_read_varint(sub, sp)
                    e.fatal = v != 0
                else:
                    sp = _pb_skip(sub, sp, swt)
            parsed = e
        else:
            pos = _pb_skip(data, pos, wt)
    if parsed is None:
        raise ValueError("empty StreamServerMessage")
    return parsed


def encode_grpc_frame(payload: bytes, want_zstd: bool = False) -> bytes:
    if want_zstd and _zstd is not None and len(payload) >= 64:
        compressed = _zstd.ZstdCompressor(level=1).compress(payload)
        if len(compressed) < len(payload):
            return struct.pack(">BI", 1, len(compressed)) + compressed
    return struct.pack(">BI", 0, len(payload)) + payload


def drain_grpc_server_messages(
    buf: bytearray,
    zstd_enabled: bool,
) -> List[Tuple[StreamServerMessage, int]]:
    out: List[Tuple[StreamServerMessage, int]] = []
    while len(buf) >= 5:
        compressed = buf[0]
        if compressed > 1 or (compressed == 1 and not zstd_enabled):
            raise ValueError(f"unsupported gRPC compression flag {compressed}")
        length = struct.unpack(">I", buf[1:5])[0]
        if length > MAX_GRPC_FRAME_BYTES:
            raise ValueError(f"gRPC frame length {length} exceeds {MAX_GRPC_FRAME_BYTES} cap")
        total = 5 + length
        if len(buf) < total:
            break
        raw = bytes(buf[5:total])
        del buf[:total]
        if compressed == 1:
            if _zstd is None:
                raise RuntimeError("zstandard package required to decode zstd gRPC frames")
            dctx = _zstd.ZstdDecompressor()
            raw = dctx.decompress(raw, max_output_size=MAX_GRPC_FRAME_BYTES)
            if len(raw) > MAX_GRPC_FRAME_BYTES:
                raise ValueError("decompressed frame exceeded 16 MiB zip-bomb cap")
        out.append((decode_stream_server_message(raw), total))
    return out
