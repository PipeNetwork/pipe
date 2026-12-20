//! Canonical Proto3 wire codec matching `/proto/pipe_edge_stream.proto` plus bounded `zstd`
//! gRPC framing (`MAX_GRPC_FRAME_BYTES = 16 MiB` zip-bomb guard).

use crate::error::{Result, StreamError};
use bytes::{Buf, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

pub const STREAM_ROUTER_PATH: &str = "/pipe.edge.v1.StreamRouter/Subscribe";
pub const HDR_STREAM_GRANT: &str = "x-pipe-stream-grant";
pub const MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub const PAYLOAD_KIND_SHRED: u32 = 1;
pub const PAYLOAD_KIND_TRADER_SIGNAL: u32 = 2;
pub const PAYLOAD_KIND_GEYSER_UPDATE: u32 = 3;

pub const FRAME_FLAG_FILTERED_SUBSET: u32 = 0x01;
pub const FRAME_FLAG_LEADER_SIGNED_SHRED: u32 = 0x02;
pub const FRAME_FLAG_PROGRAM_EMIT: u32 = 0x04;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeyserFilter {
    pub accounts: Vec<String>,
    pub programs: Vec<String>,
    pub owners: Vec<String>,
    pub slots: bool,
    pub transactions: bool,
    pub account_updates: bool,
    pub blocks: bool,
    pub include_votes: bool,
    pub include_failed: bool,
    pub commitment: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub feed_kind: String,
    pub upstream_path: String,
    pub initial_subscribe_payload: Vec<u8>,
    pub filter: Option<GeyserFilter>,
    pub from_slot: u64,
    pub want_zstd: bool,
    pub stream_slot: u32,
    pub program_id: String,
    pub program_sha256: String,
}

impl SubscribeRequest {
    pub fn shredstream() -> Self {
        Self {
            feed_kind: "shredstream".into(),
            upstream_path: "/shredstream.ShredstreamProxy/SubscribeEntries".into(),
            want_zstd: true,
            ..Default::default()
        }
    }

    pub fn trader_signals() -> Self {
        Self {
            feed_kind: "trader_signals".into(),
            upstream_path: "/pipe.trader.v1.PipeTraderSignals/Subscribe".into(),
            want_zstd: true,
            ..Default::default()
        }
    }

    pub fn geyser_shared() -> Self {
        Self {
            feed_kind: "geyser_shared".into(),
            upstream_path: "/geyser.Geyser/Subscribe".into(),
            want_zstd: true,
            ..Default::default()
        }
    }

    pub fn geyser_filtered(filter: GeyserFilter) -> Self {
        Self {
            feed_kind: "geyser_filtered".into(),
            upstream_path: "/geyser.Geyser/Subscribe".into(),
            filter: Some(filter),
            want_zstd: true,
            ..Default::default()
        }
    }

    /// Returns true for shared canonical feeds where `seq_no` MUST be strictly monotonic without
    /// gaps (any dropped `seq_no` signals node censorship or packet loss and triggers failover).
    pub fn is_canonical_monotonic(&self) -> bool {
        !self.feed_kind.eq_ignore_ascii_case("geyser_filtered")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingMsg {
    pub id: i64,
    pub client_ts_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryReceiptMsg {
    pub session_id: String,
    pub node_pubkey: String,
    pub feed_id: String,
    pub seq_high_water: u64,
    pub frames_received: u64,
    pub bytes_received: u64,
    pub ts_ms: i64,
    pub client_sig: Vec<u8>,
    pub program_cu_used: u64,
    pub frames_dropped: u64,
    pub frames_emitted: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamClientMessage {
    Subscribe(SubscribeRequest),
    FilterUpdate(GeyserFilter),
    Ping(PingMsg),
    Receipt(DeliveryReceiptMsg),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedFrame {
    pub feed_id: String,
    pub slot: u64,
    pub seq_no: u64,
    pub origin_ts_ms: i64,
    pub payload_kind: u32,
    pub payload: Vec<u8>,
    pub origin_pubkey: String,
    pub origin_sig: Vec<u8>,
    pub flags: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PongMsg {
    pub id: i64,
    pub client_ts_ms: i64,
    pub node_ts_ms: i64,
    pub head_slot: u64,
    pub origin_lag_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotSummary {
    pub feed_id: String,
    pub slot: u64,
    pub last_seq_no: u64,
    pub total_items: u32,
    pub items_root: Vec<u8>,
    pub origin_pubkey: String,
    pub origin_sig: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamErrorMsg {
    pub code: u32,
    pub message: String,
    pub fatal: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramFrame {
    pub program_id: String,
    pub program_sha256: String,
    pub feed_id: String,
    pub source_slot: u64,
    pub source_seq_no: u64,
    pub cu_used: u64,
    pub node_ts_ms: i64,
    pub payload: Vec<u8>,
    pub node_pubkey: String,
    pub node_sig: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramLogEvent {
    pub program_id: String,
    pub source_slot: u64,
    pub cu_used: u64,
    pub verdict: u32,
    pub logs: Vec<String>,
    pub error: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamServerMessage {
    Frame(SignedFrame),
    Pong(PongMsg),
    SlotSummary(SlotSummary),
    Error(StreamErrorMsg),
    ProgramFrame(ProgramFrame),
    ProgramLog(ProgramLogEvent),
}

pub fn encode_grpc_frame(payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + payload.len());
    out.extend_from_slice(&[0u8]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.freeze()
}

pub fn encode_grpc_frame_maybe_zstd(payload: &[u8], want_zstd: bool) -> Result<Bytes> {
    if want_zstd && payload.len() >= 64 {
        thread_local! {
            static TLS_ZSTD: std::cell::RefCell<(Option<zstd::bulk::Compressor<'static>>, Vec<u8>)> =
                const { std::cell::RefCell::new((None, Vec::new())) };
        }
        let maybe_frame = TLS_ZSTD.with(|cell| -> Result<Option<Bytes>> {
            let mut slot = cell.borrow_mut();
            let (ref mut comp_opt, ref mut comp_buf) = *slot;
            let comp = match comp_opt.as_mut() {
                Some(c) => c,
                None => {
                    let c = zstd::bulk::Compressor::new(1).map_err(|e| {
                        StreamError::Protocol(format!("init zstd compressor failed: {e}"))
                    })?;
                    comp_opt.insert(c)
                }
            };
            let bound = payload
                .len()
                .saturating_add(payload.len() >> 6)
                .saturating_add(256);
            comp_buf.clear();
            if comp_buf.capacity() < bound {
                comp_buf.reserve(bound - comp_buf.len());
            }
            let written = comp
                .compress_to_buffer(payload, comp_buf)
                .map_err(|e| StreamError::Protocol(format!("zstd compress failed: {e}")))?;
            let result = if written < payload.len() {
                let mut out = BytesMut::with_capacity(5 + written);
                out.extend_from_slice(&[1u8]);
                out.extend_from_slice(&(written as u32).to_be_bytes());
                out.extend_from_slice(&comp_buf[..written]);
                Some(out.freeze())
            } else {
                None
            };
            if comp_buf.capacity() > 256 * 1024 {
                *comp_buf = Vec::new();
            }
            Ok(result)
        })?;
        if let Some(frame) = maybe_frame {
            return Ok(frame);
        }
    }
    Ok(encode_grpc_frame(payload))
}

/// Drain complete 5-byte length-prefixed gRPC frames from `buf`, reusing both a caller-owned
/// [`zstd::bulk::Decompressor`] AND a reusable decompression scratch buffer `decomp_buf` to
/// eliminate per-frame `ZSTD_DCtx` and `Vec<u8>` heap allocations while strictly enforcing the
/// [`MAX_GRPC_FRAME_BYTES`] (16 MiB) zip-bomb cap.
pub fn drain_grpc_server_messages_with_buffers(
    buf: &mut BytesMut,
    zstd_enabled: bool,
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
    decomp_buf: &mut Vec<u8>,
    out: &mut Vec<(StreamServerMessage, usize)>,
) -> Result<()> {
    loop {
        if buf.len() < 5 {
            break;
        }
        let compressed = buf[0];
        if compressed > 1 || (compressed == 1 && !zstd_enabled) {
            return Err(StreamError::Protocol(format!(
                "unsupported gRPC compression flag {compressed}"
            )));
        }
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if len > MAX_GRPC_FRAME_BYTES {
            return Err(StreamError::Protocol(format!(
                "gRPC frame length {len} exceeds {MAX_GRPC_FRAME_BYTES} cap"
            )));
        }
        let total = 5 + len;
        if buf.len() < total {
            break;
        }
        let msg = if compressed == 1 {
            let dec = match decompressor.as_mut() {
                Some(d) => d,
                None => {
                    let created = zstd::bulk::Decompressor::new().map_err(|e| {
                        StreamError::Protocol(format!("init zstd decompressor failed: {e}"))
                    })?;
                    decompressor.insert(created)
                }
            };
            let src = &buf[5..total];
            let decoded = match zstd::bulk::Decompressor::upper_bound(src) {
                Some(exact) => {
                    if exact > MAX_GRPC_FRAME_BYTES {
                        return Err(StreamError::Protocol(
                            "declared zstd frame exceeded 16 MiB cap".into(),
                        ));
                    }
                    decomp_buf.clear();
                    if decomp_buf.capacity() < exact {
                        decomp_buf.reserve(exact - decomp_buf.len());
                    }
                    let written = dec.decompress_to_buffer(src, decomp_buf).map_err(|e| {
                        StreamError::Protocol(format!("zstd decompress failed: {e}"))
                    })?;
                    if written > MAX_GRPC_FRAME_BYTES {
                        return Err(StreamError::Protocol(
                            "decompressed frame exceeded 16 MiB cap".into(),
                        ));
                    }
                    decode_stream_server_message(&decomp_buf[..written])?
                }
                None => {
                    let decompressed = dec.decompress(src, MAX_GRPC_FRAME_BYTES).map_err(|e| {
                        StreamError::Protocol(format!("zstd decompress failed: {e}"))
                    })?;
                    if decompressed.len() > MAX_GRPC_FRAME_BYTES {
                        return Err(StreamError::Protocol(
                            "decompressed frame exceeded 16 MiB cap".into(),
                        ));
                    }
                    decode_stream_server_message(&decompressed)?
                }
            };
            if decomp_buf.capacity() > 256 * 1024 {
                *decomp_buf = Vec::with_capacity(16 * 1024);
            }
            decoded
        } else {
            decode_stream_server_message(&buf[5..total])?
        };
        buf.advance(total);
        out.push((msg, total));
    }
    Ok(())
}

/// Drain complete 5-byte length-prefixed gRPC frames from `buf`, reusing a caller-owned
/// [`zstd::bulk::Decompressor`] across frames while enforcing [`MAX_GRPC_FRAME_BYTES`].
pub fn drain_grpc_server_messages_with_decompressor(
    buf: &mut BytesMut,
    zstd_enabled: bool,
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
    out: &mut Vec<(StreamServerMessage, usize)>,
) -> Result<()> {
    let mut decomp_buf = Vec::new();
    drain_grpc_server_messages_with_buffers(buf, zstd_enabled, decompressor, &mut decomp_buf, out)
}

pub fn drain_grpc_server_messages(
    buf: &mut BytesMut,
    zstd_enabled: bool,
    out: &mut Vec<(StreamServerMessage, usize)>,
) -> Result<()> {
    let mut dec = None;
    drain_grpc_server_messages_with_decompressor(buf, zstd_enabled, &mut dec, out)
}

fn pb_push_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn pb_push_tag(buf: &mut Vec<u8>, field: u32, wire_type: u8) {
    pb_push_varint(buf, ((field as u64) << 3) | (wire_type as u64));
}

fn pb_push_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    pb_push_tag(buf, field, 2);
    pb_push_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn pb_push_submsg(buf: &mut Vec<u8>, field: u32, sub: &[u8]) {
    pb_push_tag(buf, field, 2);
    pb_push_varint(buf, sub.len() as u64);
    buf.extend_from_slice(sub);
}

fn pb_push_u64(buf: &mut Vec<u8>, field: u32, v: u64) {
    if v == 0 {
        return;
    }
    pb_push_tag(buf, field, 0);
    pb_push_varint(buf, v);
}

fn pb_push_i64(buf: &mut Vec<u8>, field: u32, v: i64) {
    if v == 0 {
        return;
    }
    pb_push_tag(buf, field, 0);
    pb_push_varint(buf, v as u64);
}

fn pb_push_u32(buf: &mut Vec<u8>, field: u32, v: u32) {
    if v == 0 {
        return;
    }
    pb_push_tag(buf, field, 0);
    pb_push_varint(buf, v as u64);
}

fn pb_push_bool(buf: &mut Vec<u8>, field: u32, v: bool) {
    if !v {
        return;
    }
    pb_push_tag(buf, field, 0);
    buf.push(1);
}

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(StreamError::Protocol("protobuf varint overflow".into()));
        }
    }
    Err(StreamError::Protocol("truncated protobuf varint".into()))
}

fn pb_read_len_delim<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = pb_read_varint(data, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| StreamError::Protocol("truncated protobuf length-delimited field".into()))?;
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn pb_skip_field(data: &[u8], pos: &mut usize, wire_type: u8) -> Result<()> {
    match wire_type {
        0 => {
            let _ = pb_read_varint(data, pos)?;
            Ok(())
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| StreamError::Protocol("truncated 64-bit protobuf field".into()))?;
            Ok(())
        }
        2 => {
            let _ = pb_read_len_delim(data, pos)?;
            Ok(())
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| StreamError::Protocol("truncated 32-bit protobuf field".into()))?;
            Ok(())
        }
        other => Err(StreamError::Protocol(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

pub fn encode_geyser_filter(f: &GeyserFilter) -> Vec<u8> {
    let mut out = Vec::new();
    for a in &f.accounts {
        pb_push_bytes(&mut out, 1, a.as_bytes());
    }
    for p in &f.programs {
        pb_push_bytes(&mut out, 2, p.as_bytes());
    }
    for o in &f.owners {
        pb_push_bytes(&mut out, 3, o.as_bytes());
    }
    pb_push_bool(&mut out, 4, f.slots);
    pb_push_bool(&mut out, 5, f.transactions);
    pb_push_bool(&mut out, 6, f.account_updates);
    pb_push_bool(&mut out, 7, f.blocks);
    pb_push_bool(&mut out, 8, f.include_votes);
    pb_push_bool(&mut out, 9, f.include_failed);
    pb_push_bytes(&mut out, 10, f.commitment.as_bytes());
    out
}

pub fn encode_stream_client_message(msg: &StreamClientMessage) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        StreamClientMessage::Subscribe(s) => {
            let mut sub = Vec::new();
            pb_push_bytes(&mut sub, 1, s.feed_kind.as_bytes());
            pb_push_bytes(&mut sub, 2, s.upstream_path.as_bytes());
            pb_push_bytes(&mut sub, 3, &s.initial_subscribe_payload);
            if let Some(ref f) = s.filter {
                let fb = encode_geyser_filter(f);
                pb_push_submsg(&mut sub, 4, &fb);
            }
            pb_push_u64(&mut sub, 5, s.from_slot);
            pb_push_bool(&mut sub, 6, s.want_zstd);
            pb_push_u32(&mut sub, 7, s.stream_slot);
            pb_push_bytes(&mut sub, 8, s.program_id.as_bytes());
            pb_push_bytes(&mut sub, 9, s.program_sha256.as_bytes());
            pb_push_submsg(&mut out, 1, &sub);
        }
        StreamClientMessage::FilterUpdate(f) => {
            let mut upd = Vec::new();
            let fb = encode_geyser_filter(f);
            pb_push_submsg(&mut upd, 1, &fb);
            pb_push_submsg(&mut out, 2, &upd);
        }
        StreamClientMessage::Ping(p) => {
            let mut ping = Vec::new();
            pb_push_i64(&mut ping, 1, p.id);
            pb_push_i64(&mut ping, 2, p.client_ts_ms);
            pb_push_submsg(&mut out, 3, &ping);
        }
        StreamClientMessage::Receipt(r) => {
            let mut rec = Vec::new();
            pb_push_bytes(&mut rec, 1, r.session_id.as_bytes());
            pb_push_bytes(&mut rec, 2, r.node_pubkey.as_bytes());
            pb_push_bytes(&mut rec, 3, r.feed_id.as_bytes());
            pb_push_u64(&mut rec, 4, r.seq_high_water);
            pb_push_u64(&mut rec, 5, r.frames_received);
            pb_push_u64(&mut rec, 6, r.bytes_received);
            pb_push_i64(&mut rec, 7, r.ts_ms);
            pb_push_bytes(&mut rec, 8, &r.client_sig);
            pb_push_u64(&mut rec, 9, r.program_cu_used);
            pb_push_u64(&mut rec, 10, r.frames_dropped);
            pb_push_u64(&mut rec, 11, r.frames_emitted);
            pb_push_submsg(&mut out, 4, &rec);
        }
    }
    out
}

pub fn encode_stream_server_message(msg: &StreamServerMessage) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        StreamServerMessage::Frame(f) => {
            let mut sub = Vec::with_capacity(f.payload.len() + 192);
            pb_push_bytes(&mut sub, 1, f.feed_id.as_bytes());
            pb_push_u64(&mut sub, 2, f.slot);
            pb_push_u64(&mut sub, 3, f.seq_no);
            pb_push_i64(&mut sub, 4, f.origin_ts_ms);
            pb_push_u32(&mut sub, 5, f.payload_kind);
            pb_push_bytes(&mut sub, 6, &f.payload);
            pb_push_bytes(&mut sub, 7, f.origin_pubkey.as_bytes());
            pb_push_bytes(&mut sub, 8, &f.origin_sig);
            pb_push_u32(&mut sub, 9, f.flags);
            pb_push_submsg(&mut out, 1, &sub);
        }
        StreamServerMessage::Pong(p) => {
            let mut sub = Vec::with_capacity(48);
            pb_push_i64(&mut sub, 1, p.id);
            pb_push_i64(&mut sub, 2, p.client_ts_ms);
            pb_push_i64(&mut sub, 3, p.node_ts_ms);
            pb_push_u64(&mut sub, 4, p.head_slot);
            pb_push_i64(&mut sub, 5, p.origin_lag_ms);
            pb_push_submsg(&mut out, 2, &sub);
        }
        StreamServerMessage::SlotSummary(s) => {
            let mut sub = Vec::with_capacity(200);
            pb_push_bytes(&mut sub, 1, s.feed_id.as_bytes());
            pb_push_u64(&mut sub, 2, s.slot);
            pb_push_u64(&mut sub, 3, s.last_seq_no);
            pb_push_u32(&mut sub, 4, s.total_items);
            pb_push_bytes(&mut sub, 5, &s.items_root);
            pb_push_bytes(&mut sub, 6, s.origin_pubkey.as_bytes());
            pb_push_bytes(&mut sub, 7, &s.origin_sig);
            pb_push_submsg(&mut out, 3, &sub);
        }
        StreamServerMessage::Error(e) => {
            let mut sub = Vec::with_capacity(e.message.len() + 16);
            pb_push_u32(&mut sub, 1, e.code);
            pb_push_bytes(&mut sub, 2, e.message.as_bytes());
            pb_push_bool(&mut sub, 3, e.fatal);
            pb_push_submsg(&mut out, 4, &sub);
        }
        StreamServerMessage::ProgramFrame(pf) => {
            let mut sub = Vec::with_capacity(pf.payload.len() + 256);
            pb_push_bytes(&mut sub, 1, pf.program_id.as_bytes());
            pb_push_bytes(&mut sub, 2, pf.program_sha256.as_bytes());
            pb_push_bytes(&mut sub, 3, pf.feed_id.as_bytes());
            pb_push_u64(&mut sub, 4, pf.source_slot);
            pb_push_u64(&mut sub, 5, pf.source_seq_no);
            pb_push_u64(&mut sub, 6, pf.cu_used);
            pb_push_i64(&mut sub, 7, pf.node_ts_ms);
            pb_push_bytes(&mut sub, 8, &pf.payload);
            pb_push_bytes(&mut sub, 9, pf.node_pubkey.as_bytes());
            pb_push_bytes(&mut sub, 10, &pf.node_sig);
            pb_push_submsg(&mut out, 5, &sub);
        }
        StreamServerMessage::ProgramLog(pl) => {
            let mut sub = Vec::with_capacity(128 + pl.error.len());
            pb_push_bytes(&mut sub, 1, pl.program_id.as_bytes());
            pb_push_u64(&mut sub, 2, pl.source_slot);
            pb_push_u64(&mut sub, 3, pl.cu_used);
            pb_push_u32(&mut sub, 4, pl.verdict);
            for line in &pl.logs {
                pb_push_bytes(&mut sub, 5, line.as_bytes());
            }
            pb_push_bytes(&mut sub, 6, pl.error.as_bytes());
            pb_push_submsg(&mut out, 6, &sub);
        }
    }
    out
}

pub fn decode_stream_server_message(data: &[u8]) -> Result<StreamServerMessage> {
    let mut pos = 0usize;
    let mut parsed: Option<StreamServerMessage> = None;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wt = (tag & 7) as u8;
        match (field, wt) {
            (1, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut f = SignedFrame::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            f.feed_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| StreamError::Protocol("invalid UTF-8 feed_id".into()))?
                                .to_owned();
                        }
                        (2, 0) => f.slot = pb_read_varint(sub, &mut sp)?,
                        (3, 0) => f.seq_no = pb_read_varint(sub, &mut sp)?,
                        (4, 0) => f.origin_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (5, 0) => f.payload_kind = pb_read_varint(sub, &mut sp)? as u32,
                        (6, 2) => f.payload = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (7, 2) => {
                            f.origin_pubkey = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 origin_pubkey".into())
                                })?
                                .to_owned();
                        }
                        (8, 2) => f.origin_sig = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (9, 0) => f.flags = pb_read_varint(sub, &mut sp)? as u32,
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::Frame(f));
            }
            (2, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut p = PongMsg::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 0) => p.id = pb_read_varint(sub, &mut sp)? as i64,
                        (2, 0) => p.client_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (3, 0) => p.node_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (4, 0) => p.head_slot = pb_read_varint(sub, &mut sp)?,
                        (5, 0) => p.origin_lag_ms = pb_read_varint(sub, &mut sp)? as i64,
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::Pong(p));
            }
            (3, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut s = SlotSummary::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            s.feed_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 summary feed_id".into())
                                })?
                                .to_owned();
                        }
                        (2, 0) => s.slot = pb_read_varint(sub, &mut sp)?,
                        (3, 0) => s.last_seq_no = pb_read_varint(sub, &mut sp)?,
                        (4, 0) => s.total_items = pb_read_varint(sub, &mut sp)? as u32,
                        (5, 2) => s.items_root = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (6, 2) => {
                            s.origin_pubkey = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol(
                                        "invalid UTF-8 summary origin_pubkey".into(),
                                    )
                                })?
                                .to_owned();
                        }
                        (7, 2) => s.origin_sig = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::SlotSummary(s));
            }
            (4, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut e = StreamErrorMsg::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 0) => e.code = pb_read_varint(sub, &mut sp)? as u32,
                        (2, 2) => {
                            e.message = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 error message".into())
                                })?
                                .to_owned();
                        }
                        (3, 0) => e.fatal = pb_read_varint(sub, &mut sp)? != 0,
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::Error(e));
            }
            (5, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut pf = ProgramFrame::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            pf.program_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 program_id".into())
                                })?
                                .to_owned();
                        }
                        (2, 2) => {
                            pf.program_sha256 =
                                std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                    .map_err(|_| {
                                        StreamError::Protocol("invalid UTF-8 program_sha256".into())
                                    })?
                                    .to_owned();
                        }
                        (3, 2) => {
                            pf.feed_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 program feed_id".into())
                                })?
                                .to_owned();
                        }
                        (4, 0) => pf.source_slot = pb_read_varint(sub, &mut sp)?,
                        (5, 0) => pf.source_seq_no = pb_read_varint(sub, &mut sp)?,
                        (6, 0) => pf.cu_used = pb_read_varint(sub, &mut sp)?,
                        (7, 0) => pf.node_ts_ms = pb_read_varint(sub, &mut sp)? as i64,
                        (8, 2) => pf.payload = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        (9, 2) => {
                            pf.node_pubkey = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 node_pubkey".into())
                                })?
                                .to_owned();
                        }
                        (10, 2) => pf.node_sig = pb_read_len_delim(sub, &mut sp)?.to_vec(),
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::ProgramFrame(pf));
            }
            (6, 2) => {
                let sub = pb_read_len_delim(data, &mut pos)?;
                let mut sp = 0usize;
                let mut pl = ProgramLogEvent::default();
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let swt = (stag & 7) as u8;
                    match (sf, swt) {
                        (1, 2) => {
                            pl.program_id = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 log program_id".into())
                                })?
                                .to_owned();
                        }
                        (2, 0) => pl.source_slot = pb_read_varint(sub, &mut sp)?,
                        (3, 0) => pl.cu_used = pb_read_varint(sub, &mut sp)?,
                        (4, 0) => pl.verdict = pb_read_varint(sub, &mut sp)? as u32,
                        (5, 2) => {
                            let s = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 program log".into())
                                })?
                                .to_owned();
                            pl.logs.push(s);
                        }
                        (6, 2) => {
                            pl.error = std::str::from_utf8(pb_read_len_delim(sub, &mut sp)?)
                                .map_err(|_| {
                                    StreamError::Protocol("invalid UTF-8 program log error".into())
                                })?
                                .to_owned();
                        }
                        _ => pb_skip_field(sub, &mut sp, swt)?,
                    }
                }
                parsed = Some(StreamServerMessage::ProgramLog(pl));
            }
            _ => pb_skip_field(data, &mut pos, wt)?,
        }
    }
    parsed.ok_or_else(|| StreamError::Protocol("empty StreamServerMessage".into()))
}
