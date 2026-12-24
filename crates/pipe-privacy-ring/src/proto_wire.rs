//! Zero-dependency proto3 wire codec matching `/proto/pipe_privacy_ring.proto`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const PRIVACY_SVC_PREFIX: &str = "/pipe.privacy.v1.PrivacyRingService/";
pub const METHOD_GET_MERKLE_ROOTS: &str = "/pipe.privacy.v1.PrivacyRingService/GetMerkleRoots";
pub const METHOD_GET_MERKLE_WITNESS: &str = "/pipe.privacy.v1.PrivacyRingService/GetMerkleWitness";
pub const METHOD_SYNC_ENCRYPTED_NOTES: &str =
    "/pipe.privacy.v1.PrivacyRingService/SyncEncryptedNotes";
pub const METHOD_RELAY_SHIELDED_ENVELOPE: &str =
    "/pipe.privacy.v1.PrivacyRingService/RelayShieldedEnvelope";
pub const METHOD_FORWARD_ONION_HOP: &str = "/pipe.privacy.v1.PrivacyRingService/ForwardOnionHop";

pub const MAX_PROTO_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_PROTO_ROOT_HISTORY: usize = crate::utxo::ROOT_HISTORY_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    InvalidWireType,
    VarintOverflow,
    InvalidUtf8,
    FrameTooLarge,
}

pub fn encode_grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + msg.len());
    out.push(0u8); // uncompressed
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

pub fn decode_grpc_frame(buf: &[u8]) -> Result<&[u8], WireError> {
    if buf.len() < 5 {
        return Err(WireError::Truncated);
    }
    if buf[0] != 0 {
        return Err(WireError::InvalidWireType);
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > MAX_PROTO_FRAME_BYTES {
        return Err(WireError::FrameTooLarge);
    }
    if buf.len() < 5 + len {
        return Err(WireError::Truncated);
    }
    Ok(&buf[5..5 + len])
}

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn push_tag(out: &mut Vec<u8>, field_num: u32, wire_type: u8) {
    push_varint(out, ((field_num as u64) << 3) | (wire_type as u64));
}

fn push_bytes(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    push_tag(out, field_num, 2);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn push_string(out: &mut Vec<u8>, field_num: u32, s: &str) {
    push_bytes(out, field_num, s.as_bytes());
}

fn push_u64(out: &mut Vec<u8>, field_num: u32, v: u64) {
    if v == 0 {
        return;
    }
    push_tag(out, field_num, 0);
    push_varint(out, v);
}

fn push_u32(out: &mut Vec<u8>, field_num: u32, v: u32) {
    push_u64(out, field_num, v as u64);
}

fn push_bool(out: &mut Vec<u8>, field_num: u32, v: bool) {
    if v {
        push_tag(out, field_num, 0);
        out.push(1);
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() {
            return Err(WireError::Truncated);
        }
        let b = data[*pos];
        *pos += 1;
        if shift >= 64 {
            return Err(WireError::VarintOverflow);
        }
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], WireError> {
    let len = read_varint(data, pos)? as usize;
    if len > MAX_PROTO_FRAME_BYTES || *pos + len > data.len() {
        return Err(WireError::Truncated);
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), WireError> {
    match wire_type {
        0 => {
            let _ = read_varint(data, pos)?;
            Ok(())
        }
        1 => {
            if *pos + 8 > data.len() {
                return Err(WireError::Truncated);
            }
            *pos += 8;
            Ok(())
        }
        2 => {
            let _ = read_bytes(data, pos)?;
            Ok(())
        }
        5 => {
            if *pos + 4 > data.len() {
                return Err(WireError::Truncated);
            }
            *pos += 4;
            Ok(())
        }
        _ => Err(WireError::InvalidWireType),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleRootsResponseProto {
    pub ring_program_id: Vec<u8>,
    pub head_slot: u64,
    pub next_leaf_index: u64,
    pub root_history: Vec<Vec<u8>>,
    pub witness_ed25519_pubkey: Vec<u8>,
    pub witness_ed25519_sig: Vec<u8>,
    pub witness_mldsa65_sig: Vec<u8>,
}

impl MerkleRootsResponseProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bytes(&mut out, 1, &self.ring_program_id);
        push_u64(&mut out, 2, self.head_slot);
        push_u64(&mut out, 3, self.next_leaf_index);
        for r in &self.root_history {
            push_bytes(&mut out, 4, r);
        }
        push_bytes(&mut out, 5, &self.witness_ed25519_pubkey);
        push_bytes(&mut out, 6, &self.witness_ed25519_sig);
        push_bytes(&mut out, 7, &self.witness_mldsa65_sig);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            let field = tag >> 3;
            let wt = tag & 0x7;
            match (field, wt) {
                (1, 2) => msg.ring_program_id = read_bytes(data, &mut pos)?.to_vec(),
                (2, 0) => msg.head_slot = read_varint(data, &mut pos)?,
                (3, 0) => msg.next_leaf_index = read_varint(data, &mut pos)?,
                (4, 2) => {
                    if msg.root_history.len() >= MAX_PROTO_ROOT_HISTORY {
                        return Err(WireError::FrameTooLarge);
                    }
                    msg.root_history.push(read_bytes(data, &mut pos)?.to_vec());
                }
                (5, 2) => msg.witness_ed25519_pubkey = read_bytes(data, &mut pos)?.to_vec(),
                (6, 2) => msg.witness_ed25519_sig = read_bytes(data, &mut pos)?.to_vec(),
                (7, 2) => msg.witness_mldsa65_sig = read_bytes(data, &mut pos)?.to_vec(),
                _ => skip_field(data, &mut pos, wt)?,
            }
        }
        Ok(msg)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoteSyncRequestProto {
    pub ring_program_id: Vec<u8>,
    pub bucket_index: u64,
}

impl NoteSyncRequestProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bytes(&mut out, 1, &self.ring_program_id);
        push_u64(&mut out, 2, self.bucket_index);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            match (tag >> 3, tag & 0x7) {
                (1, 2) => msg.ring_program_id = read_bytes(data, &mut pos)?.to_vec(),
                (2, 0) => msg.bucket_index = read_varint(data, &mut pos)?,
                (_, wt) => skip_field(data, &mut pos, wt)?,
            }
        }
        Ok(msg)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayEnvelopeResponseProto {
    pub accepted: bool,
    pub error_code: u32,
    pub message: String,
    pub tx_binding_hash: Vec<u8>,
    pub preverify_cu_used: u64,
}

impl RelayEnvelopeResponseProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bool(&mut out, 1, self.accepted);
        push_u32(&mut out, 2, self.error_code);
        push_string(&mut out, 3, &self.message);
        push_bytes(&mut out, 4, &self.tx_binding_hash);
        push_u64(&mut out, 5, self.preverify_cu_used);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            match (tag >> 3, tag & 0x7) {
                (1, 0) => msg.accepted = read_varint(data, &mut pos)? != 0,
                (2, 0) => msg.error_code = read_varint(data, &mut pos)? as u32,
                (3, 2) => {
                    msg.message = core::str::from_utf8(read_bytes(data, &mut pos)?)
                        .map_err(|_| WireError::InvalidUtf8)?
                        .into()
                }
                (4, 2) => msg.tx_binding_hash = read_bytes(data, &mut pos)?.to_vec(),
                (5, 0) => msg.preverify_cu_used = read_varint(data, &mut pos)?,
                (_, wt) => skip_field(data, &mut pos, wt)?,
            }
        }
        Ok(msg)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnionForwardResponseProto {
    pub accepted: bool,
    pub status: String,
    pub batch_window_ms: u64,
}

impl OnionForwardResponseProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bool(&mut out, 1, self.accepted);
        push_string(&mut out, 2, &self.status);
        push_u64(&mut out, 3, self.batch_window_ms);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            match (tag >> 3, tag & 0x7) {
                (1, 0) => msg.accepted = read_varint(data, &mut pos)? != 0,
                (2, 2) => {
                    msg.status = core::str::from_utf8(read_bytes(data, &mut pos)?)
                        .map_err(|_| WireError::InvalidUtf8)?
                        .into()
                }
                (3, 0) => msg.batch_window_ms = read_varint(data, &mut pos)?,
                (_, wt) => skip_field(data, &mut pos, wt)?,
            }
        }
        Ok(msg)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaddedShieldedEnvelopeProto {
    pub version: u32,
    pub payload: Vec<u8>,
    pub padding_len: u32,
}

impl PaddedShieldedEnvelopeProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, 1, self.version);
        push_bytes(&mut out, 2, &self.payload);
        push_u32(&mut out, 3, self.padding_len);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            match (tag >> 3, tag & 0x7) {
                (1, 0) => msg.version = read_varint(data, &mut pos)? as u32,
                (2, 2) => msg.payload = read_bytes(data, &mut pos)?.to_vec(),
                (3, 0) => msg.padding_len = read_varint(data, &mut pos)? as u32,
                (_, wt) => skip_field(data, &mut pos, wt)?,
            }
        }
        Ok(msg)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayEnvelopeRequestProto {
    pub ring_program_id: Vec<u8>,
    pub envelope: Option<PaddedShieldedEnvelopeProto>,
}

impl RelayEnvelopeRequestProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bytes(&mut out, 1, &self.ring_program_id);
        if let Some(env) = &self.envelope {
            push_bytes(&mut out, 2, &env.encode());
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            match (tag >> 3, tag & 0x7) {
                (1, 2) => msg.ring_program_id = read_bytes(data, &mut pos)?.to_vec(),
                (2, 2) => {
                    msg.envelope = Some(PaddedShieldedEnvelopeProto::decode(read_bytes(
                        data, &mut pos,
                    )?)?)
                }
                (_, wt) => skip_field(data, &mut pos, wt)?,
            }
        }
        Ok(msg)
    }
}
