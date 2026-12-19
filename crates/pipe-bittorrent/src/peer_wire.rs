//! BitTorrent peer wire protocol codec: BEP-3, BEP-9 (`ut_metadata`), BEP-10 (extensions),
//! BEP-11 (`ut_pex`), and BEP-52 (`hash_request` / `hashes` / `hash_reject`).

use crate::bencode::{self, Value as BValue};
use crate::error::{BtError, Result};
use crate::tracker::{encode_compact_peers_v4, parse_compact_peers_v4};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::Rng;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_STR: &[u8; 19] = b"BitTorrent protocol";
pub const HANDSHAKE_LEN: usize = 68;
pub const MAX_PEER_MESSAGE_LEN: usize = 256 * 1024;
pub const MAX_BITFIELD_PAYLOAD_LEN: usize = 64 * 1024;
pub const MAX_EXTENDED_PAYLOAD_LEN: usize = 64 * 1024;
pub const MAX_HASHES_PAYLOAD_LEN: usize = 32 * 1024 + 48;
pub const MAX_PIECE_PAYLOAD_LEN: usize = 128 * 1024 + 8;
pub const METADATA_PIECE_SIZE: usize = 16 * 1024;
pub const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;

pub const EXT_ID_HANDSHAKE: u8 = 0;
pub const LOCAL_EXT_UT_METADATA: u8 = 1;
pub const LOCAL_EXT_UT_PEX: u8 = 2;
/// Local BEP-10 message id we advertise for the `pipe_id` seeder identity proof extension.
pub const LOCAL_EXT_PIPE_ID: u8 = 3;
/// Local BEP-10 message id we advertise for BEP-55 `ut_holepunch` NAT traversal.
pub const LOCAL_EXT_UT_HOLEPUNCH: u8 = 4;
/// Name of the seeder identity proof extension in the BEP-10 handshake `m` dictionary.
pub const PIPE_ID_EXT_NAME: &[u8] = b"pipe_id";
/// Name of the BEP-55 holepunch extension in the BEP-10 handshake `m` dictionary.
pub const UT_HOLEPUNCH_EXT_NAME: &[u8] = b"ut_holepunch";
/// Maximum BEP-55 `ut_holepunch` payload size (IPv6: 1 type + 1 addr_type + 16 ip + 2 port + 4 err).
pub const MAX_HOLEPUNCH_MESSAGE_LEN: usize = 24;
/// Largest `pipe_id` message (bencoded dict) we parse; a request is 43 bytes, a response 131.
pub const MAX_PIPE_ID_MESSAGE_LEN: usize = 256;
/// Domain-separation prefix of the byte string a seeder signs with its node identity key.
pub const SEEDER_PROOF_DOMAIN: &[u8] = b"pipe-bt-seeder-proof-v1\n";
pub const SEEDER_PROOF_NONCE_LEN: usize = 32;

/// Generate a standard 20-byte Pipe BitTorrent peer ID (`-PB0300-<12 random>`).
pub fn generate_peer_id() -> [u8; 20] {
    let mut id = [0u8; 20];
    id[..8].copy_from_slice(b"-PB0300-");
    let mut rng = rand::thread_rng();
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for b in &mut id[8..] {
        *b = CHARS[rng.gen_range(0..CHARS.len())];
    }
    id
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handshake {
    pub reserved: [u8; 8],
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
}

impl Handshake {
    pub fn new(info_hash: [u8; 20], peer_id: [u8; 20], support_v2: bool) -> Self {
        let mut reserved = [0u8; 8];
        reserved[5] |= 0x10; // BEP-10 Extension Protocol
        reserved[7] |= 0x01; // BEP-5 DHT
        if support_v2 {
            reserved[7] |= 0x10; // BEP-52 BitTorrent v2 capable
        }
        Self {
            reserved,
            info_hash,
            peer_id,
        }
    }

    pub fn supports_extensions(&self) -> bool {
        (self.reserved[5] & 0x10) != 0
    }

    pub fn supports_v2(&self) -> bool {
        (self.reserved[7] & 0x10) != 0
    }

    pub fn encode(&self) -> [u8; HANDSHAKE_LEN] {
        let mut buf = [0u8; HANDSHAKE_LEN];
        buf[0] = 19;
        buf[1..20].copy_from_slice(PROTOCOL_STR);
        buf[20..28].copy_from_slice(&self.reserved);
        buf[28..48].copy_from_slice(&self.info_hash);
        buf[48..68].copy_from_slice(&self.peer_id);
        buf
    }

    pub fn decode(buf: &[u8; HANDSHAKE_LEN]) -> Result<Self> {
        if buf[0] != 19 || &buf[1..20] != PROTOCOL_STR {
            return Err(BtError::Protocol(
                "invalid BitTorrent protocol header".into(),
            ));
        }
        let mut reserved = [0u8; 8];
        let mut info_hash = [0u8; 20];
        let mut peer_id = [0u8; 20];
        reserved.copy_from_slice(&buf[20..28]);
        info_hash.copy_from_slice(&buf[28..48]);
        peer_id.copy_from_slice(&buf[48..68]);
        Ok(Self {
            reserved,
            info_hash,
            peer_id,
        })
    }
}

pub async fn write_handshake<S: AsyncWrite + Unpin>(stream: &mut S, hs: &Handshake) -> Result<()> {
    stream.write_all(&hs.encode()).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_handshake<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Handshake> {
    let mut buf = [0u8; HANDSHAKE_LEN];
    stream.read_exact(&mut buf).await?;
    Handshake::decode(&buf)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerMessage {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        block: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    Extended {
        ext_id: u8,
        payload: Vec<u8>,
    },
    // BEP-52 BitTorrent v2 hash messages
    HashRequest {
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    },
    Hashes {
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
        hashes: Vec<u8>,
    },
    HashReject {
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    },
}

impl PeerMessage {
    /// Approximate heap footprint of this decoded message for per-peer channel byte budgeting.
    pub fn approx_bytes(&self) -> usize {
        64 + match self {
            Self::Bitfield(bf) => bf.len(),
            Self::Piece { block, .. } => block.len(),
            Self::Extended { payload, .. } => payload.len(),
            Self::Hashes { hashes, .. } => hashes.len(),
            _ => 0,
        }
    }

    /// Encode the framed BitTorrent wire message directly into `out` in a single write without
    /// intermediate payload copies.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::KeepAlive => out.extend_from_slice(&[0, 0, 0, 0]),
            Self::Choke => write_frame(out, 0, &[]),
            Self::Unchoke => write_frame(out, 1, &[]),
            Self::Interested => write_frame(out, 2, &[]),
            Self::NotInterested => write_frame(out, 3, &[]),
            Self::Have(idx) => write_frame(out, 4, &idx.to_be_bytes()),
            Self::Bitfield(bf) => write_frame(out, 5, bf),
            Self::Request {
                index,
                begin,
                length,
            } => {
                let mut p = [0u8; 12];
                p[0..4].copy_from_slice(&index.to_be_bytes());
                p[4..8].copy_from_slice(&begin.to_be_bytes());
                p[8..12].copy_from_slice(&length.to_be_bytes());
                write_frame(out, 6, &p);
            }
            Self::Piece {
                index,
                begin,
                block,
            } => {
                let len = (9 + block.len()) as u32;
                out.reserve(4 + len as usize);
                out.extend_from_slice(&len.to_be_bytes());
                out.push(7);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(block);
            }
            Self::Cancel {
                index,
                begin,
                length,
            } => {
                let mut p = [0u8; 12];
                p[0..4].copy_from_slice(&index.to_be_bytes());
                p[4..8].copy_from_slice(&begin.to_be_bytes());
                p[8..12].copy_from_slice(&length.to_be_bytes());
                write_frame(out, 8, &p);
            }
            Self::Port(port) => write_frame(out, 9, &port.to_be_bytes()),
            Self::Extended { ext_id, payload } => {
                let len = (2 + payload.len()) as u32;
                out.reserve(4 + len as usize);
                out.extend_from_slice(&len.to_be_bytes());
                out.push(20);
                out.push(*ext_id);
                out.extend_from_slice(payload);
            }
            Self::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => write_frame(
                out,
                21,
                &encode_hash_hdr(pieces_root, *base_layer, *index, *length, *proof_layers),
            ),
            Self::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            } => {
                let len = (49 + hashes.len()) as u32;
                out.reserve(4 + len as usize);
                out.extend_from_slice(&len.to_be_bytes());
                out.push(22);
                out.extend_from_slice(&encode_hash_hdr(
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                ));
                out.extend_from_slice(hashes);
            }
            Self::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => write_frame(
                out,
                23,
                &encode_hash_hdr(pieces_root, *base_layer, *index, *length, *proof_layers),
            ),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let cap = match self {
            Self::KeepAlive => 4,
            Self::Choke | Self::Unchoke | Self::Interested | Self::NotInterested => 5,
            Self::Port(_) => 7,
            Self::Have(_) => 9,
            Self::Request { .. } | Self::Cancel { .. } => 17,
            Self::Bitfield(bf) => 5 + bf.len(),
            Self::Piece { block, .. } => 13 + block.len(),
            Self::Extended { payload, .. } => 6 + payload.len(),
            Self::HashRequest { .. } | Self::HashReject { .. } => 53,
            Self::Hashes { hashes, .. } => 53 + hashes.len(),
        };
        let mut out = Vec::with_capacity(cap);
        self.encode_into(&mut out);
        out
    }

    /// Encode small fixed-size control messages onto a stack buffer (zero heap allocation).
    fn encode_small(&self, buf: &mut [u8; 53]) -> Option<usize> {
        match self {
            Self::KeepAlive => {
                buf[..4].copy_from_slice(&[0, 0, 0, 0]);
                Some(4)
            }
            Self::Choke => Some(write_small_frame(buf, 0, &[])),
            Self::Unchoke => Some(write_small_frame(buf, 1, &[])),
            Self::Interested => Some(write_small_frame(buf, 2, &[])),
            Self::NotInterested => Some(write_small_frame(buf, 3, &[])),
            Self::Have(idx) => Some(write_small_frame(buf, 4, &idx.to_be_bytes())),
            Self::Request {
                index,
                begin,
                length,
            } => {
                let mut p = [0u8; 12];
                p[0..4].copy_from_slice(&index.to_be_bytes());
                p[4..8].copy_from_slice(&begin.to_be_bytes());
                p[8..12].copy_from_slice(&length.to_be_bytes());
                Some(write_small_frame(buf, 6, &p))
            }
            Self::Cancel {
                index,
                begin,
                length,
            } => {
                let mut p = [0u8; 12];
                p[0..4].copy_from_slice(&index.to_be_bytes());
                p[4..8].copy_from_slice(&begin.to_be_bytes());
                p[8..12].copy_from_slice(&length.to_be_bytes());
                Some(write_small_frame(buf, 8, &p))
            }
            Self::Port(port) => Some(write_small_frame(buf, 9, &port.to_be_bytes())),
            Self::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => Some(write_small_frame(
                buf,
                21,
                &encode_hash_hdr(pieces_root, *base_layer, *index, *length, *proof_layers),
            )),
            Self::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => Some(write_small_frame(
                buf,
                23,
                &encode_hash_hdr(pieces_root, *base_layer, *index, *length, *proof_layers),
            )),
            Self::Bitfield(_)
            | Self::Piece { .. }
            | Self::Extended { .. }
            | Self::Hashes { .. } => None,
        }
    }

    pub fn decode(id: u8, payload: Vec<u8>) -> Result<Self> {
        match id {
            0 => Ok(Self::Choke),
            1 => Ok(Self::Unchoke),
            2 => Ok(Self::Interested),
            3 => Ok(Self::NotInterested),
            4 => {
                if payload.len() != 4 {
                    return Err(BtError::Protocol("invalid Have payload".into()));
                }
                Ok(Self::Have(u32::from_be_bytes(
                    payload[..4].try_into().unwrap(),
                )))
            }
            5 => Ok(Self::Bitfield(payload)),
            6 => {
                if payload.len() != 12 {
                    return Err(BtError::Protocol("invalid Request payload".into()));
                }
                Ok(Self::Request {
                    index: u32::from_be_bytes(payload[0..4].try_into().unwrap()),
                    begin: u32::from_be_bytes(payload[4..8].try_into().unwrap()),
                    length: u32::from_be_bytes(payload[8..12].try_into().unwrap()),
                })
            }
            7 => {
                if payload.len() < 8 {
                    return Err(BtError::Protocol("short Piece payload".into()));
                }
                Ok(Self::Piece {
                    index: u32::from_be_bytes(payload[0..4].try_into().unwrap()),
                    begin: u32::from_be_bytes(payload[4..8].try_into().unwrap()),
                    block: payload[8..].to_vec(),
                })
            }
            8 => {
                if payload.len() != 12 {
                    return Err(BtError::Protocol("invalid Cancel payload".into()));
                }
                Ok(Self::Cancel {
                    index: u32::from_be_bytes(payload[0..4].try_into().unwrap()),
                    begin: u32::from_be_bytes(payload[4..8].try_into().unwrap()),
                    length: u32::from_be_bytes(payload[8..12].try_into().unwrap()),
                })
            }
            9 => {
                if payload.len() != 2 {
                    return Err(BtError::Protocol("invalid Port payload".into()));
                }
                Ok(Self::Port(u16::from_be_bytes([payload[0], payload[1]])))
            }
            20 => {
                if payload.is_empty() {
                    return Err(BtError::Protocol("empty Extended payload".into()));
                }
                Ok(Self::Extended {
                    ext_id: payload[0],
                    payload: payload[1..].to_vec(),
                })
            }
            21 => {
                let (root, base_layer, index, length, proof_layers) = decode_hash_hdr(&payload)?;
                Ok(Self::HashRequest {
                    pieces_root: root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                })
            }
            22 => {
                let (root, base_layer, index, length, proof_layers) = decode_hash_hdr(&payload)?;
                Ok(Self::Hashes {
                    pieces_root: root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes: payload[48..].to_vec(),
                })
            }
            23 => {
                let (root, base_layer, index, length, proof_layers) = decode_hash_hdr(&payload)?;
                Ok(Self::HashReject {
                    pieces_root: root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                })
            }
            other => Err(BtError::Protocol(format!(
                "unknown peer message id {other}"
            ))),
        }
    }
}

fn write_frame(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    let len = (1 + payload.len()) as u32;
    out.reserve(4 + len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(id);
    out.extend_from_slice(payload);
}

fn write_small_frame(buf: &mut [u8; 53], id: u8, payload: &[u8]) -> usize {
    let len = (1 + payload.len()) as u32;
    buf[0..4].copy_from_slice(&len.to_be_bytes());
    buf[4] = id;
    buf[5..5 + payload.len()].copy_from_slice(payload);
    5 + payload.len()
}

fn encode_hash_hdr(
    pieces_root: &[u8; 32],
    base_layer: u32,
    index: u32,
    length: u32,
    proof_layers: u32,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..32].copy_from_slice(pieces_root);
    out[32..36].copy_from_slice(&base_layer.to_be_bytes());
    out[36..40].copy_from_slice(&index.to_be_bytes());
    out[40..44].copy_from_slice(&length.to_be_bytes());
    out[44..48].copy_from_slice(&proof_layers.to_be_bytes());
    out
}

fn decode_hash_hdr(payload: &[u8]) -> Result<([u8; 32], u32, u32, u32, u32)> {
    if payload.len() < 48 {
        return Err(BtError::Protocol("short BEP-52 hash message".into()));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&payload[0..32]);
    let base_layer = u32::from_be_bytes(payload[32..36].try_into().unwrap());
    let index = u32::from_be_bytes(payload[36..40].try_into().unwrap());
    let length = u32::from_be_bytes(payload[40..44].try_into().unwrap());
    let proof_layers = u32::from_be_bytes(payload[44..48].try_into().unwrap());
    Ok((root, base_layer, index, length, proof_layers))
}

pub async fn write_message<S: AsyncWrite + Unpin>(stream: &mut S, msg: &PeerMessage) -> Result<()> {
    let mut stack = [0u8; 53];
    if let Some(n) = msg.encode_small(&mut stack) {
        stream.write_all(&stack[..n]).await?;
    } else {
        stream.write_all(&msg.encode()).await?;
    }
    stream.flush().await?;
    Ok(())
}

/// Bounded reusable buffer pool for 16 KiB BitTorrent `Piece` block payloads, eliminating ~65,536
/// heap allocations/frees per GiB on the high-throughput download hot path.
#[derive(Clone, Default)]
pub struct BlockBufPool {
    inner: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl BlockBufPool {
    const MAX_POOLED: usize = 128;
    const STANDARD_BLOCK_CAP: usize = 16 * 1024;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn take(&self, len: usize) -> Vec<u8> {
        if len <= Self::STANDARD_BLOCK_CAP {
            if let Some(mut buf) = self.inner.lock().unwrap_or_else(|e| e.into_inner()).pop() {
                buf.resize(len, 0);
                return buf;
            }
        }
        vec![0u8; len]
    }

    pub fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() == Self::STANDARD_BLOCK_CAP {
            buf.clear();
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() < Self::MAX_POOLED {
                guard.push(buf);
            }
        }
    }
}

pub async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> Result<PeerMessage> {
    read_message_pooled(stream, None).await
}

pub async fn read_message_pooled<S: AsyncRead + Unpin>(
    stream: &mut S,
    pool: Option<&BlockBufPool>,
) -> Result<PeerMessage> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(PeerMessage::KeepAlive);
    }
    if len > MAX_PEER_MESSAGE_LEN {
        return Err(BtError::Protocol(format!(
            "peer message length {len} exceeds maximum {MAX_PEER_MESSAGE_LEN}"
        )));
    }
    let mut id_buf = [0u8; 1];
    stream.read_exact(&mut id_buf).await?;
    let id = id_buf[0];
    let payload_len = len - 1;
    match id {
        0 => {
            if payload_len != 0 {
                return Err(BtError::Protocol("invalid Choke payload".into()));
            }
            Ok(PeerMessage::Choke)
        }
        1 => {
            if payload_len != 0 {
                return Err(BtError::Protocol("invalid Unchoke payload".into()));
            }
            Ok(PeerMessage::Unchoke)
        }
        2 => {
            if payload_len != 0 {
                return Err(BtError::Protocol("invalid Interested payload".into()));
            }
            Ok(PeerMessage::Interested)
        }
        3 => {
            if payload_len != 0 {
                return Err(BtError::Protocol("invalid NotInterested payload".into()));
            }
            Ok(PeerMessage::NotInterested)
        }
        4 => {
            if payload_len != 4 {
                return Err(BtError::Protocol("invalid Have payload".into()));
            }
            let mut p = [0u8; 4];
            stream.read_exact(&mut p).await?;
            Ok(PeerMessage::Have(u32::from_be_bytes(p)))
        }
        5 => {
            if payload_len > MAX_BITFIELD_PAYLOAD_LEN {
                return Err(BtError::Protocol(format!(
                    "Bitfield payload {payload_len} exceeds maximum {MAX_BITFIELD_PAYLOAD_LEN}"
                )));
            }
            let mut bf = vec![0u8; payload_len];
            if payload_len > 0 {
                stream.read_exact(&mut bf).await?;
            }
            Ok(PeerMessage::Bitfield(bf))
        }
        6 => {
            if payload_len != 12 {
                return Err(BtError::Protocol("invalid Request payload".into()));
            }
            let mut p = [0u8; 12];
            stream.read_exact(&mut p).await?;
            Ok(PeerMessage::Request {
                index: u32::from_be_bytes(p[0..4].try_into().unwrap()),
                begin: u32::from_be_bytes(p[4..8].try_into().unwrap()),
                length: u32::from_be_bytes(p[8..12].try_into().unwrap()),
            })
        }
        7 => {
            if !(8..=MAX_PIECE_PAYLOAD_LEN).contains(&payload_len) {
                return Err(BtError::Protocol("invalid Piece payload length".into()));
            }
            let mut hdr = [0u8; 8];
            stream.read_exact(&mut hdr).await?;
            let block_len = payload_len - 8;
            let mut block = match pool {
                Some(p) => p.take(block_len),
                None => vec![0u8; block_len],
            };
            if block_len > 0 {
                stream.read_exact(&mut block).await?;
            }
            Ok(PeerMessage::Piece {
                index: u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
                begin: u32::from_be_bytes(hdr[4..8].try_into().unwrap()),
                block,
            })
        }
        8 => {
            if payload_len != 12 {
                return Err(BtError::Protocol("invalid Cancel payload".into()));
            }
            let mut p = [0u8; 12];
            stream.read_exact(&mut p).await?;
            Ok(PeerMessage::Cancel {
                index: u32::from_be_bytes(p[0..4].try_into().unwrap()),
                begin: u32::from_be_bytes(p[4..8].try_into().unwrap()),
                length: u32::from_be_bytes(p[8..12].try_into().unwrap()),
            })
        }
        9 => {
            if payload_len != 2 {
                return Err(BtError::Protocol("invalid Port payload".into()));
            }
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok(PeerMessage::Port(u16::from_be_bytes(p)))
        }
        20 => {
            if !(1..=MAX_EXTENDED_PAYLOAD_LEN).contains(&payload_len) {
                return Err(BtError::Protocol("invalid Extended payload length".into()));
            }
            let mut ext_id = [0u8; 1];
            stream.read_exact(&mut ext_id).await?;
            let ext_len = payload_len - 1;
            let mut payload = vec![0u8; ext_len];
            if ext_len > 0 {
                stream.read_exact(&mut payload).await?;
            }
            Ok(PeerMessage::Extended {
                ext_id: ext_id[0],
                payload,
            })
        }
        21 => {
            if payload_len != 48 {
                return Err(BtError::Protocol(
                    "invalid BEP-52 HashRequest length".into(),
                ));
            }
            let mut hdr = [0u8; 48];
            stream.read_exact(&mut hdr).await?;
            let (pieces_root, base_layer, index, length, proof_layers) = decode_hash_hdr(&hdr)?;
            Ok(PeerMessage::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            })
        }
        22 => {
            if !(48..=MAX_HASHES_PAYLOAD_LEN).contains(&payload_len) {
                return Err(BtError::Protocol("invalid BEP-52 Hashes length".into()));
            }
            let mut hdr = [0u8; 48];
            stream.read_exact(&mut hdr).await?;
            let (pieces_root, base_layer, index, length, proof_layers) = decode_hash_hdr(&hdr)?;
            let hash_len = payload_len - 48;
            let mut hashes = vec![0u8; hash_len];
            if hash_len > 0 {
                stream.read_exact(&mut hashes).await?;
            }
            Ok(PeerMessage::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            })
        }
        23 => {
            if payload_len != 48 {
                return Err(BtError::Protocol("invalid BEP-52 HashReject length".into()));
            }
            let mut hdr = [0u8; 48];
            stream.read_exact(&mut hdr).await?;
            let (pieces_root, base_layer, index, length, proof_layers) = decode_hash_hdr(&hdr)?;
            Ok(PeerMessage::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            })
        }
        other => Err(BtError::Protocol(format!(
            "unknown peer message id {other}"
        ))),
    }
}

/// Parsed BEP-10 extension handshake.
#[derive(Clone, Debug, Default)]
pub struct ExtHandshake {
    pub ut_metadata: Option<u8>,
    pub ut_pex: Option<u8>,
    /// Message id the peer advertised for BEP-55 `ut_holepunch`.
    pub ut_holepunch: Option<u8>,
    /// Message id the peer advertised for the `pipe_id` seeder identity proof extension.
    pub pipe_id: Option<u8>,
    /// True when the peer advertises post-quantum TLS 1.3 peer transport (`pipe_tls: 1`).
    pub pipe_tls: bool,
    pub metadata_size: Option<usize>,
    pub listen_port: Option<u16>,
}

pub fn encode_ext_handshake(metadata_size: Option<usize>, listen_port: u16) -> Vec<u8> {
    encode_ext_handshake_ex(metadata_size, listen_port, true)
}

pub fn encode_ext_handshake_ex(
    metadata_size: Option<usize>,
    listen_port: u16,
    allow_pex: bool,
) -> Vec<u8> {
    encode_ext_handshake_with_pipe_id(metadata_size, listen_port, allow_pex, false)
}

/// Like `encode_ext_handshake_ex`, optionally advertising the `pipe_id` seeder identity proof
/// extension. Callers advertise it only for public torrents that have a v2 infohash and only
/// when the node identity key is available (a verifier advertises it to receive the answer).
pub fn encode_ext_handshake_with_pipe_id(
    metadata_size: Option<usize>,
    listen_port: u16,
    allow_pex: bool,
    advertise_pipe_id: bool,
) -> Vec<u8> {
    let mut m = BTreeMap::new();
    if advertise_pipe_id {
        m.insert(
            PIPE_ID_EXT_NAME.to_vec(),
            BValue::Int(LOCAL_EXT_PIPE_ID as i64),
        );
    }
    m.insert(
        b"ut_metadata".to_vec(),
        BValue::Int(LOCAL_EXT_UT_METADATA as i64),
    );
    if allow_pex {
        m.insert(
            UT_HOLEPUNCH_EXT_NAME.to_vec(),
            BValue::Int(LOCAL_EXT_UT_HOLEPUNCH as i64),
        );
        m.insert(b"ut_pex".to_vec(), BValue::Int(LOCAL_EXT_UT_PEX as i64));
    }

    let mut d = BTreeMap::new();
    d.insert(b"m".to_vec(), BValue::Dict(m));
    if let Some(sz) = metadata_size {
        d.insert(b"metadata_size".to_vec(), BValue::Int(sz as i64));
    }
    d.insert(b"p".to_vec(), BValue::Int(listen_port as i64));
    d.insert(b"pipe_tls".to_vec(), BValue::Int(1));
    d.insert(
        b"v".to_vec(),
        BValue::str(format!("pipe-bt/{}", env!("CARGO_PKG_VERSION"))),
    );
    bencode::encode(&BValue::Dict(d))
}

pub fn parse_ext_handshake(payload: &[u8]) -> Result<ExtHandshake> {
    let val = bencode::decode_lenient(payload)?;
    let mut out = ExtHandshake::default();
    if let Some(m) = val.dict_get(b"m") {
        out.ut_metadata = m
            .dict_get(b"ut_metadata")
            .and_then(BValue::as_int)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&id| id > 0);
        out.ut_pex = m
            .dict_get(b"ut_pex")
            .and_then(BValue::as_int)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&id| id > 0);
        out.ut_holepunch = m
            .dict_get(UT_HOLEPUNCH_EXT_NAME)
            .and_then(BValue::as_int)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&id| id > 0);
        out.pipe_id = m
            .dict_get(PIPE_ID_EXT_NAME)
            .and_then(BValue::as_int)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|&id| id > 0);
    }
    if let Some(sz) = val
        .dict_get(b"metadata_size")
        .and_then(BValue::as_int)
        .filter(|&n| n > 0 && (n as usize) <= MAX_METADATA_SIZE)
    {
        out.metadata_size = Some(sz as usize);
    }
    if let Some(p) = val
        .dict_get(b"p")
        .and_then(BValue::as_int)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
    {
        out.listen_port = Some(p);
    }
    out.pipe_tls = val
        .dict_get(b"pipe_tls")
        .and_then(BValue::as_int)
        .is_some_and(|n| n > 0);
    Ok(out)
}

/// BEP-55 `ut_holepunch` error codes.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolepunchError {
    NoSuchPeer = 1,
    NotConnected = 2,
    NoSupport = 3,
    NoSelf = 4,
}

/// BEP-55 `ut_holepunch` binary extension message (IPv4 = 12 B, IPv6 = 24 B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolepunchMessage {
    Rendezvous(SocketAddr),
    Connect(SocketAddr),
    Error { addr: SocketAddr, code: u32 },
}

impl HolepunchMessage {
    pub fn encode(&self) -> Vec<u8> {
        let (msg_type, addr, err_code) = match *self {
            Self::Rendezvous(addr) => (0u8, addr, 0u32),
            Self::Connect(addr) => (1u8, addr, 0u32),
            Self::Error { addr, code } => (2u8, addr, code),
        };
        let mut out = Vec::with_capacity(MAX_HOLEPUNCH_MESSAGE_LEN);
        out.push(msg_type);
        match addr {
            SocketAddr::V4(v4) => {
                out.push(0u8);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                out.push(1u8);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        out.extend_from_slice(&err_code.to_be_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() < 12 || payload.len() > MAX_HOLEPUNCH_MESSAGE_LEN {
            return Err(BtError::Protocol(
                "invalid ut_holepunch payload length".into(),
            ));
        }
        let msg_type = payload[0];
        let addr_type = payload[1];
        let (addr, err_offset) = match addr_type {
            0 => {
                if payload.len() != 12 {
                    return Err(BtError::Protocol(
                        "invalid IPv4 ut_holepunch payload length".into(),
                    ));
                }
                let ip = Ipv4Addr::new(payload[2], payload[3], payload[4], payload[5]);
                let port = u16::from_be_bytes([payload[6], payload[7]]);
                (SocketAddr::V4(SocketAddrV4::new(ip, port)), 8usize)
            }
            1 => {
                if payload.len() != 24 {
                    return Err(BtError::Protocol(
                        "invalid IPv6 ut_holepunch payload length".into(),
                    ));
                }
                let octets: [u8; 16] = payload[2..18].try_into().unwrap();
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([payload[18], payload[19]]);
                (SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)), 20usize)
            }
            _ => {
                return Err(BtError::Protocol(format!(
                    "unknown ut_holepunch addr_type {addr_type}"
                )));
            }
        };
        let err_code = u32::from_be_bytes(payload[err_offset..err_offset + 4].try_into().unwrap());
        match msg_type {
            0 => Ok(Self::Rendezvous(addr)),
            1 => Ok(Self::Connect(addr)),
            2 => Ok(Self::Error {
                addr,
                code: err_code,
            }),
            _ => Err(BtError::Protocol(format!(
                "unknown ut_holepunch msg_type {msg_type}"
            ))),
        }
    }
}

/// BEP-9 `ut_metadata` message variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataMessage {
    Request {
        piece: usize,
    },
    Data {
        piece: usize,
        total_size: usize,
        data: Vec<u8>,
    },
    Reject {
        piece: usize,
    },
}

impl MetadataMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut d = BTreeMap::new();
        match self {
            Self::Request { piece } => {
                d.insert(b"msg_type".to_vec(), BValue::Int(0));
                d.insert(b"piece".to_vec(), BValue::Int(*piece as i64));
                bencode::encode(&BValue::Dict(d))
            }
            Self::Data {
                piece,
                total_size,
                data,
            } => {
                d.insert(b"msg_type".to_vec(), BValue::Int(1));
                d.insert(b"piece".to_vec(), BValue::Int(*piece as i64));
                d.insert(b"total_size".to_vec(), BValue::Int(*total_size as i64));
                let mut out = bencode::encode(&BValue::Dict(d));
                out.extend_from_slice(data);
                out
            }
            Self::Reject { piece } => {
                d.insert(b"msg_type".to_vec(), BValue::Int(2));
                d.insert(b"piece".to_vec(), BValue::Int(*piece as i64));
                bencode::encode(&BValue::Dict(d))
            }
        }
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let (val, consumed) = bencode::decode_prefix(raw)?;
        let msg_type = val
            .dict_get(b"msg_type")
            .and_then(BValue::as_int)
            .ok_or_else(|| BtError::Protocol("ut_metadata missing msg_type".into()))?;
        let piece = val
            .dict_get(b"piece")
            .and_then(BValue::as_int)
            .filter(|&n| n >= 0)
            .ok_or_else(|| BtError::Protocol("ut_metadata missing piece".into()))?
            as usize;
        match msg_type {
            0 => Ok(Self::Request { piece }),
            1 => {
                let total_size = val
                    .dict_get(b"total_size")
                    .and_then(BValue::as_int)
                    .filter(|&n| n > 0 && (n as usize) <= MAX_METADATA_SIZE)
                    .ok_or_else(|| BtError::Protocol("ut_metadata invalid total_size".into()))?
                    as usize;
                Ok(Self::Data {
                    piece,
                    total_size,
                    data: raw[consumed..].to_vec(),
                })
            }
            2 => Ok(Self::Reject { piece }),
            other => Err(BtError::Protocol(format!(
                "unknown ut_metadata msg_type {other}"
            ))),
        }
    }
}

/// The exact byte string a seeder signs with its node identity key to answer a `pipe_id`
/// proof request:
///
/// `b"pipe-bt-seeder-proof-v1\n"` ++ 64 lowercase hex chars of the torrent's v2 (SHA-256)
/// infohash ++ `b"\n"` ++ 64 lowercase hex chars of the verifier's 32-byte nonce.
///
/// The fixed prefix domain-separates this signature from everything else the node key signs,
/// the infohash binds it to one torrent, and the verifier's nonce makes it fresh.
pub fn seeder_proof_signing_message(infohash_v2_hex: &str, nonce: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SEEDER_PROOF_DOMAIN.len() + infohash_v2_hex.len() + 1 + 64);
    msg.extend_from_slice(SEEDER_PROOF_DOMAIN);
    msg.extend_from_slice(infohash_v2_hex.to_ascii_lowercase().as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(hex::encode(nonce).as_bytes());
    msg
}

/// Is `s` a v2 infohash as it appears in the signed message (64 hex characters)?
fn is_v2_infohash_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `pipe_id` request sent by a verifier: `{"nonce": <32 bytes>, "q": "proof"}`.
pub fn encode_seeder_proof_request(nonce: &[u8; 32]) -> Vec<u8> {
    let mut d = BTreeMap::new();
    d.insert(b"nonce".to_vec(), BValue::Bytes(nonce.to_vec()));
    d.insert(b"q".to_vec(), BValue::str("proof"));
    bencode::encode(&BValue::Dict(d))
}

/// Parse a `pipe_id` proof request, returning the nonce. `None` for anything that is not a
/// well-formed request (oversized, not a dict, wrong `q`, nonce not exactly 32 bytes).
pub fn decode_seeder_proof_request(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() > MAX_PIPE_ID_MESSAGE_LEN {
        return None;
    }
    let val = bencode::decode_lenient(raw).ok()?;
    if val.dict_get(b"q").and_then(BValue::as_bytes) != Some(b"proof".as_slice()) {
        return None;
    }
    val.dict_get(b"nonce")
        .and_then(BValue::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
}

/// `pipe_id` response: `{"pk": <32 bytes>, "r": "proof", "sig": <64 bytes>}`.
pub fn encode_seeder_proof_response(public_key: &[u8; 32], signature: &[u8; 64]) -> Vec<u8> {
    let mut d = BTreeMap::new();
    d.insert(b"pk".to_vec(), BValue::Bytes(public_key.to_vec()));
    d.insert(b"r".to_vec(), BValue::str("proof"));
    d.insert(b"sig".to_vec(), BValue::Bytes(signature.to_vec()));
    bencode::encode(&BValue::Dict(d))
}

/// Parse a `pipe_id` proof response into `(public key, signature)`.
pub fn decode_seeder_proof_response(raw: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    if raw.len() > MAX_PIPE_ID_MESSAGE_LEN {
        return None;
    }
    let val = bencode::decode_lenient(raw).ok()?;
    if val.dict_get(b"r").and_then(BValue::as_bytes) != Some(b"proof".as_slice()) {
        return None;
    }
    let pk = val
        .dict_get(b"pk")
        .and_then(BValue::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())?;
    let sig = val
        .dict_get(b"sig")
        .and_then(BValue::as_bytes)
        .and_then(|b| <[u8; 64]>::try_from(b).ok())?;
    Some((pk, sig))
}

/// Build the encoded `pipe_id` response to a proof request with `nonce` for the torrent whose
/// v2 infohash is `infohash_v2_hex`. `None` when the infohash is not a v2 (SHA-256) infohash.
pub fn sign_seeder_proof(
    key: &SigningKey,
    infohash_v2_hex: &str,
    nonce: &[u8; 32],
) -> Option<Vec<u8>> {
    if !is_v2_infohash_hex(infohash_v2_hex) {
        return None;
    }
    let sig = key.sign(&seeder_proof_signing_message(infohash_v2_hex, nonce));
    Some(encode_seeder_proof_response(
        &key.verifying_key().to_bytes(),
        &sig.to_bytes(),
    ))
}

/// Verify a seeder proof (strict Ed25519 verification, as a verifier should).
pub fn verify_seeder_proof(
    infohash_v2_hex: &str,
    nonce: &[u8; 32],
    public_key: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    if !is_v2_infohash_hex(infohash_v2_hex) {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let msg = seeder_proof_signing_message(infohash_v2_hex, nonce);
    vk.verify_strict(&msg, &Signature::from_bytes(signature))
        .is_ok()
}

/// Encode BEP-11 `ut_pex` added peers payload.
pub fn encode_pex(added: &[SocketAddr]) -> Vec<u8> {
    let mut d = BTreeMap::new();
    let compact = encode_compact_peers_v4(added);
    let v4_count = compact.len() / 6;
    d.insert(b"added".to_vec(), BValue::Bytes(compact));
    d.insert(b"added.f".to_vec(), BValue::Bytes(vec![0u8; v4_count]));
    bencode::encode(&BValue::Dict(d))
}

/// Decode BEP-11 `ut_pex` added IPv4 peers.
pub fn parse_pex(raw: &[u8]) -> Result<Vec<SocketAddr>> {
    let val = bencode::decode_lenient(raw)?;
    Ok(val
        .dict_get(b"added")
        .and_then(BValue::as_bytes)
        .map(parse_compact_peers_v4)
        .unwrap_or_default())
}

/// Inspect a peer bitfield wire slice for whether piece `index` is set.
pub fn bitfield_has(bf: &[u8], index: usize) -> bool {
    let byte = index / 8;
    let bit = 7 - (index % 8);
    bf.get(byte).is_some_and(|b| (b & (1 << bit)) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_messages_roundtrip() {
        let hs = Handshake::new([0xAA; 20], generate_peer_id(), true);
        let decoded = Handshake::decode(&hs.encode()).unwrap();
        assert_eq!(decoded, hs);
        assert!(decoded.supports_extensions());
        assert!(decoded.supports_v2());

        let hr = PeerMessage::HashRequest {
            pieces_root: [0x33; 32],
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
        };
        let raw = hr.encode();
        let parsed = PeerMessage::decode(raw[4], raw[5..].to_vec()).unwrap();
        assert_eq!(parsed, hr);

        let meta_msg = MetadataMessage::Data {
            piece: 0,
            total_size: 5,
            data: b"hello".to_vec(),
        };
        assert_eq!(
            MetadataMessage::decode(&meta_msg.encode()).unwrap(),
            meta_msg
        );
    }

    #[test]
    fn adversarial_peer_wire_and_torrent_fuzz_corpus_never_panics() {
        let mut x = 0xD1B5_4A32_D192_ED03u64;
        for i in 0..1500u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x as usize) % 256;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x & 0xff) as u8;
            }
            if let Ok(arr) = <[u8; 68]>::try_from(buf.as_slice()) {
                let _ = Handshake::decode(&arr);
            }
            let _ = PeerMessage::decode((i & 0xff) as u8, buf.clone());
            let _ = MetadataMessage::decode(&buf);
            let _ = parse_ext_handshake(&buf);
            let _ = parse_pex(&buf);
            let _ = crate::pack::parse_torrent(&buf);
        }
    }

    #[tokio::test]
    async fn read_message_rejects_oversized_frame_by_message_type_before_allocating() {
        // Choke (id=0) with payload_len=100 must be rejected immediately without reading payload
        let mut bad_choke = Vec::new();
        bad_choke.extend_from_slice(&101u32.to_be_bytes());
        bad_choke.push(0u8);
        let mut cur = std::io::Cursor::new(bad_choke);
        assert!(read_message(&mut cur).await.is_err());

        // Bitfield (id=5) claiming > MAX_BITFIELD_PAYLOAD_LEN must be rejected before allocating
        let mut bad_bf = Vec::new();
        bad_bf.extend_from_slice(&((MAX_BITFIELD_PAYLOAD_LEN as u32) + 2).to_be_bytes());
        bad_bf.push(5u8);
        let mut cur_bf = std::io::Cursor::new(bad_bf);
        assert!(read_message(&mut cur_bf).await.is_err());

        // Unknown message id must be rejected immediately
        let mut bad_unknown = Vec::new();
        bad_unknown.extend_from_slice(&50u32.to_be_bytes());
        bad_unknown.push(99u8);
        let mut cur_u = std::io::Cursor::new(bad_unknown);
        assert!(read_message(&mut cur_u).await.is_err());
    }

    #[test]
    fn ext_handshake_omits_ut_pex_for_private_torrents() {
        let public_hs = encode_ext_handshake_ex(Some(1024), 6881, true);
        let parsed_pub = parse_ext_handshake(&public_hs).unwrap();
        assert!(parsed_pub.ut_pex.is_some());

        let private_hs = encode_ext_handshake_ex(Some(1024), 6881, false);
        let parsed_priv = parse_ext_handshake(&private_hs).unwrap();
        assert!(
            parsed_priv.ut_pex.is_none(),
            "BEP-27 private torrents must omit ut_pex from extension handshake"
        );
    }

    const PROOF_VECTOR_INFOHASH: &str =
        "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da";

    fn proof_vector_nonce() -> [u8; 32] {
        let mut nonce = [0u8; 32];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = i as u8;
        }
        nonce
    }

    #[test]
    fn seeder_proof_signing_message_matches_fixed_vector() {
        let nonce = proof_vector_nonce();
        let msg = seeder_proof_signing_message(PROOF_VECTOR_INFOHASH, &nonce);
        let expected: &[u8] = b"pipe-bt-seeder-proof-v1\n\
            01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da\n\
            000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert_eq!(msg, expected);
        assert_eq!(msg.len(), 24 + 64 + 1 + 64);
        assert_eq!(
            hex::encode(&msg),
            "706970652d62742d7365656465722d70726f6f662d76310a\
             30313038306631363164323432623332333934303437346535353563363336613731373837663836\
             386439343962613261396230623762656335636364336461\
             0a\
             30303031303230333034303530363037303830393061306230633064306530663130313131323133\
             313431353136313731383139316131623163316431653166"
        );
        // The infohash is always signed in lowercase, however the caller spells it.
        assert_eq!(
            seeder_proof_signing_message(&PROOF_VECTOR_INFOHASH.to_ascii_uppercase(), &nonce),
            msg
        );
        // Nonce bytes are hex-encoded (lowercase), never embedded raw.
        let ff = seeder_proof_signing_message(PROOF_VECTOR_INFOHASH, &[0xAB; 32]);
        assert!(ff.ends_with("ab".repeat(32).as_bytes()));

        // Ed25519 is deterministic: pin the signature for a fixed key.
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let resp = sign_seeder_proof(&key, PROOF_VECTOR_INFOHASH, &nonce).unwrap();
        let (pk, sig) = decode_seeder_proof_response(&resp).unwrap();
        assert_eq!(pk, key.verifying_key().to_bytes());
        assert_eq!(
            hex::encode(pk),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(
            hex::encode(sig),
            "d3c4ceff93c59940a66a0b7c1381843a5f36246d5c627188b2b91edb4c444ea9\
             bcc27e0b0c588730a4f191345cdb2295e52168f97e631ae94ddd35a0e836170a"
        );
        assert!(verify_seeder_proof(
            PROOF_VECTOR_INFOHASH,
            &nonce,
            &pk,
            &sig
        ));
    }

    #[test]
    fn seeder_proof_request_and_response_roundtrip_and_reject_malformed() {
        let nonce = proof_vector_nonce();
        // Request: exact canonical wire bytes and round-trip.
        let req = encode_seeder_proof_request(&nonce);
        let mut expected_req = b"d5:nonce32:".to_vec();
        expected_req.extend_from_slice(&nonce);
        expected_req.extend_from_slice(b"1:q5:proofe");
        assert_eq!(req, expected_req);
        assert_eq!(decode_seeder_proof_request(&req), Some(nonce));
        // Key order is not significant for a third-party encoder.
        let mut unsorted = b"d1:q5:proof5:nonce32:".to_vec();
        unsorted.extend_from_slice(&nonce);
        unsorted.push(b'e');
        assert_eq!(decode_seeder_proof_request(&unsorted), Some(nonce));

        // Response: exact canonical wire bytes and round-trip.
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let resp = sign_seeder_proof(&key, PROOF_VECTOR_INFOHASH, &nonce).unwrap();
        assert!(resp.len() <= MAX_PIPE_ID_MESSAGE_LEN);
        let (pk, sig) = decode_seeder_proof_response(&resp).unwrap();
        assert_eq!(encode_seeder_proof_response(&pk, &sig), resp);
        assert!(resp.starts_with(b"d2:pk32:"));
        assert_eq!(&resp[8 + 32..8 + 32 + 18], b"1:r5:proof3:sig64:".as_slice());
        assert_eq!(resp.len(), 8 + 32 + 18 + 64 + 1);
        assert!(verify_seeder_proof(
            PROOF_VECTOR_INFOHASH,
            &nonce,
            &pk,
            &sig
        ));

        // The signature is bound to the torrent, the nonce and the key.
        let other_ih = "ff".repeat(32);
        assert!(!verify_seeder_proof(&other_ih, &nonce, &pk, &sig));
        assert!(!verify_seeder_proof(
            PROOF_VECTOR_INFOHASH,
            &[9u8; 32],
            &pk,
            &sig
        ));
        let other_pk = SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_seeder_proof(
            PROOF_VECTOR_INFOHASH,
            &nonce,
            &other_pk,
            &sig
        ));
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!verify_seeder_proof(
            PROOF_VECTOR_INFOHASH,
            &nonce,
            &pk,
            &bad_sig
        ));

        // No proof for a torrent without a v2 (64 hex chars) infohash.
        assert!(sign_seeder_proof(&key, &"ab".repeat(20), &nonce).is_none());
        assert!(sign_seeder_proof(&key, "", &nonce).is_none());
        assert!(sign_seeder_proof(&key, &"zz".repeat(32), &nonce).is_none());
        assert!(!verify_seeder_proof(&"ab".repeat(20), &nonce, &pk, &sig));

        // Malformed requests are ignored (None), never an error or a panic.
        let short = {
            let mut d = BTreeMap::new();
            d.insert(b"nonce".to_vec(), BValue::Bytes(vec![1u8; 31]));
            d.insert(b"q".to_vec(), BValue::str("proof"));
            bencode::encode(&BValue::Dict(d))
        };
        assert_eq!(decode_seeder_proof_request(&short), None);
        let long = {
            let mut d = BTreeMap::new();
            d.insert(b"nonce".to_vec(), BValue::Bytes(vec![1u8; 33]));
            d.insert(b"q".to_vec(), BValue::str("proof"));
            bencode::encode(&BValue::Dict(d))
        };
        assert_eq!(decode_seeder_proof_request(&long), None);
        let wrong_q = {
            let mut d = BTreeMap::new();
            d.insert(b"nonce".to_vec(), BValue::Bytes(nonce.to_vec()));
            d.insert(b"q".to_vec(), BValue::str("prove"));
            bencode::encode(&BValue::Dict(d))
        };
        assert_eq!(decode_seeder_proof_request(&wrong_q), None);
        let int_nonce = b"d5:noncei5e1:q5:proofe";
        assert_eq!(decode_seeder_proof_request(int_nonce), None);
        assert_eq!(decode_seeder_proof_request(b""), None);
        assert_eq!(decode_seeder_proof_request(b"i1e"), None);
        assert_eq!(decode_seeder_proof_request(&req[..req.len() - 1]), None);
        let mut trailing = req.clone();
        trailing.extend_from_slice(b"junk");
        assert_eq!(decode_seeder_proof_request(&trailing), None);
        // A response is not a request and vice versa.
        assert_eq!(decode_seeder_proof_request(&resp), None);
        assert_eq!(decode_seeder_proof_response(&req), None);
        // Oversized messages are ignored even when otherwise valid.
        let oversized = {
            let mut d = BTreeMap::new();
            d.insert(b"nonce".to_vec(), BValue::Bytes(nonce.to_vec()));
            d.insert(b"pad".to_vec(), BValue::Bytes(vec![0u8; 256]));
            d.insert(b"q".to_vec(), BValue::str("proof"));
            bencode::encode(&BValue::Dict(d))
        };
        assert!(oversized.len() > MAX_PIPE_ID_MESSAGE_LEN);
        assert_eq!(decode_seeder_proof_request(&oversized), None);
        // Unknown extra keys within the size cap are tolerated (forward compatibility).
        let extra = {
            let mut d = BTreeMap::new();
            d.insert(b"nonce".to_vec(), BValue::Bytes(nonce.to_vec()));
            d.insert(b"q".to_vec(), BValue::str("proof"));
            d.insert(b"v".to_vec(), BValue::Int(1));
            bencode::encode(&BValue::Dict(d))
        };
        assert_eq!(decode_seeder_proof_request(&extra), Some(nonce));
    }

    #[test]
    fn ext_handshake_advertises_pipe_id_only_when_asked() {
        let plain = encode_ext_handshake_ex(Some(1024), 6881, true);
        assert_eq!(parse_ext_handshake(&plain).unwrap().pipe_id, None);
        assert!(!plain.windows(7).any(|w| w == b"pipe_id"));
        assert_eq!(
            plain,
            encode_ext_handshake_with_pipe_id(Some(1024), 6881, true, false)
        );

        let with = encode_ext_handshake_with_pipe_id(Some(1024), 6881, true, true);
        let parsed = parse_ext_handshake(&with).unwrap();
        assert_eq!(parsed.pipe_id, Some(LOCAL_EXT_PIPE_ID));
        assert_eq!(parsed.ut_metadata, Some(LOCAL_EXT_UT_METADATA));
        assert_eq!(parsed.ut_pex, Some(LOCAL_EXT_UT_PEX));
        assert_eq!(parsed.ut_holepunch, Some(LOCAL_EXT_UT_HOLEPUNCH));
        assert!(with.windows(13).any(|w| w == b"7:pipe_idi3e1"));
        // Local ids are distinct.
        assert_ne!(LOCAL_EXT_PIPE_ID, LOCAL_EXT_UT_METADATA);
        assert_ne!(LOCAL_EXT_PIPE_ID, LOCAL_EXT_UT_PEX);
        assert_ne!(LOCAL_EXT_PIPE_ID, LOCAL_EXT_UT_HOLEPUNCH);
        assert_ne!(LOCAL_EXT_UT_HOLEPUNCH, LOCAL_EXT_UT_PEX);
        assert_ne!(LOCAL_EXT_PIPE_ID, EXT_ID_HANDSHAKE);

        // Private torrents must omit ut_holepunch just like ut_pex (BEP-27).
        let priv_hs = encode_ext_handshake_ex(Some(1024), 6881, false);
        assert_eq!(parse_ext_handshake(&priv_hs).unwrap().ut_holepunch, None);

        // BEP-55 ut_holepunch binary codec roundtrips for IPv4 & IPv6 and rejects malformed input.
        let v4: SocketAddr = "198.51.100.7:6881".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::42]:6881".parse().unwrap();
        for msg in [
            HolepunchMessage::Rendezvous(v4),
            HolepunchMessage::Connect(v6),
            HolepunchMessage::Error {
                addr: v4,
                code: HolepunchError::NotConnected as u32,
            },
        ] {
            let wire = msg.encode();
            assert_eq!(HolepunchMessage::decode(&wire).unwrap(), msg);
        }
        assert!(HolepunchMessage::decode(&[0u8; 11]).is_err());
        assert!(HolepunchMessage::decode(&[0u8; 13]).is_err());
        let mut bad_type = HolepunchMessage::Rendezvous(v4).encode();
        bad_type[0] = 9;
        assert!(HolepunchMessage::decode(&bad_type).is_err());
        let mut bad_addr_type = HolepunchMessage::Rendezvous(v4).encode();
        bad_addr_type[1] = 2;
        assert!(HolepunchMessage::decode(&bad_addr_type).is_err());

        // A peer disabling the extension (id 0) or sending junk does not advertise it.
        assert_eq!(
            parse_ext_handshake(b"d1:md7:pipe_idi0eee").unwrap().pipe_id,
            None
        );
        assert_eq!(
            parse_ext_handshake(b"d1:md7:pipe_idi300eee")
                .unwrap()
                .pipe_id,
            None
        );
        assert_eq!(
            parse_ext_handshake(b"d1:md7:pipe_idi9eee").unwrap().pipe_id,
            Some(9)
        );
    }
}
