use crate::error::{Result, SbpfError};
use crate::limits::{
    MAX_CONFIG_BYTES, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADER_COUNT,
    MAX_STREAM_PAYLOAD_BYTES,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};

pub const INPUT_MAGIC: u32 = 0x5049_5045; // "PIPE" in big-endian bytes -> LE u32
pub const ABI_VERSION: u32 = 1;
pub const TRIGGER_HTTP: u32 = 1;
pub const TRIGGER_SOLANA_STREAM: u32 = 2;
pub const INPUT_HEADER_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    Http,
    SolanaStream,
}

impl TriggerKind {
    pub fn as_u32(self) -> u32 {
        match self {
            TriggerKind::Http => TRIGGER_HTTP,
            TriggerKind::SolanaStream => TRIGGER_SOLANA_STREAM,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpInputMeta<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
}

#[derive(Clone, Debug)]
pub struct StreamInputMeta<'a> {
    pub slot: u64,
    pub seq_no: u64,
    pub origin_ts_ms: i64,
    pub payload_kind: u32,
    pub frame_flags: u32,
    pub feed_id: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpOutput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamVerdict {
    /// Forward the original `SignedFrame` with `origin_sig` untouched.
    Pass,
    /// Suppress the frame before egress.
    Drop,
    /// Emit custom transformed bytes in a distinctly flagged, node-signed `ProgramFrame`.
    Emit(Bytes),
    /// Program returned a non-zero error code or trapped.
    Error(u64),
}

fn push_header(
    out: &mut Vec<u8>,
    trigger: TriggerKind,
    flags: u32,
    config_len: usize,
    meta_len: usize,
    payload_len: usize,
) {
    out.extend_from_slice(&INPUT_MAGIC.to_le_bytes());
    out.extend_from_slice(&ABI_VERSION.to_le_bytes());
    out.extend_from_slice(&trigger.as_u32().to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(config_len as u32).to_le_bytes());
    out.extend_from_slice(&(meta_len as u32).to_le_bytes());
    out.extend_from_slice(&(payload_len as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
}

/// Encode an HTTP request into the canonical `pipe-sbpf-v1` input envelope.
///
/// Layout:
/// - 32-byte header: magic, abi_version, trigger_kind=1, flags, config_len, meta_len, payload_len, reserved
/// - `config` bytes
/// - `meta`: method_len(u16), path_len(u16), query_len(u16), header_count(u16),
///   method, path, query, repeated (k_len:u16, v_len:u16, k, v)
/// - `payload` (HTTP request body)
pub fn encode_http_input(
    config: &[u8],
    meta: &HttpInputMeta<'_>,
    payload: &[u8],
    flags: u32,
) -> Result<Vec<u8>> {
    if config.len() > MAX_CONFIG_BYTES {
        return Err(SbpfError::InvalidInput(format!(
            "config size {} exceeds max {}",
            config.len(),
            MAX_CONFIG_BYTES
        )));
    }
    if payload.len() > MAX_HTTP_BODY_BYTES {
        return Err(SbpfError::InvalidInput(format!(
            "HTTP body size {} exceeds max {}",
            payload.len(),
            MAX_HTTP_BODY_BYTES
        )));
    }
    let method_b = meta.method.as_bytes();
    let path_b = meta.path.as_bytes();
    let query_b = meta.query.as_bytes();
    if method_b.len() > u16::MAX as usize
        || path_b.len() > u16::MAX as usize
        || query_b.len() > u16::MAX as usize
    {
        return Err(SbpfError::InvalidInput("HTTP meta field too long".into()));
    }
    let mut header_bytes = 0usize;
    let mut filtered_headers: Vec<(&[u8], &[u8])> = Vec::new();
    for (k, v) in meta.headers {
        if filtered_headers.len() >= MAX_HTTP_HEADER_COUNT {
            break;
        }
        let kl = k.to_ascii_lowercase();
        // Never leak secrets or internal Pipe headers into customer programs.
        if kl == "authorization"
            || kl == "cookie"
            || kl.starts_with("x-pipe-")
            || kl == "proxy-authorization"
        {
            continue;
        }
        let kb = kl.as_bytes();
        let vb = v.as_bytes();
        if kb.len() > u16::MAX as usize || vb.len() > u16::MAX as usize {
            continue;
        }
        if header_bytes
            .saturating_add(kb.len())
            .saturating_add(vb.len())
            > MAX_HTTP_HEADER_BYTES
        {
            break;
        }
        header_bytes += kb.len() + vb.len();
        filtered_headers.push((k.as_bytes(), vb));
    }

    let mut meta_buf = Vec::with_capacity(
        8 + method_b.len()
            + path_b.len()
            + query_b.len()
            + header_bytes
            + filtered_headers.len() * 4,
    );
    meta_buf.extend_from_slice(&(method_b.len() as u16).to_le_bytes());
    meta_buf.extend_from_slice(&(path_b.len() as u16).to_le_bytes());
    meta_buf.extend_from_slice(&(query_b.len() as u16).to_le_bytes());
    meta_buf.extend_from_slice(&(filtered_headers.len() as u16).to_le_bytes());
    meta_buf.extend_from_slice(method_b);
    meta_buf.extend_from_slice(path_b);
    meta_buf.extend_from_slice(query_b);
    for (kb, vb) in filtered_headers {
        meta_buf.extend_from_slice(&(kb.len() as u16).to_le_bytes());
        meta_buf.extend_from_slice(&(vb.len() as u16).to_le_bytes());
        meta_buf.extend_from_slice(kb);
        meta_buf.extend_from_slice(vb);
    }

    let mut out =
        Vec::with_capacity(INPUT_HEADER_LEN + config.len() + meta_buf.len() + payload.len());
    push_header(
        &mut out,
        TriggerKind::Http,
        flags,
        config.len(),
        meta_buf.len(),
        payload.len(),
    );
    out.extend_from_slice(config);
    out.extend_from_slice(&meta_buf);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode a Solana stream frame into the canonical `pipe-sbpf-v1` input envelope.
///
/// Meta layout (36 + feed_id_len bytes):
/// `slot: u64`, `seq_no: u64`, `origin_ts_ms: i64`, `payload_kind: u32`,
/// `frame_flags: u32`, `feed_id_len: u32`, `feed_id` bytes.
pub fn encode_stream_input(
    config: &[u8],
    meta: &StreamInputMeta<'_>,
    payload: &[u8],
    flags: u32,
) -> Result<Vec<u8>> {
    if config.len() > MAX_CONFIG_BYTES {
        return Err(SbpfError::InvalidInput(format!(
            "config size {} exceeds max {}",
            config.len(),
            MAX_CONFIG_BYTES
        )));
    }
    if payload.len() > MAX_STREAM_PAYLOAD_BYTES {
        return Err(SbpfError::InvalidInput(format!(
            "stream payload size {} exceeds max {}",
            payload.len(),
            MAX_STREAM_PAYLOAD_BYTES
        )));
    }
    let feed_b = meta.feed_id.as_bytes();
    if feed_b.len() > 256 {
        return Err(SbpfError::InvalidInput("feed_id exceeds 256 bytes".into()));
    }
    let meta_len = 8 + 8 + 8 + 4 + 4 + 4 + feed_b.len();
    let mut out = Vec::with_capacity(INPUT_HEADER_LEN + config.len() + meta_len + payload.len());
    push_header(
        &mut out,
        TriggerKind::SolanaStream,
        flags,
        config.len(),
        meta_len,
        payload.len(),
    );
    out.extend_from_slice(config);
    out.extend_from_slice(&meta.slot.to_le_bytes());
    out.extend_from_slice(&meta.seq_no.to_le_bytes());
    out.extend_from_slice(&meta.origin_ts_ms.to_le_bytes());
    out.extend_from_slice(&meta.payload_kind.to_le_bytes());
    out.extend_from_slice(&meta.frame_flags.to_le_bytes());
    out.extend_from_slice(&(feed_b.len() as u32).to_le_bytes());
    out.extend_from_slice(feed_b);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Sanitize customer-supplied HTTP response headers.
/// Blocks hop-by-hop headers, `set-cookie`, `x-pipe-*`, CRLF injection, and invalid names.
pub fn sanitize_response_headers(raw: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(raw.len().min(MAX_HTTP_HEADER_COUNT));
    let mut total_bytes = 0usize;
    for (k, v) in raw {
        if out.len() >= MAX_HTTP_HEADER_COUNT {
            break;
        }
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty()
            || !kl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            continue;
        }
        if matches!(
            kl.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "host"
                | "content-length"
                | "set-cookie"
                | "strict-transport-security"
                | "access-control-allow-credentials"
        ) || kl.starts_with("x-pipe-")
        {
            continue;
        }
        if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            continue;
        }
        let bytes = kl.len().saturating_add(v.len());
        if total_bytes.saturating_add(bytes) > MAX_HTTP_HEADER_BYTES {
            break;
        }
        total_bytes += bytes;
        out.push((kl, v));
    }
    out
}

/// Parse an encoded `http_meta` blob returned by `pipe_set_http_meta`.
/// Layout: `status: u16 LE`, `header_count: u16 LE`, repeated `(k_len: u16, v_len: u16, k, v)`.
pub(crate) fn parse_http_meta_output(bytes: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    if bytes.len() < 4 {
        return None;
    }
    let status = u16::from_le_bytes([bytes[0], bytes[1]]);
    if !(100..=599).contains(&status) {
        return None;
    }
    let count = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if count > MAX_HTTP_HEADER_COUNT {
        return None;
    }
    let mut off = 4usize;
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 4 > bytes.len() {
            return None;
        }
        let klen = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as usize;
        let vlen = u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        off += 4;
        if off + klen + vlen > bytes.len() {
            return None;
        }
        let k = std::str::from_utf8(&bytes[off..off + klen])
            .ok()?
            .to_owned();
        off += klen;
        let v = std::str::from_utf8(&bytes[off..off + vlen])
            .ok()?
            .to_owned();
        off += vlen;
        headers.push((k, v));
    }
    Some((status, sanitize_response_headers(headers)))
}
