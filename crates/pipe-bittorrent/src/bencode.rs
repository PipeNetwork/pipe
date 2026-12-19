//! Strict canonical Bencode encoder and decoder (BEP-3 / BEP-52).
//!
//! Enforces canonical dictionary key ordering on both encode (`BTreeMap`) and decode,
//! rejects malformed integers (leading zeros, `-0`), caps recursion depth to prevent
//! stack exhaustion from adversarial packets, and exposes raw `info` spans for exact
//! infohash computation.

use crate::error::{BtError, Result};
use std::collections::BTreeMap;
use std::ops::Range;

/// Maximum nesting depth permitted during decoding (protects against adversarial payloads).
pub const MAX_BENCODE_DEPTH: usize = 32;
/// Maximum total decoded bencode nodes per document (blocks heap-amplification bombs like `l0:0:...e`).
pub const MAX_BENCODE_NODES: usize = 262_144;

/// A canonical Bencode value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

impl Value {
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(b.into())
    }

    pub fn str(s: impl AsRef<str>) -> Self {
        Self::Bytes(s.as_ref().as_bytes().to_vec())
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, Value>> {
        match self {
            Self::Dict(map) => Some(map),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &[u8]) -> Option<&Value> {
        self.as_dict().and_then(|m| m.get(key))
    }
}

/// Encode a value into canonical bencode bytes.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn push_u64_ascii(mut n: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

fn push_i64_ascii(n: i64, out: &mut Vec<u8>) {
    if n < 0 {
        out.push(b'-');
    }
    push_u64_ascii(n.unsigned_abs(), out);
}

pub fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(n) => {
            out.push(b'i');
            push_i64_ascii(*n, out);
            out.push(b'e');
        }
        Value::Bytes(bytes) => {
            push_u64_ascii(bytes.len() as u64, out);
            out.push(b':');
            out.extend_from_slice(bytes);
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(map) => {
            out.push(b'd');
            for (k, v) in map {
                push_u64_ascii(k.len() as u64, out);
                out.push(b':');
                out.extend_from_slice(k);
                encode_into(v, out);
            }
            out.push(b'e');
        }
    }
}

/// Decode canonical bencode, rejecting trailing bytes and unsorted dictionary keys.
pub fn decode(input: &[u8]) -> Result<Value> {
    let (val, _) = decode_with_options(input, true, false)?;
    Ok(val)
}

/// Decode bencode while relaxing dict key sorting (useful for lenient third-party KRPC peers).
pub fn decode_lenient(input: &[u8]) -> Result<Value> {
    let (val, _) = decode_with_options(input, false, false)?;
    Ok(val)
}

/// Decode a bencode value from the front of `input`, returning `(value, bytes_consumed)`.
/// Used when parsing BEP-9 `ut_metadata` messages which concatenate a bencode dict and raw bytes.
pub fn decode_prefix(input: &[u8]) -> Result<(Value, usize)> {
    let mut parser = Parser {
        input,
        pos: 0,
        nodes: 0,
        strict_dict_order: false,
        info_span: None,
    };
    let val = parser.parse_value(0, false)?;
    Ok((val, parser.pos))
}

/// Decode a torrent file and return both the parsed value and the exact byte range of the
/// top-level `"info"` dictionary so callers can hash exact wire bytes.
pub fn decode_with_info_span(input: &[u8]) -> Result<(Value, Option<Range<usize>>)> {
    decode_with_options(input, false, true)
}

fn decode_with_options(
    input: &[u8],
    strict_dict_order: bool,
    capture_info_span: bool,
) -> Result<(Value, Option<Range<usize>>)> {
    let mut parser = Parser {
        input,
        pos: 0,
        nodes: 0,
        strict_dict_order,
        info_span: None,
    };
    let val = parser.parse_value(0, capture_info_span)?;
    if parser.pos != input.len() {
        return Err(BtError::Bencode(format!(
            "trailing {} byte(s) after bencode root",
            input.len() - parser.pos
        )));
    }
    Ok((val, parser.info_span))
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    nodes: usize,
    strict_dict_order: bool,
    info_span: Option<Range<usize>>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize, capture_top_info: bool) -> Result<Value> {
        if depth > MAX_BENCODE_DEPTH {
            return Err(BtError::Bencode("maximum nesting depth exceeded".into()));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_BENCODE_NODES {
            return Err(BtError::Bencode("maximum node count exceeded".into()));
        }
        let byte = self
            .peek()
            .ok_or_else(|| BtError::Bencode("unexpected EOF".into()))?;
        match byte {
            b'i' => self.parse_int(),
            b'l' => self.parse_list(depth),
            b'd' => self.parse_dict(depth, capture_top_info),
            b'0'..=b'9' => Ok(Value::Bytes(self.parse_bytes()?)),
            other => Err(BtError::Bencode(format!(
                "unexpected token 0x{other:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_int(&mut self) -> Result<Value> {
        self.pos += 1; // skip 'i'
        let start = self.pos;
        let end_rel = self.input[start..]
            .iter()
            .position(|&b| b == b'e')
            .ok_or_else(|| BtError::Bencode("unterminated integer".into()))?;
        let slice = &self.input[start..start + end_rel];
        self.pos = start + end_rel + 1;
        if slice.is_empty() {
            return Err(BtError::Bencode("empty integer".into()));
        }
        if slice == b"-0" {
            return Err(BtError::Bencode("negative zero is invalid".into()));
        }
        if slice.len() > 1 && slice[0] == b'0' {
            return Err(BtError::Bencode("leading zero in integer".into()));
        }
        if slice.len() > 2 && slice[0] == b'-' && slice[1] == b'0' {
            return Err(BtError::Bencode("leading zero in negative integer".into()));
        }
        // Exactly `-?[0-9]+`: `str::parse` would also take a leading `+`, giving one value two
        // spellings (found by the `bencode_canonical` fuzz target).
        let digits = slice.strip_prefix(b"-").unwrap_or(slice);
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(BtError::Bencode("integer must be -?[0-9]+".into()));
        }
        let s =
            std::str::from_utf8(slice).map_err(|_| BtError::Bencode("non-UTF8 integer".into()))?;
        let n: i64 = s
            .parse()
            .map_err(|_| BtError::Bencode(format!("invalid integer '{s}'")))?;
        Ok(Value::Int(n))
    }

    fn parse_bytes(&mut self) -> Result<Vec<u8>> {
        let start = self.pos;
        let colon_rel = self.input[start..]
            .iter()
            .position(|&b| b == b':')
            .ok_or_else(|| BtError::Bencode("missing ':' in byte string".into()))?;
        let len_slice = &self.input[start..start + colon_rel];
        if len_slice.is_empty() || (len_slice.len() > 1 && len_slice[0] == b'0') {
            return Err(BtError::Bencode("invalid byte string length prefix".into()));
        }
        let len_str = std::str::from_utf8(len_slice)
            .map_err(|_| BtError::Bencode("non-UTF8 byte string length".into()))?;
        let len: usize = len_str
            .parse()
            .map_err(|_| BtError::Bencode(format!("invalid length '{len_str}'")))?;
        let data_start = start + colon_rel + 1;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| BtError::Bencode("byte string length overflow".into()))?;
        if data_end > self.input.len() {
            return Err(BtError::Bencode("truncated byte string".into()));
        }
        self.pos = data_end;
        Ok(self.input[data_start..data_end].to_vec())
    }

    fn parse_list(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1; // skip 'l'
        let mut items = Vec::new();
        loop {
            match self.peek() {
                Some(b'e') => {
                    self.pos += 1;
                    return Ok(Value::List(items));
                }
                Some(_) => items.push(self.parse_value(depth + 1, false)?),
                None => return Err(BtError::Bencode("unterminated list".into())),
            }
        }
    }

    fn parse_dict(&mut self, depth: usize, capture_top_info: bool) -> Result<Value> {
        self.pos += 1; // skip 'd'
        let mut map = BTreeMap::new();
        let mut prev_key: Option<Vec<u8>> = None;
        loop {
            match self.peek() {
                Some(b'e') => {
                    self.pos += 1;
                    return Ok(Value::Dict(map));
                }
                Some(b'0'..=b'9') => {
                    let key = self.parse_bytes()?;
                    if self.strict_dict_order {
                        if let Some(prev) = &prev_key {
                            if key <= *prev {
                                return Err(BtError::Bencode(
                                    "dictionary keys are not strictly sorted".into(),
                                ));
                            }
                        }
                    } else if map.contains_key(&key) {
                        return Err(BtError::Bencode("duplicate dictionary key".into()));
                    }
                    let val_start = self.pos;
                    let value = self.parse_value(depth + 1, false)?;
                    let val_end = self.pos;
                    if capture_top_info && depth == 0 && key.as_slice() == b"info" {
                        self.info_span = Some(val_start..val_end);
                    }
                    prev_key = Some(key.clone());
                    map.insert(key, value);
                }
                Some(other) => {
                    return Err(BtError::Bencode(format!(
                        "dictionary key must be byte string, got 0x{other:02x}"
                    )));
                }
                None => return Err(BtError::Bencode("unterminated dictionary".into())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_canonical_bencode() {
        let mut dict = BTreeMap::new();
        dict.insert(b"z".to_vec(), Value::Int(-42));
        dict.insert(b"a".to_vec(), Value::str("hello"));
        dict.insert(
            b"m".to_vec(),
            Value::List(vec![Value::Int(0), Value::bytes([1u8, 2, 3])]),
        );
        let root = Value::Dict(dict);
        let encoded = encode(&root);
        assert_eq!(encoded, b"d1:a5:hello1:mli0e3:\x01\x02\x03e1:zi-42ee");
        assert_eq!(decode(&encoded).unwrap(), root);
    }

    #[test]
    fn rejects_non_canonical_inputs() {
        assert!(decode(b"i-0e").is_err());
        assert!(decode(b"i01e").is_err());
        for plus in [&b"i+8e"[..], b"i+08e", b"i+0e", b"i-e", b"i--1e", b"i1 e"] {
            assert!(decode(plus).is_err(), "{}", String::from_utf8_lossy(plus));
        }
        assert_eq!(decode(b"i-8e").unwrap(), Value::Int(-8));
        assert_eq!(decode(b"i0e").unwrap(), Value::Int(0));
        assert!(decode(b"d1:bi1e1:ai2ee").is_err());
        assert!(decode(b"i1eextra").is_err());
        // Deep nesting attack
        let deep = format!("{}{}", "l".repeat(40), "e".repeat(40));
        assert!(decode(deep.as_bytes()).is_err());
        // Node-count heap-amplification bomb (`l0:0:...e`)
        let mut bomb = Vec::with_capacity(2 + (MAX_BENCODE_NODES + 8) * 2);
        bomb.push(b'l');
        for _ in 0..(MAX_BENCODE_NODES + 8) {
            bomb.extend_from_slice(b"0:");
        }
        bomb.push(b'e');
        assert!(decode(&bomb).is_err());
    }

    #[test]
    fn adversarial_bencode_fuzz_corpus_never_panics() {
        let seeds: &[&[u8]] = &[
            b"",
            b"i",
            b"ie",
            b"i-e",
            b"i99999999999999999999999999999999e",
            b"99999999999999999999:abc",
            b"-1:a",
            b"d1:a",
            b"l1:a",
            b"d0:l0:ee",
        ];
        for seed in seeds {
            let _ = decode(seed);
            let _ = decode_lenient(seed);
            let _ = decode_prefix(seed);
            let _ = decode_with_info_span(seed);
        }
        let mut x = 0x517C_C1B7_2722_0A95u64;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x as usize) % 192;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x & 0xff) as u8;
            }
            let _ = decode(&buf);
            let _ = decode_lenient(&buf);
            let _ = decode_prefix(&buf);
            let _ = decode_with_info_span(&buf);
        }
    }

    #[test]
    fn captures_exact_info_span() {
        let raw = b"d8:announce4:http4:infod4:name4:teste1:z1:ye";
        let (val, span) = decode_with_info_span(raw).unwrap();
        assert_eq!(
            val.dict_get(b"info")
                .and_then(|v| v.dict_get(b"name"))
                .and_then(Value::as_str),
            Some("test")
        );
        assert_eq!(&raw[span.unwrap()], b"d4:name4:teste");
    }

    #[test]
    fn decode_prefix_leaves_raw_suffix() {
        let raw = b"d8:msg_typei1e5:piecei0eeRAWDATA";
        let (val, used) = decode_prefix(raw).unwrap();
        assert_eq!(val.dict_get(b"msg_type").and_then(Value::as_int), Some(1));
        assert_eq!(&raw[used..], b"RAWDATA");
    }

    #[test]
    fn decode_lenient_still_rejects_duplicate_dict_keys() {
        assert!(decode(b"d1:ai1e1:ai2ee").is_err());
        assert!(decode_lenient(b"d1:ai1e1:ai2ee").is_err());
        assert!(decode_prefix(b"d1:ai1e1:ai2ee").is_err());
        // Distinct unsorted keys remain accepted by `decode_lenient`.
        let val = decode_lenient(b"d1:bi2e1:ai1ee").unwrap();
        assert_eq!(val.dict_get(b"a").and_then(Value::as_int), Some(1));
        assert_eq!(val.dict_get(b"b").and_then(Value::as_int), Some(2));
    }
}
