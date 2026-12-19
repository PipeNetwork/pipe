//! Bencode decoder in all four modes (strict, lenient KRPC, prefix for ut_metadata, torrent
//! info-span capture). Property: decode -> encode -> decode is the identity on values, and the
//! encoder's output is always accepted by the strict decoder.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::bencode::{self, Value};

fn reencode_roundtrips(v: &Value) {
    let enc = bencode::encode(v);
    let back = bencode::decode(&enc).expect("strict decoder rejected encoder output");
    assert_eq!(&back, v, "decode(encode(v)) != v");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = bencode::decode(data) {
        reencode_roundtrips(&v);
    }

    if let Ok(v) = bencode::decode_lenient(data) {
        reencode_roundtrips(&v);
    }

    if let Ok((v, used)) = bencode::decode_prefix(data) {
        assert!(used <= data.len());
        let exact = bencode::decode_lenient(&data[..used]).expect("consumed prefix must re-decode");
        assert_eq!(
            exact, v,
            "decode_prefix value differs from re-decoding its consumed bytes"
        );
        reencode_roundtrips(&v);
    }

    if let Ok((v, span)) = bencode::decode_with_info_span(data) {
        reencode_roundtrips(&v);
        if let Some(span) = span {
            let info = v
                .dict_get(b"info")
                .expect("info span reported without a top-level info key");
            let raw = &data[span];
            let reparsed = bencode::decode_lenient(raw).expect("info span is not a bencode value");
            assert_eq!(
                &reparsed, info,
                "info span bytes do not decode to the info value"
            );
        }
    }
});
