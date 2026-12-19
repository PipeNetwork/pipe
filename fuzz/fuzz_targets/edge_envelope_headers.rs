//! Origin response envelope headers (`EdgeEnvelope::from_headers`, then `verify_with_pq_pins`).
//!
//! Input: 2 bytes HTTP status, then newline-separated header lines; each line's first byte
//! picks the header name (one of the envelope headers or an unrelated one), the rest is the
//! value. Repeated names are appended, as a peer/origin could send them.
//! Property: from_headers -> write_headers -> from_headers is the identity.
#![no_main]

use http::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;
use pipe_edge::envelope::{
    EdgeEnvelope, HDR_EDGE_BODY_SHA256, HDR_EDGE_EXPIRES, HDR_EDGE_ISSUED, HDR_EDGE_KEY,
    HDR_EDGE_PQ_PUBKEY, HDR_EDGE_PQ_SIG, HDR_EDGE_PUBKEY, HDR_EDGE_ROUTE, HDR_EDGE_SIG,
    HDR_EDGE_SLOT, HDR_EDGE_WITNESS,
};

const NAMES: [&str; 13] = [
    HDR_EDGE_KEY,
    HDR_EDGE_ROUTE,
    HDR_EDGE_SLOT,
    HDR_EDGE_ISSUED,
    HDR_EDGE_EXPIRES,
    HDR_EDGE_BODY_SHA256,
    HDR_EDGE_WITNESS,
    HDR_EDGE_PUBKEY,
    HDR_EDGE_SIG,
    HDR_EDGE_PQ_PUBKEY,
    HDR_EDGE_PQ_SIG,
    "content-type",
    "x-pipe-edge-cache",
];
const NOW_MS: i64 = 1_765_000_000_000;

fuzz_target!(|data: &[u8]| {
    let Some((status, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let status = u16::from_be_bytes(*status);
    let mut headers = HeaderMap::new();
    for line in rest.split(|&b| b == b'\n') {
        let Some((&sel, value)) = line.split_first() else {
            continue;
        };
        if let Ok(v) = HeaderValue::from_bytes(value) {
            headers.append(
                HeaderName::from_static(NAMES[sel as usize % NAMES.len()]),
                v,
            );
        }
    }
    let Ok(env) = EdgeEnvelope::from_headers(&headers, status) else {
        return;
    };

    let mut out = HeaderMap::new();
    env.write_headers(&mut out);
    let back = EdgeEnvelope::from_headers(&out, status).expect("write_headers output must parse");
    assert_eq!(back, env);

    let trusted = vec![pipe_fuzz::trusted_witness_pubkey_hex()];
    let _ = env.verify_with_pq_pins(
        b"",
        &env.route_id,
        &env.cache_key,
        status,
        &trusted,
        &[],
        false,
        NOW_MS,
    );
});
