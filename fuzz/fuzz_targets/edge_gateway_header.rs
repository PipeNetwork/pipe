//! `x-pipe-gateway-auth` request header (`GatewayRequestAuth::parse` / `verify`), sent by any
//! client of an edge node.
//! Property: parse -> canonical re-encoding -> parse is the identity.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_edge::gateway_auth::GatewayRequestAuth;

const NODE_PUBKEY_HEX: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
const NOW_MS: i64 = 1_765_000_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let Some(a) = GatewayRequestAuth::parse(s) else {
        return;
    };
    assert!(a.ts_ms >= 0);
    let canonical = format!(
        "v1.{}.{}.{}",
        hex::encode(a.gateway_pubkey),
        a.ts_ms,
        hex::encode(a.signature)
    );
    assert_eq!(GatewayRequestAuth::parse(&canonical), Some(a));
    let _ = a.verify(NODE_PUBKEY_HEX, NOW_MS);
    // Inside the skew window so the signature check itself runs on attacker bytes.
    let _ = a.verify(NODE_PUBKEY_HEX, a.ts_ms);
});
