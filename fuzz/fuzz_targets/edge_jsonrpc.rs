//! Pipe Edge Solana JSON-RPC handling.
//!
//! 1. Client request bodies (`classify_and_key_solana_rpc`): untrusted callers choose the whole
//!    body. Properties: write/MEV methods are never cacheable even when a policy override says
//!    so; the reflected caller `id` is a JSON-RPC 2.0 scalar; the canonical upstream body is
//!    valid JSON with `"id": 0` and the same method; classifying the canonical body again is a
//!    fixed point (same cache key, same bytes).
//! 2. Cached-response `id` rewriting (`rewrite_jsonrpc_id`, `rewrite_jsonrpc_id_slices`), a
//!    hand-rolled byte scanner with a serde_json fallback. Differential property against
//!    serde_json: for any JSON object body, the result parses to the same object with only `id`
//!    replaced; the zero-copy slice variant yields exactly the same bytes.
#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use pipe_edge::envelope::{
    classify_and_key_solana_rpc, rewrite_jsonrpc_id, rewrite_jsonrpc_id_slices,
    SolanaRpcClassification,
};
use pipe_edge::policy::{
    is_never_cache_solana_method, EdgeOriginRoute, EdgeRouteKind, MethodCacheRule,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn route() -> &'static EdgeOriginRoute {
    static ROUTE: OnceLock<EdgeOriginRoute> = OnceLock::new();
    ROUTE.get_or_init(|| {
        let mut method_rules = BTreeMap::new();
        // A (mis)configured policy trying to cache a write must still be overridden.
        method_rules.insert("sendTransaction".into(), MethodCacheRule::Immutable(60_000));
        method_rules.insert("getAccountInfo".into(), MethodCacheRule::Bypass);
        method_rules.insert("customRead".into(), MethodCacheRule::ShortMs(500));
        EdgeOriginRoute {
            route_id: "solana-mainnet".into(),
            kind: EdgeRouteKind::SolanaJsonRpc,
            upstream_url: "https://rpc.example.com".into(),
            path_prefix: String::new(),
            default_ttl_ms: 5_000,
            max_entry_bytes: 16 * 1024 * 1024,
            allow_direct_non_tls: false,
            method_rules,
        }
    })
}

/// `body` must be a JSON object; when `id` is integer 0 the body must already carry `"id": 0`
/// (the documented fast path returns it unchanged).
fn check_id_rewrite(body: &[u8], id: &Value) {
    let Ok(Value::Object(mut expected)) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    expected.insert("id".into(), id.clone());
    let expected = Value::Object(expected);

    let out = rewrite_jsonrpc_id(body, id);
    let got: Value = serde_json::from_slice(&out).unwrap_or_else(|e| {
        panic!(
            "rewrite_jsonrpc_id produced invalid JSON ({e}): {:?}",
            String::from_utf8_lossy(&out)
        )
    });
    assert_eq!(got, expected, "rewrite_jsonrpc_id changed more than the id");

    let (slices, total) = rewrite_jsonrpc_id_slices(&Bytes::copy_from_slice(body), id);
    let joined: Vec<u8> = slices.concat();
    assert_eq!(joined.len(), total, "slice total_len mismatch");
    assert_eq!(joined, out, "slice variant differs from rewrite_jsonrpc_id");
}

fuzz_target!(|data: &[u8]| {
    let route = route();
    if let SolanaRpcClassification::Cacheable {
        cache_key,
        method,
        ttl_ms,
        caller_id,
        canonical_upstream_body,
        ..
    } = classify_and_key_solana_rpc(route, data)
    {
        assert!(
            !is_never_cache_solana_method(&method),
            "write method {method} classified cacheable"
        );
        assert!(
            matches!(caller_id, Value::Null | Value::Number(_) | Value::String(_)),
            "non-scalar caller id {caller_id:?}"
        );
        let canon: Value = serde_json::from_slice(&canonical_upstream_body)
            .expect("canonical upstream body is not JSON");
        assert_eq!(canon.get("id").and_then(Value::as_i64), Some(0));
        assert_eq!(
            canon.get("method").and_then(Value::as_str),
            Some(method.as_str())
        );

        match classify_and_key_solana_rpc(route, &canonical_upstream_body) {
            SolanaRpcClassification::Cacheable {
                cache_key: k2,
                canonical_upstream_body: b2,
                ttl_ms: t2,
                ..
            } => {
                assert_eq!(k2, cache_key, "cache key not stable under canonicalization");
                assert_eq!(b2, canonical_upstream_body);
                assert_eq!(t2, ttl_ms);
            }
            SolanaRpcClassification::Bypass { reason } => {
                panic!("canonical request re-classified as bypass: {reason}")
            }
        }
        check_id_rewrite(&canonical_upstream_body, &caller_id);
    }

    // The same bytes as a cached origin response body whose id gets rewritten per caller.
    if matches!(serde_json::from_slice::<Value>(data), Ok(Value::Object(_))) {
        for id in [Value::from(7), Value::from("caller-\"id\\"), Value::Null] {
            check_id_rewrite(data, &id);
        }
    }
});
