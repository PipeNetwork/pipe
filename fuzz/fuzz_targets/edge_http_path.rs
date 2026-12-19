//! Pipe Edge request path / query handling for REST and gRPC routes (untrusted client input):
//! `is_safe_edge_http_path`, `rest_cache_key`, `canonicalize_rest_query`,
//! `SignedEdgePolicy::route_for_grpc_path`.
//!
//! Input: `<path>[?<query>]`.
//! Properties: a path accepted as safe decodes (one percent-decoding pass, as an origin does)
//! to a path with no `.`/`..` segments, no empty inner segments, no backslash or control bytes;
//! `rest_cache_key` accepts exactly the safe paths; query canonicalization is idempotent and
//! keeps every pair; a gRPC route is only selected on a segment boundary of its prefix.
#![no_main]

use libfuzzer_sys::fuzz_target;
use percent_encoding::percent_decode_str;
use pipe_edge::envelope::{canonicalize_rest_query, is_safe_edge_http_path, rest_cache_key};
use pipe_edge::policy::{
    EdgeOriginRoute, EdgePolicyDocument, EdgePolicyTrust, EdgeRouteKind, SignedEdgePolicy,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn grpc_policy() -> &'static SignedEdgePolicy {
    static POLICY: OnceLock<SignedEdgePolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        let route = |id: &str, kind, prefix: &str| EdgeOriginRoute {
            route_id: id.into(),
            kind,
            upstream_url: "https://grpc.example.com".into(),
            path_prefix: prefix.into(),
            default_ttl_ms: 5_000,
            max_entry_bytes: 1 << 20,
            allow_direct_non_tls: false,
            method_rules: BTreeMap::new(),
        };
        SignedEdgePolicy {
            document: EdgePolicyDocument {
                schema_version: 1,
                policy_version: 1,
                issued_at_unix: 0,
                expires_at_unix: i64::MAX,
                rollout_mode: "allowlist".into(),
                allow_direct_public_solana_reads: false,
                max_cache_fraction_pct: 20,
                max_entry_bytes: 1 << 20,
                origins: vec![
                    route(
                        "geyser",
                        EdgeRouteKind::GrpcStream,
                        "/geyser.Geyser/Subscribe",
                    ),
                    route("geyser-all", EdgeRouteKind::GrpcUnary, "/geyser.Geyser/"),
                    route("rest", EdgeRouteKind::RestGet, "/v1/public"),
                ],
                trust: EdgePolicyTrust::default(),
            },
            witness_id: "fuzz".into(),
            public_key_hex: String::new(),
            signature_hex: String::new(),
            pq_signature: None,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let (path, query) = match s.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (s, None),
    };

    let safe = is_safe_edge_http_path(path);
    assert_eq!(rest_cache_key("r", "GET", path, query).is_ok(), safe);
    if safe {
        let decoded: Vec<u8> = percent_decode_str(path).collect();
        assert!(decoded.starts_with(b"/"), "{path:?}");
        assert!(
            !decoded.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\'),
            "{path:?} decodes to control/backslash bytes"
        );
        let segs: Vec<&[u8]> = decoded[1..].split(|&b| b == b'/').collect();
        for (i, seg) in segs.iter().enumerate() {
            assert!(
                *seg != b"." && *seg != b"..",
                "{path:?} decodes to a dot segment"
            );
            assert!(
                !seg.is_empty() || i + 1 == segs.len(),
                "{path:?} decodes to an empty inner segment"
            );
        }
    }

    let q1 = canonicalize_rest_query(query);
    assert_eq!(
        canonicalize_rest_query(Some(&q1)),
        q1,
        "query canonicalization not idempotent"
    );
    let mut before: Vec<&str> = query
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .collect();
    let mut after: Vec<&str> = q1.split('&').filter(|p| !p.is_empty()).collect();
    before.sort_unstable();
    after.sort_unstable();
    assert_eq!(
        before, after,
        "query canonicalization dropped or invented pairs"
    );

    if let Some(r) = grpc_policy().route_for_grpc_path(path) {
        assert!(safe);
        assert!(matches!(
            r.kind,
            EdgeRouteKind::GrpcUnary | EdgeRouteKind::GrpcStream
        ));
        let p = r.path_prefix.as_str();
        assert!(
            path == p
                || (p.ends_with('/') && path.starts_with(p))
                || (path.starts_with(p) && path.as_bytes().get(p.len()) == Some(&b'/')),
            "{path:?} matched prefix {p:?} off a segment boundary"
        );
    }
});
