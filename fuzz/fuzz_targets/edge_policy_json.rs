//! Signed edge policy JSON (`SignedEdgePolicy`, `GET /v1/edge/policy`) and its verifier.
//!
//! The parsed document is also re-signed with a fixed test witness key so the post-signature
//! checks (trust lists, route ids, origin URL SSRF guard) run on arbitrary documents.
//! Properties: serde round trip is the identity and the canonical signing bytes are stable
//! across it; a policy that verifies has unique route ids and only origin URLs that are HTTPS
//! (outside loopback test mode), credential-free, and not aimed at non-public IP literals or
//! internal names.
#![no_main]

use ed25519_dalek::Signer;
use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::webseed::is_non_public_ip;
use pipe_edge::policy::{canonical_policy_signing_bytes, EdgeRouteKind, SignedEdgePolicy};
use std::collections::HashSet;
use std::net::IpAddr;

const NOW_UNIX: i64 = 1_765_000_000;

fn assert_origin_safe(raw: &str, allow_loopback: bool) {
    let u = url::Url::parse(raw).expect("verified origin URL must parse");
    assert!(u.username().is_empty() && u.password().is_none(), "{raw:?}");
    if allow_loopback {
        return;
    }
    assert_eq!(u.scheme(), "https", "{raw:?}");
    match u.host() {
        Some(url::Host::Ipv4(ip)) => assert!(!is_non_public_ip(IpAddr::V4(ip)), "{raw:?}"),
        Some(url::Host::Ipv6(ip)) => assert!(!is_non_public_ip(IpAddr::V6(ip)), "{raw:?}"),
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            assert!(
                d != "localhost"
                    && !d.ends_with(".localhost")
                    && !d.ends_with(".local")
                    && !d.ends_with(".internal"),
                "{raw:?}"
            );
        }
        None => panic!("verified origin URL without host: {raw:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(p) = serde_json::from_slice::<SignedEdgePolicy>(data) else {
        return;
    };
    let json = serde_json::to_vec(&p).expect("serialize policy");
    let back: SignedEdgePolicy = serde_json::from_slice(&json).expect("re-parse policy");
    assert_eq!(back, p);
    let Ok(payload) = canonical_policy_signing_bytes(&p.document) else {
        return;
    };
    assert_eq!(
        canonical_policy_signing_bytes(&back.document).unwrap(),
        payload
    );

    let key = pipe_fuzz::trusted_witness_key();
    let trusted = vec![pipe_fuzz::trusted_witness_pubkey_hex()];
    let _ = p.verify_with_pq_pins(&trusted, &[], false, NOW_UNIX, false);

    for r in &p.document.origins {
        let _ = p.route_by_id(&r.route_id);
        let _ = p.route_for_grpc_path(&r.path_prefix);
    }
    let _ = p.route_for_kind(EdgeRouteKind::SolanaJsonRpc);
    let _ = p.document.trust.response_signer_keys();
    let _ = p.document.trust.node_may_serve_streams(&trusted[0]);

    let signed = SignedEdgePolicy {
        public_key_hex: trusted[0].clone(),
        signature_hex: hex::encode(key.sign(&payload).to_bytes()),
        pq_signature: None,
        ..p
    };
    for allow_loopback in [false, true] {
        if signed
            .verify_with_pq_pins(&trusted, &[], false, NOW_UNIX, allow_loopback)
            .is_ok()
        {
            let mut ids = HashSet::new();
            for r in &signed.document.origins {
                assert!(
                    ids.insert(r.route_id.as_str()),
                    "duplicate route id accepted"
                );
                assert_origin_safe(&r.upstream_url, allow_loopback);
            }
        }
    }
});
