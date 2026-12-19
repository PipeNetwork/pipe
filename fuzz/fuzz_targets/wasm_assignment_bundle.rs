//! Signed WASM workload assignment bundle JSON (`SignedWorkloadAssignmentBundle`, from the
//! control plane's `workloads/assigned`) and `verify`.
//!
//! The signature is over a *re-serialization* of the parsed document
//! (`canonical_assignment_signing_bytes`), so serialization must be a fixed point or honest
//! bundles fail to verify. The parsed document is also re-signed with a fixed test key (Ed25519
//! only; no PQ pins are compiled in) to reach the per-assignment checks.
//! Properties: serde round trip is the identity and the signing bytes are stable across it; an
//! accepted bundle has at most `MAX_CONCURRENT_WORKLOADS` assignments, each with a 64-hex
//! sha256, a size within bounds, at most 8 UDP sockets, and no `isolated:` cluster namespace.
#![no_main]

use ed25519_dalek::Signer;
use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::manifest::TrustedWitnessKeySet;
use pipe_wasm::manifest::{
    canonical_assignment_signing_bytes, SignedWorkloadAssignmentBundle, MAX_CONCURRENT_WORKLOADS,
    MAX_WASM_BINARY_BYTES,
};

const NOW_UNIX: i64 = 1_765_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(b) = serde_json::from_slice::<SignedWorkloadAssignmentBundle>(data) else {
        return;
    };
    let json = serde_json::to_vec(&b).expect("serialize bundle");
    let back: SignedWorkloadAssignmentBundle =
        serde_json::from_slice(&json).expect("re-parse bundle");
    assert_eq!(back, b);
    let payload = canonical_assignment_signing_bytes(&b.document).expect("signing bytes");
    assert_eq!(
        canonical_assignment_signing_bytes(&back.document).unwrap(),
        payload,
        "signing bytes change across a JSON round trip"
    );

    let key = pipe_fuzz::trusted_witness_key();
    let pk_hex = pipe_fuzz::trusted_witness_pubkey_hex();
    let trusted = TrustedWitnessKeySet::new(vec![pk_hex.clone()], Vec::new());
    let node = b.document.node_pubkey.clone();
    let _ = b.verify(&node, &trusted, NOW_UNIX);

    let signed = SignedWorkloadAssignmentBundle {
        public_key_hex: pk_hex,
        signature_hex: hex::encode(key.sign(&payload).to_bytes()),
        pq_signature: None,
        ..b
    };
    if signed.verify(&node, &trusted, NOW_UNIX).is_ok() {
        let doc = &signed.document;
        assert!(doc.assignments.len() <= MAX_CONCURRENT_WORKLOADS);
        assert!(doc.expires_at_unix > NOW_UNIX);
        for a in &doc.assignments {
            assert!(a.sha256.len() == 64 && a.sha256.bytes().all(|c| c.is_ascii_hexdigit()));
            assert!(a.size_bytes > 0 && a.size_bytes <= MAX_WASM_BINARY_BYTES as u64);
            assert!(a.capabilities.max_udp_sockets <= 8);
            for id in [&a.assignment_id, &a.program_id, &a.version] {
                assert!(
                    !id.is_empty() && !id.contains("..") && !id.contains('/'),
                    "{id:?}"
                );
            }
            if let Some(ns) = &a.capabilities.cluster_namespace {
                assert!(
                    !ns.trim().to_ascii_lowercase().starts_with("isolated:"),
                    "reserved namespace {ns:?} accepted"
                );
            }
        }
    }
});
