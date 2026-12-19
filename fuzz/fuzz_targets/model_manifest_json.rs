//! Model manifest JSON (`ModelManifest`) fetched from a catalog `manifest_url` / mirror, then
//! digested and witness-verified.
//! Properties: serde round trip is the identity and the canonical digest (what witnesses sign)
//! is stable across it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::manifest::{Bep44Pointer, ModelManifest};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = serde_json::from_slice::<ModelManifest>(data) else {
        return;
    };
    let digest = m
        .canonical_digest_hex()
        .expect("digest of a parsed manifest");
    assert_eq!(digest.len(), 64);

    let trusted = vec![pipe_fuzz::trusted_witness_pubkey_hex()];
    let _ = m.verify_witnesses_with_pq(&trusted, &[], false);
    let _ = m.newest_verified_attestation_unix(&trusted, &[], false);
    let _ = Bep44Pointer::from_manifest(&m);

    let json = serde_json::to_vec(&m).expect("serialize manifest");
    let back: ModelManifest = serde_json::from_slice(&json).expect("re-parse serialized manifest");
    assert_eq!(back, m);
    assert_eq!(back.canonical_digest_hex().unwrap(), digest);
});
