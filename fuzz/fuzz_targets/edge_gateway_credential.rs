//! Gateway credential JSON (`GatewayCredential`) POSTed by anyone to
//! `/_pipe/edge/gateway/hello`, then `verify_with_pq_pins`.
//!
//! The witness signature cannot be forged by a fuzzer, so the parsed credential is also re-signed
//! with a fixed test witness key: that reaches every check after the signature.
//! Properties: serde round trip is the identity; an accepted credential is live at `now`, not
//! issued in the future beyond the skew allowance, has a window of at most the maximum TTL, and
//! yields exactly the gateway key it names.
#![no_main]

use ed25519_dalek::Signer;
use libfuzzer_sys::fuzz_target;
use pipe_edge::gateway_auth::{
    GatewayCredential, GATEWAY_REQ_MAX_SKEW_MS, MAX_GATEWAY_CREDENTIAL_TTL_MS,
};

const NOW_MS: i64 = 1_765_000_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(cred) = serde_json::from_slice::<GatewayCredential>(data) else {
        return;
    };
    let json = serde_json::to_vec(&cred).expect("serialize credential");
    let back: GatewayCredential = serde_json::from_slice(&json).expect("re-parse credential");
    assert_eq!(back, cred);

    let key = pipe_fuzz::trusted_witness_key();
    let trusted = vec![pipe_fuzz::trusted_witness_pubkey_hex()];
    let _ = cred.verify_with_pq_pins(&trusted, &[], false, NOW_MS);

    let msg = GatewayCredential::signing_message(
        cred.gateway_pubkey.trim(),
        cred.issued_at_ms,
        cred.expires_at_ms,
    );
    let signed = GatewayCredential {
        public_key_hex: trusted[0].clone(),
        signature_hex: hex::encode(key.sign(msg.as_bytes()).to_bytes()),
        pq_signature: None,
        ..cred
    };
    if let Ok(gateway_key) = signed.verify_with_pq_pins(&trusted, &[], false, NOW_MS) {
        let (iss, exp) = (signed.issued_at_ms as i128, signed.expires_at_ms as i128);
        assert!(exp > NOW_MS as i128, "accepted an expired credential");
        assert!(iss <= NOW_MS as i128 + GATEWAY_REQ_MAX_SKEW_MS as i128);
        assert!(exp > iss && exp - iss <= MAX_GATEWAY_CREDENTIAL_TTL_MS as i128);
        assert_eq!(hex::encode(gateway_key), signed.gateway_pubkey.trim());
    }
});
