//! `pipe_id` seeder identity proof extension messages (request and response), plus the
//! verifier fed with whatever key/signature a peer sent.
//! Property: decode -> encode -> decode is the identity for both message kinds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::{
    decode_seeder_proof_request, decode_seeder_proof_response, encode_seeder_proof_request,
    encode_seeder_proof_response, verify_seeder_proof,
};

const INFOHASH_V2: &str = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";

fuzz_target!(|data: &[u8]| {
    if let Some(nonce) = decode_seeder_proof_request(data) {
        let enc = encode_seeder_proof_request(&nonce);
        assert_eq!(decode_seeder_proof_request(&enc), Some(nonce));
    }
    if let Some((pk, sig)) = decode_seeder_proof_response(data) {
        let enc = encode_seeder_proof_response(&pk, &sig);
        assert_eq!(decode_seeder_proof_response(&enc), Some((pk, sig)));
        let _ = verify_seeder_proof(INFOHASH_V2, &[0x42; 32], &pk, &sig);
    }
});
