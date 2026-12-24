#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_privacy_ring::{
    onion::{peel_onion_layer, MixNodeIdentity, OnionMixPacket},
    proto_wire::{
        decode_grpc_frame, MerkleRootsResponseProto, NoteSyncRequestProto,
        OnionForwardResponseProto, RelayEnvelopeRequestProto, RelayEnvelopeResponseProto,
    },
    prover::PaddedProofEnvelope,
};
use rand::rngs::StdRng;
use rand::SeedableRng;

fuzz_target!(|data: &[u8]| {
    if let Some(env) = PaddedProofEnvelope::from_bytes(data) {
        let _ = env.unpack();
    }
    if let Ok(pkt) = OnionMixPacket::from_bytes(data) {
        let mut rng = StdRng::seed_from_u64(0x4242);
        let node = MixNodeIdentity::generate(&mut rng, "http://127.0.0.1:6882".to_string());
        let _ = peel_onion_layer(&mut rng, &node, &pkt);
    }
    let _ = decode_grpc_frame(data);
    let _ = MerkleRootsResponseProto::decode(data);
    let _ = NoteSyncRequestProto::decode(data);
    let _ = RelayEnvelopeRequestProto::decode(data);
    let _ = RelayEnvelopeResponseProto::decode(data);
    let _ = OnionForwardResponseProto::decode(data);
});
