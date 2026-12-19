//! BEP-9 `ut_metadata` messages (`MetadataMessage::decode`): bencoded dict followed by raw
//! metadata bytes. Property: decode -> encode -> decode is the identity.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::{MetadataMessage, MAX_METADATA_SIZE};

fuzz_target!(|data: &[u8]| {
    let Ok(msg) = MetadataMessage::decode(data) else {
        return;
    };
    if let MetadataMessage::Data { total_size, .. } = &msg {
        assert!(*total_size > 0 && *total_size <= MAX_METADATA_SIZE);
    }
    let enc = msg.encode();
    let back = MetadataMessage::decode(&enc).expect("decoder rejected encoder output");
    assert_eq!(back, msg);
});
