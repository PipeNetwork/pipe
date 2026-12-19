//! `PeerMessage::decode(id, payload)` (first input byte is the message id).
//! Property: decode -> encode -> strip frame -> decode is the identity, and the frame's length
//! prefix matches its size.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::PeerMessage;

fuzz_target!(|data: &[u8]| {
    let Some((&id, payload)) = data.split_first() else {
        return;
    };
    let Ok(msg) = PeerMessage::decode(id, payload.to_vec()) else {
        return;
    };
    let frame = msg.encode();
    assert!(frame.len() >= 5, "decoded message encoded to a keep-alive");
    let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(len, frame.len() - 4, "length prefix mismatch for {msg:?}");
    let back = PeerMessage::decode(frame[4], frame[5..].to_vec())
        .expect("decoder rejected encoder output");
    assert_eq!(back, msg);
});
