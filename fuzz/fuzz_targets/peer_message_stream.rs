//! Length-prefixed peer wire stream (`read_message`): BEP-3 core messages, BEP-10 extended,
//! BEP-52 hash_request / hashes / hash_reject.
//!
//! Properties for every frame the reader accepts:
//! * `encode()` reproduces the exact frame bytes it consumed;
//! * `write_message` (stack-buffer fast path) writes the same bytes as `encode()`;
//! * `PeerMessage::decode(id, payload)` returns the same message (the two decoders agree).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::{read_message, write_message, PeerMessage};
use pipe_fuzz::block_on_ready;

fuzz_target!(|data: &[u8]| {
    let mut rd: &[u8] = data;
    for _ in 0..256 {
        let start = data.len() - rd.len();
        let msg = match block_on_ready(read_message(&mut rd)) {
            Ok(m) => m,
            Err(_) => return,
        };
        let end = data.len() - rd.len();
        let frame = &data[start..end];

        assert_eq!(
            msg.encode(),
            frame,
            "encode() differs from consumed frame for {msg:?}"
        );

        let mut written = Vec::new();
        block_on_ready(write_message(&mut written, &msg)).expect("write to Vec");
        assert_eq!(
            written, frame,
            "write_message differs from consumed frame for {msg:?}"
        );

        if msg != PeerMessage::KeepAlive {
            let other = PeerMessage::decode(frame[4], frame[5..].to_vec())
                .expect("PeerMessage::decode rejected a frame read_message accepted");
            assert_eq!(other, msg, "read_message and PeerMessage::decode disagree");
        }
        let _ = msg.approx_bytes();
        if rd.is_empty() {
            return;
        }
    }
});
