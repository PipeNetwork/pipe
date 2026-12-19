//! BEP-29 uTP packet header + extension chain (`UtpPacket::decode`, reached through the
//! `fuzzing`-feature shim `pipe_bittorrent::utp::fuzzing`). This is the first thing
//! `UtpSocket` does with every datagram, before any rate limiting.
//! Property: decode -> encode -> decode is the identity.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::utp::fuzzing::{decode, encode};

fuzz_target!(|data: &[u8]| {
    let Some(p) = decode(data) else {
        return;
    };
    assert!(p.pkt_type <= 4);
    assert!(p.sack.len() <= 255);
    assert!(p.payload.len() <= data.len());
    let back = decode(&encode(&p)).expect("decoder rejected encoder output");
    assert_eq!(back, p);
});
