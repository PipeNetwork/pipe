//! The strict decoder is documented as a *canonical* bencode decoder ("rejects malformed
//! integers (leading zeros, `-0`)", "rejecting trailing bytes and unsorted dictionary keys").
//! Property: anything `bencode::decode` accepts re-encodes to exactly the same bytes, i.e. the
//! accepted language has one spelling per value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::bencode;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = bencode::decode(data) {
        let enc = bencode::encode(&v);
        assert!(
            enc == data,
            "strict decoder accepted non-canonical input {:?} (canonical form {:?})",
            String::from_utf8_lossy(data),
            String::from_utf8_lossy(&enc)
        );
    }
});
