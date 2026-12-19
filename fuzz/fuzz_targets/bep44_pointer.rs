//! BEP-44 mutable-item payload (`Bep44Pointer::decode_bencode`) as read back from the DHT.
//! Property: decode -> encode -> decode is the identity.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::manifest::Bep44Pointer;

fuzz_target!(|data: &[u8]| {
    let Ok(p) = Bep44Pointer::decode_bencode(data) else {
        return;
    };
    let enc = p
        .encode_bencode()
        .expect("re-encoding a decoded pointer failed");
    let back = Bep44Pointer::decode_bencode(&enc).expect("decoder rejected encoder output");
    assert_eq!(back, p);
});
