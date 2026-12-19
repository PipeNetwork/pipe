//! BEP-3 68-byte peer handshake (`Handshake::decode`, `read_handshake`).
//! Property: a decoded handshake re-encodes to the exact input bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::{read_handshake, Handshake, HANDSHAKE_LEN};
use pipe_fuzz::block_on_ready;

fuzz_target!(|data: &[u8]| {
    let mut rd = data;
    let streamed = block_on_ready(read_handshake(&mut rd));

    let Some(buf) = data.get(..HANDSHAKE_LEN) else {
        assert!(streamed.is_err(), "read_handshake accepted a short stream");
        return;
    };
    let buf: &[u8; HANDSHAKE_LEN] = buf.try_into().unwrap();
    match Handshake::decode(buf) {
        Ok(hs) => {
            assert_eq!(&hs.encode(), buf, "handshake encode(decode(x)) != x");
            let _ = (hs.supports_extensions(), hs.supports_v2());
            assert_eq!(streamed.expect("read_handshake disagrees with decode"), hs);
        }
        Err(_) => assert!(
            streamed.is_err(),
            "read_handshake accepted what decode rejects"
        ),
    }
});
