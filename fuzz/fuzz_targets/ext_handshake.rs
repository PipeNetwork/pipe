//! BEP-10 extension handshake (`parse_ext_handshake`).
//! Properties: parsed ids/ports/sizes respect their documented bounds, and our own handshake
//! built from the parsed `metadata_size` / `p` parses back to the same values.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::{
    encode_ext_handshake_with_pipe_id, parse_ext_handshake, LOCAL_EXT_PIPE_ID,
    LOCAL_EXT_UT_METADATA, LOCAL_EXT_UT_PEX, MAX_METADATA_SIZE,
};

fuzz_target!(|data: &[u8]| {
    let Ok(h) = parse_ext_handshake(data) else {
        return;
    };
    assert_ne!(h.ut_metadata, Some(0));
    assert_ne!(h.ut_pex, Some(0));
    assert_ne!(h.pipe_id, Some(0));
    assert_ne!(h.listen_port, Some(0));
    if let Some(sz) = h.metadata_size {
        assert!(sz > 0 && sz <= MAX_METADATA_SIZE);
    }

    let port = h.listen_port.unwrap_or(6881);
    let ours = encode_ext_handshake_with_pipe_id(h.metadata_size, port, true, true);
    let back = parse_ext_handshake(&ours).expect("our own extension handshake must parse");
    assert_eq!(back.metadata_size, h.metadata_size);
    assert_eq!(back.listen_port, Some(port));
    assert_eq!(back.ut_metadata, Some(LOCAL_EXT_UT_METADATA));
    assert_eq!(back.ut_pex, Some(LOCAL_EXT_UT_PEX));
    assert_eq!(back.pipe_id, Some(LOCAL_EXT_PIPE_ID));
});
