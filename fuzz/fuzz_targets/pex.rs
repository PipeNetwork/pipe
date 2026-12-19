//! BEP-11 `ut_pex` payload (`parse_pex`) and the compact peer lists it and tracker responses
//! carry (`parse_compact_peers_v4` / `_v6`).
//! Properties: parse -> encode -> parse is the identity for PEX and compact IPv4 peers; no
//! parsed peer has port 0.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::peer_wire::{encode_pex, parse_pex};
use pipe_bittorrent::tracker::{
    encode_compact_peers_v4, parse_compact_peers_v4, parse_compact_peers_v6,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(peers) = parse_pex(data) {
        assert!(peers.iter().all(|p| p.port() != 0 && p.is_ipv4()));
        let back = parse_pex(&encode_pex(&peers)).expect("parse_pex rejected encode_pex output");
        assert_eq!(back, peers);
    }

    let v4 = parse_compact_peers_v4(data);
    assert!(v4.len() <= data.len() / 6);
    assert!(v4.iter().all(|p| p.port() != 0));
    assert_eq!(parse_compact_peers_v4(&encode_compact_peers_v4(&v4)), v4);

    let v6 = parse_compact_peers_v6(data);
    assert!(v6.len() <= data.len() / 18);
    assert!(v6.iter().all(|p| p.port() != 0 && p.is_ipv6()));
});
