//! `.torrent` / info-dict parsing (`parse_torrent_with_options`): hybrid v1+v2, v2-only and
//! v1-only, with and without BEP-52 piece layers (the latter is the BEP-9 magnet bootstrap path
//! fed by peers). Byte 0 selects `allow_missing_piece_layers`.
//!
//! Properties for accepted torrents: the infohashes are the hashes of `raw_info`, `raw_info`
//! is the input's own info bytes, `piece_table()` stays within the declared limits, and the
//! torrent's `magnet_uri()` parses back to the same infohashes and name.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::pack::{parse_torrent_with_options, MagnetLink, MAX_TORRENT_PIECES};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, bytes)) = data.split_first() else {
        return;
    };
    let Ok(meta) = parse_torrent_with_options(bytes, flags & 1 == 1) else {
        return;
    };

    assert!(
        bytes
            .windows(meta.raw_info.len())
            .any(|w| w == meta.raw_info.as_slice()),
        "raw_info is not a substring of the torrent"
    );
    if let Some(v2) = meta.infohash_v2 {
        assert_eq!(v2, pipe_pq::sha256(&meta.raw_info));
    }
    let _ = meta.wire_infohash();

    let table = meta.piece_table();
    assert!(table.len() <= MAX_TORRENT_PIECES as usize);
    for p in &table {
        assert!(p.payload_length as u64 <= meta.piece_length);
        for &(file_idx, _, _, _) in &p.slices {
            assert!(file_idx < meta.files.len());
        }
    }

    let uri = meta.magnet_uri();
    let link = MagnetLink::parse(&uri).expect("our own magnet URI failed to parse");
    assert_eq!(link.infohash_v2, meta.infohash_v2);
    assert_eq!(link.infohash_v1, meta.infohash_v1);
    assert_eq!(link.display_name.as_deref(), Some(meta.name.as_str()));
});
