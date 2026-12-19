//! Magnet URI parsing (`MagnetLink::parse`), used for catalog `magnet_uri` fields and CLI input.
//! Properties: at least one infohash, tracker / web seed lists are de-duplicated, non-empty and
//! capped.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::pack::{MagnetLink, MAX_TORRENT_TRACKERS, MAX_TORRENT_WEBSEEDS};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(m) = MagnetLink::parse(s) else {
        return;
    };
    assert!(m.infohash_v1.is_some() || m.infohash_v2.is_some());
    assert!(m.trackers.len() <= MAX_TORRENT_TRACKERS);
    assert!(m.webseeds.len() <= MAX_TORRENT_WEBSEEDS);
    for list in [&m.trackers, &m.webseeds] {
        for (i, a) in list.iter().enumerate() {
            assert!(!a.is_empty());
            assert!(!list[i + 1..].contains(a), "duplicate entry {a:?}");
        }
    }
});
