//! Swarm catalog: the `catalog.jsonl` mirror format (`parse_catalog_jsonl`) and the paged API
//! response (`SwarmCatalogPage`), plus what the node does with each entry's untrusted fields
//! (BEP-44 envelope hex/signature checks, magnet URI, web seed URL SSRF guard).
//! Property: each entry survives serialize -> parse -> serialize unchanged.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::catalog::{parse_catalog_jsonl, SwarmCatalogEntry, SwarmCatalogPage};
use pipe_bittorrent::pack::MagnetLink;
use pipe_bittorrent::webseed::validate_webseed_url;

fn check_entry(e: &SwarmCatalogEntry) {
    let _ = e.canonical_model_ref();
    if let Some(rec) = &e.bep44_record {
        let _ = rec.verify();
        let _ = rec.target_id();
    }
    if !e.magnet_uri.is_empty() {
        let _ = MagnetLink::parse(&e.magnet_uri);
    }
    for ws in &e.webseeds {
        let _ = validate_webseed_url(ws, false);
    }
    let _ = validate_webseed_url(&e.torrent_url, false);
    let _ = validate_webseed_url(&e.manifest_url, false);

    let json = serde_json::to_string(e).expect("serialize catalog entry");
    let back: SwarmCatalogEntry =
        serde_json::from_str(&json).expect("re-parse of a serialized catalog entry failed");
    assert_eq!(serde_json::to_string(&back).unwrap(), json);
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(entries) = parse_catalog_jsonl(text) {
            entries.iter().for_each(check_entry);
        }
    }
    if let Ok(page) = serde_json::from_slice::<SwarmCatalogPage>(data) {
        page.items.iter().for_each(check_entry);
    }
});
