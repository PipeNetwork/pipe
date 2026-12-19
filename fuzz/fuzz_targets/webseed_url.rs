//! BEP-19 web seed / cross-origin artifact URL SSRF guard (`validate_webseed_url`); the URLs
//! come from untrusted torrents (`url-list`), magnet `ws=` parameters and catalog entries.
//! Property (strict mode): an accepted URL is HTTPS, has no credentials, and its host is
//! neither a non-public IP literal nor a localhost / .local / .internal name.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::webseed::{is_non_public_ip, validate_webseed_url};
use std::net::IpAddr;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = validate_webseed_url(s, true);
    let Ok(u) = validate_webseed_url(s, false) else {
        return;
    };
    assert_eq!(u.scheme(), "https", "{s:?}");
    assert!(u.username().is_empty() && u.password().is_none(), "{s:?}");
    match u.host() {
        Some(url::Host::Ipv4(ip)) => {
            assert!(!is_non_public_ip(IpAddr::V4(ip)), "{s:?} -> {ip}")
        }
        Some(url::Host::Ipv6(ip)) => {
            assert!(!is_non_public_ip(IpAddr::V6(ip)), "{s:?} -> {ip}")
        }
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            assert!(
                d != "localhost"
                    && !d.ends_with(".localhost")
                    && !d.ends_with(".local")
                    && !d.ends_with(".internal"),
                "{s:?} -> internal host {d}"
            );
        }
        None => panic!("accepted URL without host: {s:?}"),
    }
});
