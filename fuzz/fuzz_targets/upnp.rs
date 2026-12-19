//! UPnP IGD discovery as `nat::try_upnp_map` does it: SSDP reply -> `parse_ssdp_location` ->
//! `validate_upnp_url` -> device XML -> `parse_upnp_control_url` -> `base.join(controlURL)` ->
//! `validate_upnp_url`. Both the SSDP reply and the XML come from any host on the LAN.
//!
//! Input: SSDP reply, a NUL byte, device description XML.
//! Properties (SSRF / SOAP injection guards): every URL the node would request is http(s),
//! has no credentials and targets exactly the responder's LAN IP; the service type placed in
//! the SOAP body / SOAPACTION header contains no markup or CR/LF.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::nat::{parse_ssdp_location, parse_upnp_control_url, validate_upnp_url};
use std::net::{IpAddr, Ipv4Addr};

const RESPONDER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

fn assert_lan_url(u: &url::Url) {
    assert!(
        matches!(u.scheme(), "http" | "https"),
        "scheme {}",
        u.scheme()
    );
    assert!(
        u.username().is_empty() && u.password().is_none(),
        "credentials in {u}"
    );
    assert_eq!(u.host(), Some(url::Host::Ipv4(RESPONDER)), "host of {u}");
}

fuzz_target!(|data: &[u8]| {
    let (ssdp, xml) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    let responder = IpAddr::V4(RESPONDER);

    if let Ok(s) = std::str::from_utf8(ssdp) {
        if let Ok(u) = validate_upnp_url(s, responder) {
            assert_lan_url(&u);
        }
    }

    let Some(location) = std::str::from_utf8(ssdp).ok().and_then(parse_ssdp_location) else {
        return;
    };
    assert!(location.starts_with("http://") || location.starts_with("https://"));
    let Ok(base) = validate_upnp_url(&location, responder) else {
        return;
    };
    assert_lan_url(&base);

    let Some((service_type, control_path)) = std::str::from_utf8(xml)
        .ok()
        .and_then(parse_upnp_control_url)
    else {
        return;
    };
    assert!(
        !service_type.contains(['<', '>', '"', '\r', '\n']),
        "unsafe serviceType {service_type:?}"
    );
    assert!(!control_path.is_empty() && control_path.len() <= 512);
    if let Ok(joined) = base.join(&control_path) {
        if let Ok(u) = validate_upnp_url(joined.as_str(), responder) {
            assert_lan_url(&u);
        }
    }
});
