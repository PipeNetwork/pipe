//! Pure-Rust NAT traversal (NAT-PMP RFC 6886 + UPnP IGD SSDP/SOAP) for automatic
//! TCP and UDP port forwarding on home/office routers without external crates.

use crate::error::{BtError, Result};
use reqwest::Client;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const NAT_PMP_PORT: u16 = 5351;
const SSDP_MULTICAST: &str = "239.255.255.250:1900";
const DEFAULT_LEASE_SECS: u32 = 3600;
const MAX_UPNP_XML_BYTES: usize = 128 * 1024;

const ALLOWED_UPNP_SERVICE_TYPES: &[&str] = &[
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:2",
];

fn is_private_lan_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_private())
}

/// Validate that a UPnP `LOCATION` or `controlURL` is HTTP(S) without credentials and targets
/// ONLY the exact private RFC-1918 LAN IP of the SSDP responder (blocks SSRF/DNS rebinding).
pub fn validate_upnp_url(raw: &str, expected_responder: IpAddr) -> Result<reqwest::Url> {
    if !is_private_lan_ip(expected_responder) {
        return Err(BtError::Protocol(format!(
            "refusing UPnP responder from non-private IP {expected_responder}"
        )));
    }
    let url = reqwest::Url::parse(raw)
        .map_err(|e| BtError::Protocol(format!("invalid UPnP URL '{raw}': {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(BtError::Protocol(format!(
            "unsupported UPnP URL scheme '{}'",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BtError::Protocol(
            "UPnP URL must not embed credentials".into(),
        ));
    }
    let host_clean = url
        .host_str()
        .ok_or_else(|| BtError::Protocol("UPnP URL missing host".into()))?
        .trim_matches(|c| c == '[' || c == ']');
    let parsed_ip: IpAddr = host_clean.parse().map_err(|_| {
        BtError::Protocol(format!(
            "UPnP URL host '{host_clean}' must be a literal LAN IP matching SSDP responder"
        ))
    })?;
    if parsed_ip != expected_responder {
        return Err(BtError::Protocol(format!(
            "UPnP URL host {parsed_ip} does not match SSDP responder {expected_responder}"
        )));
    }
    Ok(url)
}

fn is_allowed_upnp_service_type(st: &str) -> bool {
    ALLOWED_UPNP_SERVICE_TYPES.contains(&st)
}

fn build_upnp_http_client(timeout: Duration) -> Result<Client> {
    pipe_pq::tls::install_default();
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatProtocol {
    NatPmp,
    UpnpIgd,
}

#[derive(Clone, Debug)]
pub struct NatMappingResult {
    pub protocol: NatProtocol,
    pub external_ip: Option<Ipv4Addr>,
    pub external_tcp_port: u16,
    pub external_udp_port: u16,
    pub lease_secs: u32,
    pub(crate) nat_pmp_gateway: Option<Ipv4Addr>,
    pub(crate) upnp_control: Option<(String, String)>,
}

/// Best-effort automatic port forwarding for TCP + UDP `internal_port`.
/// Tries UPnP IGD first, then probes common private NAT-PMP gateway candidates concurrently so
/// non-NAT / cloud servers do not pay sequential `N × timeout` startup latency.
pub async fn map_ports(internal_port: u16, timeout: Duration) -> Option<NatMappingResult> {
    if internal_port == 0 {
        return None;
    }
    if let Ok(res) = try_upnp_map(internal_port, timeout).await {
        return Some(res);
    }
    let futs: Vec<_> = guess_gateway_candidates()
        .into_iter()
        .map(|gw| {
            Box::pin(try_nat_pmp_map(
                gw,
                internal_port,
                internal_port,
                internal_port,
                timeout,
            ))
        })
        .collect();
    if futs.is_empty() {
        return None;
    }
    futures_util::future::select_ok(futs)
        .await
        .ok()
        .map(|(res, _)| res)
}

/// Renew an existing NAT-PMP or UPnP IGD port mapping directly against its router,
/// falling back to fresh discovery if direct renewal fails.
pub async fn renew_mapping(
    prev: &NatMappingResult,
    internal_port: u16,
    timeout: Duration,
) -> Option<NatMappingResult> {
    match prev.protocol {
        NatProtocol::NatPmp => {
            if let Some(gw) = prev.nat_pmp_gateway {
                let req_udp = if prev.external_udp_port != 0 {
                    prev.external_udp_port
                } else {
                    internal_port
                };
                let req_tcp = if prev.external_tcp_port != 0 {
                    prev.external_tcp_port
                } else {
                    internal_port
                };
                if let Ok(res) = try_nat_pmp_map(gw, internal_port, req_udp, req_tcp, timeout).await
                {
                    return Some(res);
                }
            }
        }
        NatProtocol::UpnpIgd => {
            if let Some((ref st, ref ctrl)) = prev.upnp_control {
                if let Ok(res) = upnp_add_direct(st, ctrl, internal_port, timeout).await {
                    return Some(res);
                }
            }
        }
    }
    map_ports(internal_port, timeout).await
}

/// Best-effort removal of previously created NAT-PMP (lifetime=0) or UPnP IGD port mappings.
pub async fn unmap_ports(mapping: &NatMappingResult, internal_port: u16, timeout: Duration) {
    match mapping.protocol {
        NatProtocol::NatPmp => {
            if let Some(gw) = mapping.nat_pmp_gateway {
                if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                    let target = SocketAddr::new(IpAddr::V4(gw), NAT_PMP_PORT);
                    for is_tcp in [false, true] {
                        let pkt = encode_nat_pmp_request(is_tcp, internal_port, 0, 0);
                        let _ = tokio::time::timeout(timeout, sock.send_to(&pkt, target)).await;
                    }
                }
            }
        }
        NatProtocol::UpnpIgd => {
            if let Some((ref service_type, ref control_url)) = mapping.upnp_control {
                if is_allowed_upnp_service_type(service_type) {
                    if let Ok(http) = build_upnp_http_client(timeout) {
                        for (proto, ext_port) in [
                            ("TCP", mapping.external_tcp_port),
                            ("UDP", mapping.external_udp_port),
                        ] {
                            let body =
                                build_upnp_delete_port_mapping_soap(service_type, ext_port, proto);
                            let _ = http
                                .post(control_url)
                                .header("CONTENT-TYPE", "text/xml; charset=\"utf-8\"")
                                .header(
                                    "SOAPACTION",
                                    format!("\"{service_type}#DeletePortMapping\""),
                                )
                                .body(body)
                                .send()
                                .await;
                        }
                    }
                }
            }
        }
    }
}

/// Build an RFC 6886 NAT-PMP port mapping request packet (12 bytes).
/// `is_tcp`: `false` = UDP (op 1), `true` = TCP (op 2).
pub fn encode_nat_pmp_request(
    is_tcp: bool,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = 0; // version 0
    pkt[1] = if is_tcp { 2 } else { 1 };
    pkt[4..6].copy_from_slice(&internal_port.to_be_bytes());
    pkt[6..8].copy_from_slice(&external_port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    pkt
}

/// Parse an RFC 6886 NAT-PMP port mapping response (16 bytes).
/// Returns `(external_port, lease_secs)`.
pub fn decode_nat_pmp_response(pkt: &[u8], expect_tcp: bool) -> Result<(u16, u32)> {
    if pkt.len() < 16 {
        return Err(BtError::Protocol("short NAT-PMP response".into()));
    }
    if pkt[0] != 0 {
        return Err(BtError::Protocol(format!(
            "unsupported NAT-PMP version {}",
            pkt[0]
        )));
    }
    let expected_op = if expect_tcp { 130 } else { 129 };
    if pkt[1] != expected_op {
        return Err(BtError::Protocol(format!(
            "unexpected NAT-PMP opcode {}",
            pkt[1]
        )));
    }
    let result_code = u16::from_be_bytes([pkt[2], pkt[3]]);
    if result_code != 0 {
        return Err(BtError::Protocol(format!(
            "NAT-PMP rejected mapping (code {result_code})"
        )));
    }
    let ext_port = u16::from_be_bytes([pkt[10], pkt[11]]);
    let lease = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    if ext_port == 0 || lease == 0 {
        return Err(BtError::Protocol(format!(
            "NAT-PMP returned inactive mapping (external_port={ext_port}, lease={lease})"
        )));
    }
    Ok((ext_port, lease))
}

async fn try_nat_pmp_map(
    gateway: Ipv4Addr,
    internal_port: u16,
    requested_ext_udp: u16,
    requested_ext_tcp: u16,
    timeout: Duration,
) -> Result<NatMappingResult> {
    if !gateway.is_private() {
        return Err(BtError::Protocol(format!(
            "refusing NAT-PMP to non-private gateway {gateway}"
        )));
    }
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let target = SocketAddr::new(IpAddr::V4(gateway), NAT_PMP_PORT);
    sock.connect(target).await?;

    // 1. Query external IP (op 0)
    sock.send(&[0u8, 0u8]).await?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| BtError::Protocol("NAT-PMP external IP timed out".into()))??;
    let external_ip = if n >= 12 && buf[0] == 0 && buf[1] == 128 && buf[2] == 0 && buf[3] == 0 {
        Some(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]))
    } else {
        None
    };

    // 2. Map UDP (preserving prior external port on renewal per RFC 6886 §3.3)
    let udp_req =
        encode_nat_pmp_request(false, internal_port, requested_ext_udp, DEFAULT_LEASE_SECS);
    sock.send(&udp_req).await?;
    let n_udp = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| BtError::Protocol("NAT-PMP UDP map timed out".into()))??;
    let (ext_udp, lease_udp) = decode_nat_pmp_response(&buf[..n_udp], false)?;

    // 3. Map TCP (preserving prior external port on renewal per RFC 6886 §3.3)
    let tcp_req =
        encode_nat_pmp_request(true, internal_port, requested_ext_tcp, DEFAULT_LEASE_SECS);
    sock.send(&tcp_req).await?;
    let n_tcp = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| BtError::Protocol("NAT-PMP TCP map timed out".into()))??;
    let (ext_tcp, lease_tcp) = decode_nat_pmp_response(&buf[..n_tcp], true)?;

    Ok(NatMappingResult {
        protocol: NatProtocol::NatPmp,
        external_ip,
        external_tcp_port: ext_tcp,
        external_udp_port: ext_udp,
        lease_secs: lease_udp.min(lease_tcp),
        nat_pmp_gateway: Some(gateway),
        upnp_control: None,
    })
}

async fn fetch_upnp_descriptor_bounded(
    http: &Client,
    url: &reqwest::Url,
    deadline: tokio::time::Instant,
) -> Result<String> {
    let mut resp = match tokio::time::timeout_at(deadline, http.get(url.clone()).send()).await {
        Ok(Ok(r)) if r.status().is_success() => r,
        Ok(Ok(r)) => {
            return Err(BtError::Protocol(format!(
                "UPnP descriptor fetch returned {}",
                r.status()
            )));
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            return Err(BtError::Protocol("UPnP descriptor fetch timed out".into()));
        }
    };
    if let Some(cl) = resp.content_length() {
        if cl as usize > MAX_UPNP_XML_BYTES {
            return Err(BtError::Protocol(
                "UPnP descriptor XML exceeds 128 KiB limit".into(),
            ));
        }
    }
    let mut xml_bytes = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if xml_bytes.len().saturating_add(chunk.len()) > MAX_UPNP_XML_BYTES {
                    return Err(BtError::Protocol(
                        "UPnP descriptor XML exceeded 128 KiB limit".into(),
                    ));
                }
                xml_bytes.extend_from_slice(&chunk);
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                return Err(BtError::Protocol(
                    "UPnP descriptor body read timed out".into(),
                ));
            }
        }
    }
    String::from_utf8(xml_bytes)
        .map_err(|_| BtError::Protocol("UPnP descriptor XML was not UTF-8".into()))
}

async fn try_upnp_map(internal_port: u16, timeout: Duration) -> Result<NatMappingResult> {
    const MAX_UNIQUE_RESPONDERS: usize = 32;
    const MAX_SSDP_PACKETS: usize = 256;
    const PER_RESPONDER_BUDGET: Duration = Duration::from_millis(800);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let msearch = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 2\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    );
    let mcast: SocketAddr = SSDP_MULTICAST.parse().unwrap();
    sock.send_to(msearch.as_bytes(), mcast).await?;

    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    let http = build_upnp_http_client(timeout.min(PER_RESPONDER_BUDGET))?;
    const MAX_LOCATIONS_PER_RESPONDER_IP: usize = 4;
    let mut seen_locations: std::collections::HashSet<(IpAddr, String)> =
        std::collections::HashSet::new();
    let mut per_ip_attempts: std::collections::HashMap<IpAddr, usize> =
        std::collections::HashMap::new();
    let mut last_err: Option<BtError> = None;

    for _ in 0..MAX_SSDP_PACKETS {
        if per_ip_attempts.len() >= MAX_UNIQUE_RESPONDERS {
            break;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        let (n, responder) = match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                last_err = Some(e.into());
                break;
            }
            Err(_) => break,
        };
        let Ok(reply) = std::str::from_utf8(&buf[..n]) else {
            last_err = Some(BtError::Protocol("non-UTF8 SSDP reply".into()));
            continue;
        };
        let Some(location) = parse_ssdp_location(reply) else {
            last_err = Some(BtError::Protocol("SSDP reply missing LOCATION".into()));
            continue;
        };
        if !seen_locations.insert((responder.ip(), location.clone())) {
            continue;
        }
        let attempts = per_ip_attempts.entry(responder.ip()).or_insert(0);
        if *attempts >= MAX_LOCATIONS_PER_RESPONDER_IP {
            continue;
        }
        *attempts += 1;
        let base = match validate_upnp_url(&location, responder.ip()) {
            Ok(u) => u,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let responder_deadline = tokio::time::Instant::now() + rem.min(PER_RESPONDER_BUDGET);
        let desc_xml = match fetch_upnp_descriptor_bounded(&http, &base, responder_deadline).await {
            Ok(xml) => xml,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let Some((service_type, control_path)) = parse_upnp_control_url(&desc_xml) else {
            last_err = Some(BtError::Protocol(
                "UPnP descriptor missing WANIPConnection controlURL".into(),
            ));
            continue;
        };
        let control_url = match base.join(&control_path) {
            Ok(u) => match validate_upnp_url(u.as_str(), responder.ip()) {
                Ok(valid) => valid,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            },
            Err(e) => {
                last_err = Some(BtError::Protocol(format!("invalid UPnP controlURL: {e}")));
                continue;
            }
        };
        let soap_rem = responder_deadline.saturating_duration_since(tokio::time::Instant::now());
        if soap_rem.is_zero() {
            last_err = Some(BtError::Protocol(
                "UPnP responder budget exhausted before SOAP".into(),
            ));
            continue;
        }
        match tokio::time::timeout_at(
            responder_deadline,
            upnp_add_direct(&service_type, control_url.as_str(), internal_port, soap_rem),
        )
        .await
        {
            Ok(Ok(mapped)) => return Ok(mapped),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(BtError::Protocol(
                    "UPnP SOAP AddPortMapping timed out".into(),
                ));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| BtError::Protocol("UPnP SSDP discovery timed out".into())))
}

async fn upnp_add_direct(
    service_type: &str,
    control_url: &str,
    internal_port: u16,
    timeout: Duration,
) -> Result<NatMappingResult> {
    if !is_allowed_upnp_service_type(service_type) {
        return Err(BtError::Protocol(format!(
            "refusing non-standard UPnP serviceType '{service_type}'"
        )));
    }
    let http = build_upnp_http_client(timeout)?;
    let parsed_ctrl = reqwest::Url::parse(control_url)
        .map_err(|e| BtError::Protocol(format!("invalid UPnP control URL: {e}")))?;
    let router_ip = parsed_ctrl
        .host_str()
        .and_then(|h| h.parse::<Ipv4Addr>().ok())
        .filter(|ip| is_private_lan_ip(IpAddr::V4(*ip)))
        .ok_or_else(|| {
            BtError::Protocol("UPnP control URL must target a private IPv4 router".into())
        })?;
    let local_ip = detect_local_ipv4_for_target(router_ip).ok_or_else(|| {
        BtError::Protocol(format!(
            "could not determine LAN IPv4 address for UPnP router {router_ip}"
        ))
    })?;
    for proto in ["TCP", "UDP"] {
        let body = build_upnp_add_port_mapping_soap(
            service_type,
            internal_port,
            proto,
            local_ip,
            DEFAULT_LEASE_SECS,
        );
        let resp = http
            .post(control_url)
            .header("CONTENT-TYPE", "text/xml; charset=\"utf-8\"")
            .header("SOAPACTION", format!("\"{service_type}#AddPortMapping\""))
            .body(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BtError::Protocol(format!(
                "UPnP AddPortMapping({proto}) returned {}",
                resp.status()
            )));
        }
    }

    Ok(NatMappingResult {
        protocol: NatProtocol::UpnpIgd,
        external_ip: None,
        external_tcp_port: internal_port,
        external_udp_port: internal_port,
        lease_secs: DEFAULT_LEASE_SECS,
        nat_pmp_gateway: None,
        upnp_control: Some((service_type.to_owned(), control_url.to_owned())),
    })
}

pub fn parse_ssdp_location(response: &str) -> Option<String> {
    for line in response.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                let val = v.trim();
                if val.starts_with("http://") || val.starts_with("https://") {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

/// Extract `(serviceType, controlURL)` for WANIPConnection or WANPPPConnection from UPnP IGD XML.
/// Enforces a strict UPnP IGD serviceType allowlist to prevent XML/SOAPACTION header injection.
pub fn parse_upnp_control_url(xml: &str) -> Option<(String, String)> {
    for service_block in xml.split("<service>").skip(1) {
        let block = service_block
            .split("</service>")
            .next()
            .unwrap_or(service_block);
        let Some(st) = extract_xml_tag(block, "serviceType") else {
            continue;
        };
        if is_allowed_upnp_service_type(st) {
            if let Some(ctrl) = extract_xml_tag(block, "controlURL") {
                if !ctrl.is_empty() && ctrl.len() <= 512 && !ctrl.chars().any(char::is_control) {
                    return Some((st.to_owned(), ctrl.to_owned()));
                }
            }
        }
    }
    None
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

pub fn build_upnp_add_port_mapping_soap(
    service_type: &str,
    port: u16,
    protocol: &str,
    local_ip: Ipv4Addr,
    lease_secs: u32,
) -> String {
    format!(
        r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:AddPortMapping xmlns:u="{service_type}">
      <NewRemoteHost></NewRemoteHost>
      <NewExternalPort>{port}</NewExternalPort>
      <NewProtocol>{protocol}</NewProtocol>
      <NewInternalPort>{port}</NewInternalPort>
      <NewInternalClient>{local_ip}</NewInternalClient>
      <NewEnabled>1</NewEnabled>
      <NewPortMappingDescription>Pipe BitTorrent</NewPortMappingDescription>
      <NewLeaseDuration>{lease_secs}</NewLeaseDuration>
    </u:AddPortMapping>
  </s:Body>
</s:Envelope>"#
    )
}

pub fn build_upnp_delete_port_mapping_soap(
    service_type: &str,
    external_port: u16,
    protocol: &str,
) -> String {
    format!(
        r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:DeletePortMapping xmlns:u="{service_type}">
      <NewRemoteHost></NewRemoteHost>
      <NewExternalPort>{external_port}</NewExternalPort>
      <NewProtocol>{protocol}</NewProtocol>
    </u:DeletePortMapping>
  </s:Body>
</s:Envelope>"#
    )
}

fn detect_local_ipv4_for_target(target: Ipv4Addr) -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(SocketAddr::new(IpAddr::V4(target), 80)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    detect_local_ipv4_for_target(Ipv4Addr::new(1, 1, 1, 1))
}

fn guess_gateway_candidates() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Some(local) = detect_local_ipv4() {
        let [a, b, c, _] = local.octets();
        out.push(Ipv4Addr::new(a, b, c, 1));
    }
    for common in [
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(10, 0, 0, 1),
    ] {
        if !out.contains(&common) {
            out.push(common);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_pmp_codec_roundtrip_and_rejection() {
        let req = encode_nat_pmp_request(true, 6881, 6881, 3600);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 2);
        assert_eq!(u16::from_be_bytes([req[4], req[5]]), 6881);

        let mut resp = [0u8; 16];
        resp[0] = 0;
        resp[1] = 130;
        resp[10..12].copy_from_slice(&6881u16.to_be_bytes());
        resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
        assert_eq!(decode_nat_pmp_response(&resp, true).unwrap(), (6881, 3600));

        // Non-zero result code fails
        resp[3] = 2;
        assert!(decode_nat_pmp_response(&resp, true).is_err());
    }

    #[test]
    fn upnp_ssdp_and_xml_parsing_extract_control_url() {
        let ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(ssdp).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );

        let xml = r#"<root><serviceList>
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3</controlURL></service>
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
        </serviceList></root>"#;
        assert_eq!(
            parse_upnp_control_url(xml),
            Some((
                "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                "/ctl/IPConn".into()
            ))
        );

        let soap = build_upnp_add_port_mapping_soap(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            6881,
            "TCP",
            Ipv4Addr::new(192, 168, 1, 42),
            3600,
        );
        assert!(soap.contains("<NewExternalPort>6881</NewExternalPort>"));
        assert!(soap.contains("<NewInternalClient>192.168.1.42</NewInternalClient>"));

        let del_soap = build_upnp_delete_port_mapping_soap(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            6881,
            "UDP",
        );
        assert!(del_soap.contains("<u:DeletePortMapping"));
        assert!(del_soap.contains("<NewExternalPort>6881</NewExternalPort>"));
        assert!(del_soap.contains("<NewProtocol>UDP</NewProtocol>"));

        let unmap_pkt = encode_nat_pmp_request(false, 6881, 0, 0);
        assert_eq!(unmap_pkt[1], 1);
        assert_eq!(
            u32::from_be_bytes([unmap_pkt[8], unmap_pkt[9], unmap_pkt[10], unmap_pkt[11]]),
            0
        );
    }

    #[test]
    fn upnp_sandboxing_blocks_ssrf_and_service_type_injection() {
        let lan_router: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(validate_upnp_url("http://192.168.1.1:5000/rootDesc.xml", lan_router).is_ok());
        // Cross-IP, loopback, cloud metadata, hostname DNS-rebinding, public IP, and credentials MUST fail
        assert!(validate_upnp_url("http://169.254.169.254/latest/meta-data/", lan_router).is_err());
        assert!(validate_upnp_url("http://127.0.0.1:8081/api", lan_router).is_err());
        assert!(validate_upnp_url("http://192.168.1.2:5000/ctl", lan_router).is_err());
        assert!(validate_upnp_url("http://router.local:5000/rootDesc.xml", lan_router).is_err());
        assert!(validate_upnp_url("http://user:pass@192.168.1.1:5000/ctl", lan_router).is_err());
        assert!(validate_upnp_url(
            "http://203.0.113.5:5000/rootDesc.xml",
            "203.0.113.5".parse().unwrap()
        )
        .is_err());

        // XML / SOAPACTION header injection via crafted serviceType MUST be rejected
        let evil_xml = r#"<root><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1" evil="1</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
        </service></serviceList></root>"#;
        assert!(parse_upnp_control_url(evil_xml).is_none());
    }

    #[tokio::test]
    async fn upnp_descriptor_fetch_rejects_chunk_error_and_enforces_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Truncated/broken chunked body triggers `resp.chunk().await == Err(_)` and MUST fail
        //    instead of returning the partial XML prefix as Ok.
        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_task = tokio::spawn(async move {
            let (mut s, _) = bad_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            let partial_xml = "<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></root>";
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                partial_xml.len() + 500,
                partial_xml
            );
            let _ = s.write_all(hdr.as_bytes()).await;
            let _ = s.shutdown().await;
        });

        let http = build_upnp_http_client(Duration::from_secs(5)).unwrap();
        let bad_url = reqwest::Url::parse(&format!("http://{bad_addr}/rootDesc.xml")).unwrap();
        let res = fetch_upnp_descriptor_bounded(
            &http,
            &bad_url,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert!(
            res.is_err(),
            "truncated/errored HTTP body must not be treated as EOF: {res:?}"
        );
        bad_task.await.unwrap();

        // 2. Slow tarpit responder is aborted promptly at the responder budget deadline.
        let tarpit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tarpit_addr = tarpit_listener.local_addr().unwrap();
        let tarpit_task = tokio::spawn(async move {
            let (mut s, _) = tarpit_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let tarpit_url =
            reqwest::Url::parse(&format!("http://{tarpit_addr}/rootDesc.xml")).unwrap();
        let start = std::time::Instant::now();
        let tarpit_res = fetch_upnp_descriptor_bounded(
            &http,
            &tarpit_url,
            tokio::time::Instant::now() + Duration::from_millis(200),
        )
        .await;
        assert!(tarpit_res.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "tarpit responder must be aborted at responder budget deadline"
        );
        tarpit_task.abort();
    }

    #[test]
    fn nat_pmp_decode_rejects_zero_port_and_zero_lease() {
        let make_resp = |ext_port: u16, lease: u32| {
            let mut pkt = [0u8; 16];
            pkt[0] = 0; // version 0
            pkt[1] = 128 + 2; // TCP map reply
            pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // result code OK
            pkt[4..8].copy_from_slice(&123u32.to_be_bytes()); // epoch
            pkt[8..10].copy_from_slice(&6881u16.to_be_bytes()); // internal port
            pkt[10..12].copy_from_slice(&ext_port.to_be_bytes());
            pkt[12..16].copy_from_slice(&lease.to_be_bytes());
            pkt
        };
        assert_eq!(
            decode_nat_pmp_response(&make_resp(54321, 3600), true).unwrap(),
            (54321, 3600)
        );
        assert!(decode_nat_pmp_response(&make_resp(0, 3600), true).is_err());
        assert!(decode_nat_pmp_response(&make_resp(54321, 0), true).is_err());
    }
}
