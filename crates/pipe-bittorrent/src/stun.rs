//! Minimal pure-Rust RFC 5389 STUN Binding Responder & Client (zero external dependencies).
//!
//! Embedded directly inside `UdpMux` on every `pipe bt seed` node (`6881/udp` default) so public-IP
//! Pipe nodes act as a decentralized STUN mesh for both browsers and NATed Pipe nodes with zero
//! third-party STUN dependency and zero UDP amplification risk (20-byte request -> 32-byte IPv4 /
//! 44-byte IPv6 response).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

/// RFC 5389 fixed magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const MAX_STUN_REQUEST_BYTES: usize = 512;

/// Fast framing check: RFC 5389 Binding Request (`0x0001`) with magic cookie `0x2112A442`.
/// First byte is always `0x00`, so it never collides with KRPC DHT (`b'd'`), uTP v1 (`(b[0]&0xf)==1`),
/// or BEP-15 UDP tracker responses.
#[inline]
pub fn is_stun_binding_request(pkt: &[u8]) -> bool {
    if pkt.len() < 20 || pkt.len() > MAX_STUN_REQUEST_BYTES {
        return false;
    }
    if pkt[0] != 0x00 || pkt[1] != 0x01 || pkt[4..8] != STUN_MAGIC_COOKIE {
        return false;
    }
    let attr_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    // RFC 5389 §6: message length is a multiple of 4 and excludes the 20-byte header.
    attr_len.is_multiple_of(4) && 20 + attr_len == pkt.len()
}

/// Build an RFC 5389 Binding Success Response containing `XOR-MAPPED-ADDRESS` for `peer`.
/// Returns `(buf, len)` on the stack (32 bytes for IPv4, 44 bytes for IPv6) for zero-allocation reply.
pub fn build_binding_response(req: &[u8], peer: SocketAddr) -> Option<([u8; 44], usize)> {
    if !is_stun_binding_request(req) {
        return None;
    }
    let mut out = [0u8; 44];
    out[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    // Copy exact 12-byte transaction ID
    out[8..20].copy_from_slice(&req[8..20]);

    let xport = peer.port() ^ u16::from_be_bytes([STUN_MAGIC_COOKIE[0], STUN_MAGIC_COOKIE[1]]);
    match peer.ip() {
        IpAddr::V4(v4) => {
            // Attribute: type(2) + len(2) + zero(1) + family(1)=0x01 + xport(2) + xaddr(4) = 12 bytes
            out[2..4].copy_from_slice(&12u16.to_be_bytes());
            out[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out[22..24].copy_from_slice(&8u16.to_be_bytes());
            out[24] = 0x00;
            out[25] = 0x01; // IPv4
            out[26..28].copy_from_slice(&xport.to_be_bytes());
            let octets = v4.octets();
            for i in 0..4 {
                out[28 + i] = octets[i] ^ STUN_MAGIC_COOKIE[i];
            }
            Some((out, 32))
        }
        IpAddr::V6(v6) => {
            // Attribute: type(2) + len(2) + zero(1) + family(1)=0x02 + xport(2) + xaddr(16) = 24 bytes
            out[2..4].copy_from_slice(&24u16.to_be_bytes());
            out[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out[22..24].copy_from_slice(&20u16.to_be_bytes());
            out[24] = 0x00;
            out[25] = 0x02; // IPv6
            out[26..28].copy_from_slice(&xport.to_be_bytes());
            let octets = v6.octets();
            for i in 0..4 {
                out[28 + i] = octets[i] ^ STUN_MAGIC_COOKIE[i];
            }
            for i in 0..12 {
                out[32 + i] = octets[4 + i] ^ req[8 + i];
            }
            Some((out, 44))
        }
    }
}

/// Build a 20-byte RFC 5389 STUN Binding Request with the given 12-byte transaction ID.
pub fn build_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    out[8..20].copy_from_slice(&tx_id);
    out
}

/// Parse an RFC 5389 Binding Success Response matching `expected_tx_id` and extract the reflexive
/// `SocketAddr` from `XOR-MAPPED-ADDRESS` (preferred) or `MAPPED-ADDRESS`.
pub fn parse_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    if u16::from_be_bytes([pkt[0], pkt[1]]) != STUN_BINDING_SUCCESS {
        return None;
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if !msg_len.is_multiple_of(4) || 20 + msg_len > pkt.len() {
        return None;
    }
    if pkt[4..8] != STUN_MAGIC_COOKIE || &pkt[8..20] != expected_tx_id {
        return None;
    }

    let mut mapped_fallback: Option<SocketAddr> = None;
    let mut pos = 20;
    let end = 20 + msg_len;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            return None;
        }
        let val = &pkt[pos..pos + attr_len];
        let padded = (attr_len + 3) & !3;
        pos = (pos + padded).min(end);

        if attr_type == ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]])
                ^ u16::from_be_bytes([STUN_MAGIC_COOKIE[0], STUN_MAGIC_COOKIE[1]]);
            if family == 0x01 && val.len() >= 8 {
                let ip = Ipv4Addr::new(
                    val[4] ^ STUN_MAGIC_COOKIE[0],
                    val[5] ^ STUN_MAGIC_COOKIE[1],
                    val[6] ^ STUN_MAGIC_COOKIE[2],
                    val[7] ^ STUN_MAGIC_COOKIE[3],
                );
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut ip_bytes = [0u8; 16];
                for i in 0..4 {
                    ip_bytes[i] = val[4 + i] ^ STUN_MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    ip_bytes[4 + i] = val[8 + i] ^ expected_tx_id[i];
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port));
            }
        } else if attr_type == ATTR_MAPPED_ADDRESS && val.len() >= 8 && mapped_fallback.is_none() {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                mapped_fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&val[4..20]);
                mapped_fallback = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port));
            }
        }
    }
    mapped_fallback
}

/// Perform a single-shot RFC 5389 STUN Binding query on `socket` against `server` to discover this
/// socket's server-reflexive (NAT-mapped) `SocketAddr`.
pub async fn discover_reflexive_addr(
    socket: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut tx_id);
    let req = build_binding_request(tx_id);
    socket.send_to(&req, server).await.ok()?;
    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let Ok(Ok((n, _from))) =
            tokio::time::timeout(deadline - now, socket.recv_from(&mut buf)).await
        else {
            return None;
        };
        if let Some(addr) = parse_binding_response(&buf[..n], &tx_id) {
            return Some(addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_binding_roundtrip_ipv4_and_ipv6() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(tx);
        assert!(is_stun_binding_request(&req));
        assert!(!is_stun_binding_request(b"d1:t2:aa1:y1:qe"));
        assert!(!is_stun_binding_request(&[0x41; 20]));

        let v4: SocketAddr = "198.51.100.77:51820".parse().unwrap();
        let (resp4, len4) = build_binding_response(&req, v4).unwrap();
        assert_eq!(len4, 32);
        assert_eq!(parse_binding_response(&resp4[..len4], &tx), Some(v4));

        let v6: SocketAddr = "[2001:db8::42]:60123".parse().unwrap();
        let (resp6, len6) = build_binding_response(&req, v6).unwrap();
        assert_eq!(len6, 44);
        assert_eq!(parse_binding_response(&resp6[..len6], &tx), Some(v6));

        // Wrong transaction ID must be rejected
        assert_eq!(parse_binding_response(&resp4[..len4], &[0u8; 12]), None);
    }
}
