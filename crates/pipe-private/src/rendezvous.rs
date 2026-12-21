//! Learn only the mapped UDP port. A STUN response can never supply a
//! destination IP. The candidate, ticket, peer pin and channel binding
//! are still checked independently by the two transfer endpoints.
use super::*;
use rand::RngCore;
use std::time::Duration;
use tokio::net::UdpSocket;

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

fn port(data: &[u8], request: &[u8; 20]) -> Option<u16> {
    if data.len() < 20
        || data[..2] != [1, 1]
        || data[4..20] != request[4..]
        || usize::from(u16::from_be_bytes([data[2], data[3]])) != data.len() - 20
    {
        return None;
    }
    let mut rest = &data[20..];
    while rest.len() >= 4 {
        let n = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let v = rest.get(4..4 + n)?;
        if rest[..2] == [0, 32] && n == 8 && v[..2] == [0, 1] {
            let port = u16::from_be_bytes([v[2] ^ COOKIE[0], v[3] ^ COOKIE[1]]);
            return (port >= 1024).then_some(port);
        }
        rest = rest.get(4 + n.next_multiple_of(4)..)?;
    }
    None
}
async fn observe(sock: &UdpSocket, p: &Policy) -> Result<u16> {
    let address = tokio::net::lookup_host(("stun.cloudflare.com", 3478))
        .await?
        .find(|a| a.is_ipv4() && p.check_endpoint(*a).is_ok())
        .ok_or_else(|| anyhow::anyhow!("no eligible STUN service"))?;
    let mut request = [0u8; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&COOKIE);
    rand::rngs::OsRng.fill_bytes(&mut request[8..]);
    sock.send_to(&request, address).await?;
    let mut data = [0; 512];
    for _ in 0..4 {
        let (n, source) = sock.recv_from(&mut data).await?;
        if source == address {
            if let Some(mapped) = port(&data[..n], &request) {
                return Ok(mapped);
            }
        }
    }
    anyhow::bail!("no matching address observation")
}
pub(super) async fn prepare(
    control: &Control,
    key: &Identity,
    route: &Route,
    sock: std::net::UdpSocket,
) -> Result<std::net::UdpSocket> {
    let sock = UdpSocket::from_std(sock)?;
    // Direct public endpoints keep working if the optional hint fails.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mapped =
            tokio::time::timeout(Duration::from_millis(750), observe(&sock, control.policy()))
                .await??;
        let dst = route.peer.node.address;
        sock.send_to(&[], dst).await?;
        control
            .rendezvous(
                key,
                Rendezvous {
                    ticket: route.ticket.clone(),
                    port: mapped,
                    browser: false,
                },
            )
            .await
    })
    .await;
    Ok(sock.into_std()?)
}
pub(super) fn open(binding: &Binding, policy: &Policy, node: &Node, socket: &std::net::UdpSocket) {
    if binding.check(policy, node, now()).is_ok() {
        // No transfer data or attacker-selected bytes. One empty datagram
        // opens the local router's return path for inbound QUIC or ICE.
        let _: std::io::Result<usize> = socket.send_to(&[], binding.endpoint);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_has_exact_transaction_family_and_length() {
        let mut request = [0; 20];
        request[4..8].copy_from_slice(&COOKIE);
        let mut data = request.to_vec();
        data[0] = 1;
        data[1] = 1;
        data[3] = 12;
        data.extend_from_slice(&[0, 32, 0, 8, 0, 1, 0x31, 0x12, 0, 0, 0, 0]);
        assert_eq!(port(&data, &request), Some(4096));
        for n in 0..data.len() {
            assert_eq!(port(&data[..n], &request), None)
        }
        data[25] = 2;
        assert_eq!(port(&data, &request), None);
        data[25] = 1;
        request[19] = 1;
        assert_eq!(port(&data, &request), None);
    }
}
