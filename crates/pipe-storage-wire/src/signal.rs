//! Browser signaling is a closed schema. No SDP, URL, supplied IP,
//! arbitrary ICE candidates, header list or opaque payload crosses Lattice.
//! The node only responds to authenticated, inbound ICE checks.
use super::*;
use std::net::SocketAddr;

pub const MAX_SESSIONS: u64 = 8;

/// An optional port hint for a current grant. Only the authenticated
/// coordinator supplies the HTTPS source address, never a requester.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rendezvous {
    pub ticket: Ticket,
    pub port: u16,
    pub browser: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub endpoint: SocketAddr,
    pub target: Id,
    pub expires: u64,
    pub browser: bool,
}
impl Binding {
    pub fn check(&self, p: &Policy, n: &Node, at: u64) -> Result<()> {
        p.check_time(at)?;
        ensure!(
            p.open_enrollment()
                && n.webrtc
                && !n.rtc_tcp
                && self.target == n.keys.ed
                && self.expires > at
                && self.expires <= at + 30
                && self.endpoint.is_ipv4()
                && self.endpoint.port() >= 1024,
            "invalid binding"
        );
        p.check_endpoint(self.endpoint)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ice {
    pub ufrag: String,
    pub password: String,
    pub fingerprint: Id,
}
impl Ice {
    pub fn check(&self) -> Result<()> {
        let text = |v: &str| {
            v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        };
        ensure!(
            (4..=32).contains(&self.ufrag.len())
                && text(&self.ufrag)
                && (22..=64).contains(&self.password.len())
                && text(&self.password)
                && self.fingerprint != Id::ZERO,
            "invalid ICE parameters"
        );
        Ok(())
    }
}
impl Node {
    pub fn rtc_address(&self) -> Result<SocketAddr> {
        ensure!(
            self.webrtc
                && (!self.rtc_tcp || (self.relay && !self.storage && !self.auditor))
                && ((1024..65535).contains(&self.address.port())
                    || (self.relay && self.address.port() == 443)),
            "browser transport unavailable"
        );
        let port = self.address.port();
        Ok(SocketAddr::new(
            self.address.ip(),
            match port {
                443 => 8443,
                8443 if self.rtc_tcp => 443,
                _ => port + 1,
            },
        ))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub id: Id,
    pub ticket: Ticket,
    pub ice: Ice,
}
impl Signed<Offer> {
    pub fn check(&self, policy: &Policy, peer: &Peer, at: u64) -> Result<()> {
        policy.verify(peer, at)?;
        policy.check_endpoint(peer.node.rtc_address()?)?;
        let o = &self.body;
        o.ice.check()?;
        o.ticket.check(policy, &peer.node, at)?;
        let g = &o.ticket.body;
        ensure!(
            o.id != Id::ZERO
                && g.relay.unwrap_or(g.target) == peer.assessment.descriptor
                && g.expires <= peer.assessment.expires
                && matches!(g.op, Operation::Upload | Operation::Download),
            "wrong signaling scope"
        );
        self.verify(&g.subject, "rtc-offer", policy.realm)
    }
    pub fn id(&self, realm: Id) -> Result<Id> {
        Ok(Id::digest(&canonical("rtc-offer-id", realm, self)?))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub id: Id,
    pub offer: Id,
    pub channel: Id,
    pub ice: Ice,
    pub active: bool,
}
impl Signed<Answer> {
    pub fn check(&self, p: &Policy, peer: &Peer, offer: &Signed<Offer>, at: u64) -> Result<()> {
        offer.check(p, peer, at)?;
        self.body.ice.check()?;
        ensure!(
            self.body.channel != Id::ZERO
                && self.body.offer == offer.id(p.realm)?
                && self.body.id == offer.body.id,
            "wrong session"
        );
        self.verify(&peer.node.keys, "rtc-answer", p.realm)
    }
}
