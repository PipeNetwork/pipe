//! A signed self-registration never confers placement authority. Clients and
//! nodes independently check the same pinned policy before dialing a peer.
use super::*;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

pub const MAX_POLICY_AGE: u64 = 86400;
pub const MAX_ATTESTATION_AGE: u64 = 86400;
pub const MAX_CAPACITY: u64 = (1u64 << 52) - 1;
pub const MIN_CAPACITY: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Loopback,
    Public,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub keys: Keys,
    pub operator: Id,
    pub network: Id,
}

/// An out-of-band verified allocation. Denials always take precedence.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub range: IpNet,
    pub provider: Id,
    pub asn: u32,
}

/// The two exclusion feeds and either the public routing table or the
/// legacy operator file. Routing attribution cannot prove physical custody.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub observed: u64,
    pub goog: Hash,
    pub cloud: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operators: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<Hash>,
    pub control_origins: Vec<Id>,
    pub votes: Vec<Vote>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub realm: Id,
    pub network: Network,
    pub authority: Keys,
    pub witnesses: Vec<Witness>,
    pub issued: u64,
    pub expires: u64,
    pub allocations: Vec<Allocation>,
    pub denied: Vec<IpNet>,
    pub revoked: Vec<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<Inventory>,
    pub min_mbps: u32,
    pub min_uptime_ppm: u32,
}

/// Packet path for already authorized listeners. Compile the exact union of
/// excluded networks once, including nested and adjacent IPv4/IPv6 entries.
/// Outbound peer authorization still requires full, signed classification.
pub struct EndpointFilter {
    network: Network,
    denied: Vec<IpNet>,
}
fn acceptable(addr: SocketAddr, network: Network, excluded: impl FnOnce(IpAddr) -> bool) -> bool {
    if addr.port() < 1024 && addr.port() != 443 {
        return false;
    }
    if matches!(addr,SocketAddr::V6(v) if v.scope_id()!=0||v.flowinfo()!=0) {
        return false;
    }
    let ip = addr.ip();
    match network {
        Network::Loopback => ip.is_loopback(),
        Network::Public => routable(ip) && !excluded(ip),
    }
}
impl EndpointFilter {
    pub fn allows(&self, addr: SocketAddr) -> bool {
        acceptable(addr, self.network, |ip| {
            let n = self.denied.partition_point(|p| p.network() <= ip);
            n > 0 && self.denied[n - 1].contains(&ip)
        })
    }
}
impl Policy {
    /// The pinned public authority signs exclusions and address-bound
    /// admissions. An older pin includes its reviewers and cannot opt in.
    pub fn open_enrollment(&self) -> bool {
        self.network == Network::Public && self.witnesses.is_empty()
    }
    pub fn endpoint_filter(&self) -> EndpointFilter {
        let mut denied = IpNet::aggregate(&self.denied);
        denied.sort_unstable_by_key(|p| p.network());
        EndpointFilter {
            network: self.network,
            denied,
        }
    }
    /// Stable bootstrap pin. Daily network snapshots can change without
    /// changing the authority, control origins, independent reviewers or minima.
    pub fn anchor(&self) -> Result<Id> {
        Ok(Id::digest(&canonical(
            "trust",
            self.realm,
            &(
                self.network,
                &self.authority,
                &self.witnesses,
                self.min_mbps,
                self.min_uptime_ppm,
                self.inventory.as_ref().map(|v| &v.control_origins),
            ),
        )?))
    }
    /// Exact signed snapshot, also pinned in the coordinator's database.
    pub fn snapshot(&self) -> Result<Id> {
        Ok(Id::digest(&canonical("policy", self.realm, self)?))
    }
    pub fn review_id(&self) -> Result<Id> {
        let mut snapshot = self.clone();
        snapshot
            .inventory
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing inventory"))?
            .votes
            .clear();
        Ok(Id::digest(&canonical("inventory", self.realm, &snapshot)?))
    }
    pub fn control_origin(&self, origin: &str) -> bool {
        self.network == Network::Loopback
            || self.inventory.as_ref().is_some_and(|i| {
                i.control_origins
                    .contains(&Id::digest(origin.trim_end_matches('/').as_bytes()))
            })
    }
    pub fn check(&self, now: u64) -> Result<()> {
        self.check_draft(now)?;
        if self.network == Network::Public {
            let inventory = self
                .inventory
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing inventory"))?;
            let digest = self.review_id()?;
            if self.open_enrollment() {
                ensure!(
                    inventory.votes.len() == 1 && inventory.votes[0].witness == self.authority.ed,
                    "wrong network signer"
                );
                return self.authority.verify(
                    "network-policy",
                    self.realm,
                    &digest,
                    &inventory.votes[0].signature,
                );
            }
            ensure!(
                inventory.votes.len() == 2
                    && inventory.votes[0].witness != inventory.votes[1].witness,
                "two independent inventory reviews required"
            );
            for vote in &inventory.votes {
                self.verify_review(&digest, vote)?;
            }
        }
        Ok(())
    }
    pub fn verify_review(&self, digest: &Id, vote: &Vote) -> Result<()> {
        let w = self
            .witnesses
            .iter()
            .find(|w| w.keys.ed == vote.witness)
            .ok_or_else(|| anyhow::anyhow!("unknown infrastructure reviewer"))?;
        w.keys
            .verify("network-review", self.realm, digest, &vote.signature)
    }
    /// Used by offline reviewers only. Does not authorize a connection.
    pub fn check_draft(&self, now: u64) -> Result<()> {
        ensure!(
            self.realm != Id::ZERO
                && self.issued <= now
                && now < self.expires
                && self.expires - self.issued <= MAX_POLICY_AGE,
            "missing or stale network policy"
        );
        ensure!(
            if self.open_enrollment() {
                self.min_mbps == 0 && self.min_uptime_ppm == 0
            } else {
                (2..=16).contains(&self.witnesses.len())
                    && self.min_mbps > 0
                    && (900_000..=1_000_000).contains(&self.min_uptime_ppm)
            },
            "invalid qualification policy"
        );
        self.authority.check()?;
        for (i, w) in self.witnesses.iter().enumerate() {
            w.keys.check()?;
            ensure!(
                w.operator != Id::ZERO
                    && w.network != Id::ZERO
                    && self.authority.independent(&w.keys)
                    && !self.revoked.contains(&w.keys.ed)
                    && self.witnesses[..i]
                        .iter()
                        .all(|other| other.keys.independent(&w.keys)
                            && other.operator != w.operator
                            && other.network != w.network),
                "non-independent witness"
            );
        }
        ensure!(
            !self.revoked.contains(&self.authority.ed),
            "revoked authority"
        );
        ensure!(
            self.denied.len() <= 16384
                && self.revoked.len() <= 16384
                && self.allocations.len() <= 8192,
            "network policy exceeds limit"
        );
        if self.network == Network::Loopback {
            ensure!(
                self.inventory.is_none(),
                "loopback cannot contain a public inventory"
            );
        }
        if self.network == Network::Public {
            let i = self
                .inventory
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("signed inventory required"))?;
            let source = match (self.open_enrollment(), i.operators, i.routing) {
                (true, None, Some(routing)) => routing,
                (false, Some(operators), None) => operators,
                _ => anyhow::bail!("mismatched infrastructure source"),
            };
            ensure!(
                i.observed > 0
                    && i.observed <= self.issued
                    && self.expires - i.observed <= MAX_POLICY_AGE
                    && i.goog != Hash::ZERO
                    && i.cloud != Hash::ZERO
                    && source != Hash::ZERO
                    && i.goog != i.cloud
                    && source != i.cloud
                    && source != i.goog
                    && (1..=4).contains(&i.control_origins.len())
                    && i.control_origins
                        .iter()
                        .enumerate()
                        .all(|(n, id)| *id != Id::ZERO && !i.control_origins[..n].contains(id)),
                "incomplete or stale provider review"
            );
            ensure!(
                self.denied.iter().all(|p| p.network() == p.addr()),
                "noncanonical exclusion"
            );
            ensure!(
                self.allocations.is_empty() == self.open_enrollment()
                    && self.denied.iter().any(|n| n.addr().is_ipv4())
                    && self.denied.iter().any(|n| n.addr().is_ipv6()),
                "missing provider inventory"
            );
            // Sorting by family, network and prefix makes overlapping
            // positive allocations unambiguous and cheap to reject.
            let mut prefixes = self.allocations.iter().map(|a| a.range).collect::<Vec<_>>();
            prefixes.sort_by_key(|p| (p.addr(), p.prefix_len()));
            ensure!(
                prefixes.windows(2).all(|p| !p[0].contains(&p[1].addr())),
                "overlapping allocations"
            );
            for a in &self.allocations {
                ensure!(
                    a.provider != Id::ZERO
                        && permitted_asn(a.asn)
                        && a.range.prefix_len() >= if a.range.addr().is_ipv4() { 16 } else { 32 }
                        && a.range.network() == a.range.addr()
                        && routable(a.range.addr())
                        && routable(a.range.broadcast())
                        && !self
                            .denied
                            .iter()
                            .any(|d| d.contains(&a.range.addr()) || a.range.contains(&d.addr())),
                    "invalid approved allocation"
                );
            }
        }
        Ok(())
    }
    pub fn check_time(&self, now: u64) -> Result<()> {
        ensure!(self.issued <= now && now < self.expires, "stale policy");
        Ok(())
    }
    pub fn check_endpoint(&self, addr: SocketAddr) -> Result<()> {
        ensure!(
            acceptable(addr, self.network, |ip| self
                .denied
                .iter()
                .any(|p| p.contains(&ip))),
            "excluded endpoint"
        );
        Ok(())
    }
    pub fn check_candidate(&self, node: &Node, at: u64) -> Result<()> {
        self.check_time(at)?;
        self.check_endpoint(node.address)?;
        if node.webrtc {
            self.check_endpoint(node.rtc_address()?)?;
        }
        node.keys.check()?;
        ensure!(
            node.generation > 0
                && node.tls != Id::ZERO
                && (MIN_CAPACITY..=MAX_CAPACITY).contains(&node.capacity)
                && (node.storage || node.auditor || node.relay)
                && (!node.webrtc || node.storage || node.relay)
                && (!node.rtc_tcp || (node.webrtc && node.relay))
                && (!node.relay || (!node.storage && !node.auditor)),
            "invalid descriptor"
        );
        ensure!(
            self.authority.independent(&node.keys)
                && !self.revoked.contains(&node.keys.ed)
                && self
                    .witnesses
                    .iter()
                    .all(|w| w.keys.independent(&node.keys)),
            "reserved identity"
        );
        Ok(())
    }
    pub fn verify_location(&self, node: &Node, assessment: &Assessment, now: u64) -> Result<()> {
        self.check_candidate(node, now)?;
        let a = assessment;
        ensure!(
            a.descriptor == node.fingerprint(self.realm)?
                && a.issued <= now
                && a.expires > now
                && a.expires - a.issued <= MAX_ATTESTATION_AGE,
            "stale or unrelated evidence"
        );
        ensure!(
            a.operator != Id::ZERO
                && a.network != Id::ZERO
                && a.provider != Id::ZERO
                && a.region != Id::ZERO
                && a.risk_group != Id::ZERO
                && a.evidence != Hash::ZERO
                && ![a.operator, a.network, a.provider, a.risk_group, node.tls]
                    .iter()
                    .any(|id| self.revoked.contains(id)),
            "unclassified participant"
        );
        if self.open_enrollment() {
            // No claims of benchmark results or independent testing.
            // Capacity is a ceiling. Actual files still require signed pins.
            ensure!(
                a.non_gcp
                    && permitted_asn(a.asn)
                    && !a.restart
                    && !a.scrub
                    && a.proven_bytes == 0
                    && a.upload_mbps == 0
                    && a.download_mbps == 0
                    && a.uptime_ppm == 0,
                "invalid address admission"
            );
            return Ok(());
        }
        ensure!(
            a.non_gcp
                && a.restart
                && a.scrub
                && a.upload_mbps >= self.min_mbps
                && a.download_mbps >= self.min_mbps
                && (self.min_uptime_ppm..=1_000_000).contains(&a.uptime_ppm)
                && (node.capacity..=MAX_CAPACITY).contains(&a.proven_bytes),
            "insufficient qualification"
        );
        if self.network == Network::Public {
            let mut allocations = self
                .allocations
                .iter()
                .filter(|v| v.range.contains(&node.address.ip()));
            let allocation = allocations
                .next()
                .ok_or_else(|| anyhow::anyhow!("unknown provider"))?;
            ensure!(
                allocations.next().is_none()
                    && allocation.asn == a.asn
                    && permitted_asn(a.asn)
                    && allocation.provider == a.provider,
                "conflicting infrastructure evidence"
            );
        }
        Ok(())
    }
    pub fn verify(&self, peer: &Peer, at: u64) -> Result<()> {
        let a = &peer.assessment;
        self.verify_location(&peer.node, a, at)?;
        if self.open_enrollment() {
            ensure!(
                peer.votes.len() == 1 && peer.votes[0].witness == self.authority.ed,
                "untrusted admission"
            );
            return self.authority.verify(
                "network-admission",
                self.realm,
                a,
                &peer.votes[0].signature,
            );
        }
        ensure!(
            peer.votes.len() == 2 && peer.votes[0].witness != peer.votes[1].witness,
            "duplicate witness"
        );
        for vote in &peer.votes {
            let w = self
                .witnesses
                .iter()
                .find(|w| w.keys.ed == vote.witness)
                .ok_or_else(|| anyhow::anyhow!("unknown witness"))?;
            ensure!(
                w.network != a.network && w.operator != a.operator,
                "self assessment"
            );
            w.keys
                .verify("qualification", self.realm, a, &vote.signature)?;
        }
        Ok(())
    }
}

pub fn permitted_asn(asn: u32) -> bool {
    !matches!(asn,0|15169|36040|396982|19527|16550|65535|23456|64496..=65534|65536..=65551|4200000000..=u32::MAX)
}

// Conservative subset of globally allocated unicast space. Mapped IPv4,
// translation, documentation, CGNAT, private and scoped addresses fail closed.
pub fn routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 31, 196)
                    | (192, 52, 193)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (192, 175, 48)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            (s[0] & 0xe000) == 0x2000
                && !matches!(
                    (s[0], s[1], s[2]),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub keys: Keys,
    pub tls: Id,
    pub address: SocketAddr,
    pub generation: u32,
    pub capacity: u64,
    pub storage: bool,
    pub auditor: bool,
    pub relay: bool,
    pub webrtc: bool,
    /// Dedicated passive ICE-TCP relay. Silence preserves the UDP format.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rtc_tcp: bool,
}
impl Node {
    pub fn fingerprint(&self, realm: Id) -> Result<Id> {
        Ok(Id::digest(&canonical("descriptor", realm, self)?))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub descriptor: Id,
    pub operator: Id,
    pub network: Id,
    pub asn: u32,
    pub provider: Id,
    pub region: Id,
    pub risk_group: Id,
    pub proven_bytes: u64,
    pub non_gcp: bool,
    pub restart: bool,
    pub scrub: bool,
    pub upload_mbps: u32,
    pub download_mbps: u32,
    pub uptime_ppm: u32,
    pub evidence: Hash,
    pub issued: u64,
    pub expires: u64,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub witness: Id,
    pub signature: Signature,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub node: Node,
    pub assessment: Assessment,
    pub votes: Vec<Vote>,
}
impl Peer {
    pub fn id(&self) -> Id {
        self.node.keys.ed
    }
    pub fn independent(&self, other: &Self) -> bool {
        let (a, b) = (&self.assessment, &other.assessment);
        let ip = self.node.address.ip();
        let different_subnet = if ip.is_loopback() && other.node.address.ip().is_loopback() {
            self.node.address != other.node.address
        } else {
            !IpNet::new(ip, if ip.is_ipv4() { 24 } else { 48 })
                .expect("valid prefix")
                .contains(&other.node.address.ip())
        };
        different_subnet
            && self.node.keys.independent(&other.node.keys)
            && self.node.tls != other.node.tls
            && a.operator != b.operator
            && a.network != b.network
            && a.risk_group != b.risk_group
            && a.asn != b.asn
    }
}

pub fn diverse(peers: &[&Peer]) -> bool {
    peers.len() == 3
        && peers
            .iter()
            .enumerate()
            .all(|(i, p)| p.node.storage && peers[..i].iter().all(|o| p.independent(o)))
        && peers[1..]
            .iter()
            .any(|p| p.assessment.region != peers[0].assessment.region)
}
