use super::*;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request<T> {
    pub signer: Id,
    pub nonce: Id,
    pub at: u64,
    pub command: T,
}
pub type Packet<T> = Signed<Request<T>>;
impl<T: Serialize> Packet<T> {
    pub fn request(key: &Identity, realm: Id, domain: &str, at: u64, command: T) -> Result<Self> {
        Self::issue(
            key,
            domain,
            realm,
            Request {
                signer: key.id(),
                nonce: Id::random(),
                at,
                command,
            },
        )
    }
    pub fn authenticate(&self, keys: &Keys, realm: Id, domain: &str, now: u64) -> Result<()> {
        ensure!(
            self.body.signer == keys.ed
                && self.body.at.abs_diff(now) <= CLOCK_SKEW
                && self.body.nonce != Id::ZERO,
            "invalid sender or timestamp"
        );
        self.verify(keys, domain, realm)
    }
}

/// Root authorization is separate from the platform session. The private
/// root and the epoch encryption keys never cross the control boundary.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub drive: Id,
    pub epoch: u32,
    pub keys: Keys,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<DeviceIssuer>,
}
/// One hop only. Reconstruct the issuer's original root-signed device
/// credential from this public proof, the drive ID and this same epoch.
/// The deadline restricts first enrollment, never historical verification.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceIssuer {
    pub keys: Keys,
    pub signature: Signature,
    pub request: Id,
    pub expires: u64,
}
pub const PAIR_LIFETIME: u64 = 900;
pub type Certificate = Signed<Device>;
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Drive {
    pub owner: Id,
    pub root: Keys,
}
impl Drive {
    pub fn id(&self, realm: Id) -> Result<Id> {
        Ok(Id::digest(&canonical("drive", realm, self)?))
    }
    pub fn check(&self, realm: Id, certificate: &Certificate) -> Result<()> {
        let d = &certificate.body;
        self.root.check()?;
        d.keys.check()?;
        ensure!(
            d.drive == self.id(realm)?
                && d.epoch > 0
                && d.epoch <= 1024
                && d.keys.independent(&self.root),
            "invalid device binding"
        );
        if let Some(i) = &d.issuer {
            ensure!(
                i.expires > 0
                    && i.request != Id::ZERO
                    && i.keys.independent(&self.root)
                    && i.keys.independent(&d.keys),
                "invalid device issuer"
            );
            self.root.verify(
                "device",
                realm,
                &Device {
                    drive: d.drive,
                    epoch: d.epoch,
                    keys: i.keys.clone(),
                    issuer: None,
                },
                &i.signature,
            )?;
            return certificate.verify(&i.keys, "paired-device", realm);
        }
        certificate.verify(&self.root, "device", realm)
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub version: Version,
    pub envelope: Block<540>,
    pub writer: Id,
}
pub type Manifest = Signed<Metadata>;

/// A replacement path is authenticated separately from the immutable content.
/// Its key belongs to the current epoch, even after a device rotation.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub version: Id,
    pub base: Id,
    pub previous: Id,
    pub number: u32,
    pub epoch: u32,
    pub writer: Id,
    pub envelope: Block<540>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub revision: Signed<Revision>,
    pub certificate: Certificate,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub base: Id,
    pub number: u32,
    pub epoch: u32,
    pub head: Id,
}
impl Checkpoint {
    pub fn accepts(&self, next: &Self, previous: Option<Id>) -> bool {
        self.base == next.base
            && (self == next
                || (next.number > self.number
                    && next.epoch >= self.epoch
                    && (next.number - self.number > 1 || previous == Some(self.head))))
    }
}
// A page must fit even if each entry and its latest revision have a paired signer.
pub const PAGE_SIZE: usize = 3;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub manifest: Manifest,
    pub certificate: Certificate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
}
impl Entry {
    pub fn checkpoint(&self, realm: Id) -> Result<Checkpoint> {
        let base = Id::digest(&canonical("seen", realm, &self.manifest.body)?);
        if let Some(edit) = &self.change {
            let r = &edit.revision.body;
            let head = Id::digest(&canonical("revision-id", realm, r)?);
            Ok(Checkpoint {
                base,
                number: r.number,
                epoch: r.epoch,
                head,
            })
        } else {
            Ok(Checkpoint {
                base,
                number: 0,
                epoch: self.manifest.body.version.epoch,
                head: base,
            })
        }
    }
    pub fn apply(&mut self, realm: Id, drive: &Drive, change: Change) -> Result<()> {
        let old = self.checkpoint(realm)?;
        let r = &change.revision.body;
        ensure!(
            old.head == r.previous
                && old.number.checked_add(1) == Some(r.number)
                && r.epoch >= old.epoch,
            "stale revision"
        );
        let mut updated = self.clone();
        updated.change = Some(change);
        updated.check(realm, drive)?;
        *self = updated;
        Ok(())
    }
    pub fn check(&self, realm: Id, drive: &Drive) -> Result<()> {
        drive.check(realm, &self.certificate)?;
        let cert = &self.certificate.body;
        let m = &self.manifest.body;
        m.version.validate()?;
        ensure!(
            m.version.epoch == cert.epoch
                && m.version.drive == cert.drive
                && m.writer == cert.keys.ed,
            "wrong device or drive"
        );
        self.manifest.verify(&cert.keys, "manifest", realm)?;
        if let Some(edit) = &self.change {
            drive.check(realm, &edit.certificate)?;
            let signer = &edit.certificate.body;
            let r = &edit.revision.body;
            ensure!(
                r.version == m.version.id
                    && r.epoch >= m.version.epoch
                    && r.epoch == signer.epoch
                    && r.writer == signer.keys.ed
                    && r.base == self.checkpoint(realm)?.base
                    && r.number > 0
                    && r.previous != Id::ZERO
                    && (r.number == 1) == (r.previous == r.base),
                "wrong edit binding"
            );
            edit.revision.verify(&signer.keys, "revision", realm)?;
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub drive: Id,
    pub epoch: u32,
    pub version: Id,
    pub root: Hash,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Upload,
    Download,
    Replicate,
    Repair,
    Audit { job: Id, challenge: Id },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub nonce: Id,
    pub subject: Keys,
    pub target: Id,
    /// A single designated, independently qualified relay. Both hops use the
    /// same scope and consume the same per-index grant at separate participants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<Id>,
    pub version: Version,
    pub op: Operation,
    pub first: u64,
    pub end: u64,
    pub max_bytes: u64,
    pub issued: u64,
    pub expires: u64,
}
pub type Ticket = Signed<Grant>;
impl Ticket {
    pub fn check(&self, policy: &Policy, node: &Node, at: u64) -> Result<()> {
        let g = &self.body;
        policy.check_candidate(node, at)?;
        g.version.validate()?;
        g.subject.check()?;
        let me = node.fingerprint(policy.realm)?;
        let destination = node.storage && g.target == me;
        let forwarding = node.relay && g.relay == Some(me);
        ensure!(
            g.target != Id::ZERO
                && (destination || forwarding)
                && g.relay.is_none_or(|id| id != Id::ZERO
                    && id != g.target
                    && matches!(g.op, Operation::Upload | Operation::Download))
                && g.subject.independent(&node.keys)
                && g.subject.independent(&policy.authority)
                && !policy.revoked.contains(&g.subject.ed)
                && g.nonce != Id::ZERO,
            "wrong grant audience"
        );
        ensure!(
            g.issued <= at + CLOCK_SKEW
                && g.expires > at
                && g.expires > g.issued
                && g.expires - g.issued <= GRANT_TTL
                && g.expires <= policy.expires,
            "stale grant"
        );
        ensure!(
            g.max_bytes == g.version.bytes(g.first, g.end)? && g.end - g.first <= GROUP,
            "invalid grant interval"
        );
        if matches!(g.op, Operation::Audit { .. }) {
            ensure!(g.end == g.first + 1, "invalid audit");
        }
        self.verify(&policy.authority, "capability", policy.realm)
    }
    pub fn id(&self, realm: Id) -> Result<Id> {
        Ok(Id::digest(&canonical("ticket-id", realm, self)?))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub peer: Peer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<Peer>,
    pub ticket: Ticket,
}
impl Route {
    pub fn recipient(&self) -> &Peer {
        self.relay.as_ref().unwrap_or(&self.peer)
    }
    pub fn check(
        &self,
        p: &Policy,
        who: &Keys,
        v: &Version,
        op: &Operation,
        at: u64,
    ) -> Result<()> {
        p.verify(&self.peer, at)?;
        self.ticket.check(p, &self.peer.node, at)?;
        let g = &self.ticket.body;
        ensure!(
            self.peer.node.storage && g.target == self.peer.assessment.descriptor,
            "wrong storage destination"
        );
        if let Some(hop) = &self.relay {
            p.verify(hop, at)?;
            ensure!(
                hop.node.relay
                    && hop.independent(&self.peer)
                    && g.relay == Some(hop.assessment.descriptor)
                    && g.expires <= hop.assessment.expires
                    && g.subject.independent(&hop.node.keys),
                "invalid relay"
            );
        } else {
            ensure!(g.relay.is_none(), "missing relay");
        }
        ensure!(
            g.subject == *who
                && g.version == *v
                && g.op == *op
                && g.expires <= self.peer.assessment.expires,
            "wrong assignment"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    pub ticket: Id,
    pub channel: Id,
    pub index: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Work {
    Seal,
    /// Consent is valid only for a superseded node. This is deliberately
    /// distinct from retirement of the whole file.
    ReleaseExtra {
        consent: Box<Signed<Surplus>>,
        drive: Drive,
    },
    Pull {
        source: Id,
        first: u64,
        end: u64,
        repair: bool,
    },
    Inspect {
        target: Id,
        index: u64,
    },
    Pin,
    Release,
    Retire {
        authorization: Box<Signed<Retirement>>,
        drive: Drive,
    },
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub id: Id,
    pub fence: u32,
    pub challenge: Id,
    pub actor: Id,
    pub version: Version,
    pub work: Work,
    pub issued: u64,
    pub expires: u64,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub order: Signed<Order>,
    pub route: Option<Route>,
}
impl Assignment {
    pub fn check(&self, p: &Policy, node: &Node, at: u64) -> Result<()> {
        p.check_candidate(node, at)?;
        let o = &self.order.body;
        o.version.validate()?;
        ensure!(
            o.actor == node.fingerprint(p.realm)?
                && o.expires > at
                && o.issued <= at + CLOCK_SKEW
                && o.expires > o.issued
                && o.expires - o.issued <= GRANT_TTL
                && o.expires <= p.expires
                && o.fence > 0
                && o.challenge != Id::ZERO,
            "wrong order"
        );
        self.order.verify(&p.authority, "order", p.realm)?;
        let expected = match &o.work {
            Work::Inspect { target, index } => {
                ensure!(node.auditor && *index < o.version.count(), "wrong auditor");
                Some((
                    *target,
                    *index,
                    *index + 1,
                    Operation::Audit {
                        job: o.id,
                        challenge: o.challenge,
                    },
                ))
            }
            Work::Pull {
                source,
                first,
                end,
                repair,
            } => {
                ensure!(node.storage, "not a storage node");
                Some((
                    *source,
                    *first,
                    *end,
                    if *repair {
                        Operation::Repair
                    } else {
                        Operation::Replicate
                    },
                ))
            }
            Work::ReleaseExtra { consent, drive } => {
                let b = &consent.body;
                ensure!(
                    node.storage && b.node == node.keys.ed && o.expires <= b.expires,
                    "wrong release holder"
                );
                consent.check_release(p.realm, drive, &o.version, at)?;
                None
            }
            Work::Retire {
                authorization,
                drive,
            } => {
                let r = &authorization.body;
                ensure!(
                    node.storage
                        && r.version == o.version.id
                        && r.root == o.version.root
                        && r.drive == o.version.drive
                        && drive.id(p.realm)? == r.drive
                        && r.epoch >= o.version.epoch,
                    "wrong tombstone"
                );
                authorization.verify(&drive.root, "retire", p.realm)?;
                None
            }
            _ => {
                ensure!(node.storage, "wrong role");
                None
            }
        };
        match (expected, &self.route) {
            (Some((target, first, end, op)), Some(r)) => {
                r.check(p, &node.keys, &o.version, &op, at)?;
                ensure!(
                    r.peer.id() == target
                        && r.ticket.body.first == first
                        && r.ticket.body.end == end
                        && r.ticket.body.expires <= o.expires,
                    "wrong work scope"
                );
            }
            (None, None) => (),
            _ => anyhow::bail!("wrong work route"),
        }
        Ok(())
    }
}

/// The auditor observes the bytes and verifies their path locally. Only
/// the storage node's signed challenge digest travels back with the verdict.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub job: Id,
    pub challenge: Id,
    pub version: Id,
    pub auditor: Id,
    pub index: u64,
    pub digest: Hash,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub job: Id,
    pub fence: u32,
    pub challenge: Id,
    pub order_hash: Id,
    pub success: bool,
    pub bytes: u64,
    pub elapsed_ms: u32,
    pub observation: Option<Signed<Observation>>,
}
impl Report {
    pub fn for_order(o: &Signed<Order>, realm: Id) -> Result<Self> {
        Ok(Self {
            job: o.body.id,
            fence: o.body.fence,
            challenge: o.body.challenge,
            order_hash: Id::digest(&canonical("order-id", realm, o)?),
            success: false,
            bytes: 0,
            elapsed_ms: 0,
            observation: None,
        })
    }
    pub fn check(
        &self,
        order: &Signed<Order>,
        realm: Id,
        actor: Id,
        target: Option<&Keys>,
    ) -> Result<()> {
        let o = &order.body;
        ensure!(
            self.job == o.id
                && self.fence == o.fence
                && self.challenge == o.challenge
                && self.order_hash == Self::for_order(order, realm)?.order_hash
                && self.elapsed_ms <= GRANT_TTL as u32 * 1000,
            "stale receipt"
        );
        if !self.success {
            ensure!(
                self.bytes == 0 && self.observation.is_none(),
                "invalid failure"
            );
            return Ok(());
        }
        let v = &o.version;
        let expected = match (&o.work, &self.observation) {
            (Work::Inspect { target: id, index }, Some(proof)) => {
                let k = target.ok_or_else(|| anyhow::anyhow!("unknown audit subject"))?;
                let b = &proof.body;
                ensure!(
                    *id == k.ed
                        && b.job == o.id
                        && b.challenge == o.challenge
                        && b.version == v.id
                        && b.auditor == actor
                        && b.index == *index
                        && b.digest != Hash::ZERO,
                    "wrong observation"
                );
                proof.verify(k, "observation", realm)?;
                v.length(*index)?
            }
            (Work::Pull { first, end, .. }, None) => v.bytes(*first, *end)?,
            (Work::Seal | Work::Pin, None) => v.reserved(),
            (Work::Release | Work::Retire { .. } | Work::ReleaseExtra { .. }, None) => 0,
            _ => anyhow::bail!("invalid evidence"),
        };
        ensure!(expected == self.bytes, "wrong receipt size");
        Ok(())
    }
}

/// Signed diagnostic counters. They are never a proof of capacity or a
/// source of financial credit.
#[derive(Serialize, Deserialize, Clone, Copy, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct DiskHealth {
    pub scrubbed: u64,
    pub corrupt: u64,
    pub pinned: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
pub enum TransferFault {
    Unreachable,
    Integrity,
}

/// Successful chunks relative to one 64-chunk capability. No node-supplied
/// byte counts, payload digests or variable-width customer data.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub ticket: Id,
    pub mask: Fixed<8>,
}
impl Delivery {
    pub fn new(ticket: Id, bits: u64) -> Self {
        Self {
            ticket,
            mask: Fixed(bits.to_be_bytes()),
        }
    }
    pub fn bits(&self) -> u64 {
        u64::from_be_bytes(self.mask.0)
    }
    pub fn validate(&self, width: u64) -> Result<()> {
        ensure!(
            self.ticket != Id::ZERO
                && self.bits() != 0
                && (1..=64).contains(&width)
                && (width == 64 || self.bits() >> width == 0),
            "invalid receipt scope"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum NodeCall {
    Delivery {
        reports: Vec<Delivery>,
    },
    Disconnect {
        id: Id,
    },
    Signals {
        generation: u32,
    },
    Answer {
        answer: Signed<Answer>,
    },
    Statement,
    Register {
        node: Node,
    },
    Qualify {
        peer: Box<Peer>,
    },
    Heartbeat {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        health: Option<DiskHealth>,
        generation: u32,
        free: u64,
        drain: bool,
    },
    Poll {
        generation: u32,
    },
    Receipt {
        report: Report,
    },
}
impl NodeCall {
    pub fn endpoint(&self) -> &'static str {
        match self {
            Self::Delivery { .. } => "delivery",
            Self::Disconnect { .. } => "signals/closed",
            Self::Signals { .. } => "signals",
            Self::Answer { .. } => "signals/answer",
            Self::Statement => "statement",
            Self::Register { .. } => "register",
            Self::Qualify { .. } => "qualify",
            Self::Heartbeat { .. } => "heartbeat",
            Self::Poll { .. } => "poll",
            Self::Receipt { .. } => "receipt",
        }
    }
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum CustomerCall {
    Issue {
        ticket: Id,
        kind: TransferFault,
    },
    Delivery {
        reports: Vec<Delivery>,
    },
    Offer {
        offer: Box<Signed<Offer>>,
    },
    Answer {
        id: Id,
    },
    Recover {
        drive: Drive,
    },
    Enroll {
        drive: Drive,
        certificate: Certificate,
    },
    Rotate {
        drive: Drive,
        certificate: Certificate,
    },
    Devices,
    Entries {
        after: Option<Id>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known: Option<Id>,
    },
    Reserve {
        manifest: Manifest,
    },
    Write {
        version: Id,
        first: u64,
        end: u64,
    },
    Commit {
        version: Id,
    },
    Abort {
        version: Id,
    },
    Renew {
        version: Id,
        until: u64,
    },
    Status {
        version: Id,
    },
    /// An advisory idle reply can never advance the client's durable state.
    Watch(Status),
    Relay {
        version: Id,
        first: u64,
        end: u64,
        upload: bool,
        browser: bool,
    },
    Read {
        version: Id,
        first: u64,
        end: u64,
    },
    Manifest {
        version: Id,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known: Option<Id>,
    },
    Rename {
        revision: Signed<Revision>,
    },
    Surplus {
        version: Id,
    },
    ReleaseExtra {
        consent: Box<Signed<Surplus>>,
    },
    Delete {
        authorization: Signed<Retirement>,
    },
    Usage,
}
impl CustomerCall {
    pub fn endpoint(&self) -> String {
        match self {
            Self::Offer { .. } => "signals".into(),
            Self::Answer { id } => format!("signals/{id}"),
            Self::Recover { .. } => "devices/epoch".into(),
            Self::Enroll { .. } => "drives".into(),
            Self::Rotate { .. } => "devices/rotate".into(),
            Self::Devices => "devices".into(),
            Self::Entries { .. } => "entries".into(),
            Self::Reserve { .. } => "uploads".into(),
            Self::Write { version, .. } => format!("uploads/{version}/assignments"),
            Self::Commit { version } => format!("uploads/{version}/commit"),
            Self::Abort { version } => format!("uploads/{version}/abort"),
            Self::Renew { version, .. } => format!("uploads/{version}/renew"),
            Self::Status { version } => format!("uploads/{version}"),
            Self::Watch(s) => format!("uploads/{}/watch", s.version),
            Self::Relay { .. } => "relays".into(),
            Self::Read { version, .. } => format!("files/{version}/peers"),
            Self::Manifest { version, .. } => format!("files/{version}/manifest"),
            Self::Rename { revision } => format!("files/{}/metadata", revision.body.version),
            Self::Surplus { version } => format!("files/{version}/surplus"),
            Self::ReleaseExtra { consent } => {
                format!("files/{}/release-extra", consent.body.version)
            }
            Self::Delete { authorization } => {
                format!("files/{}/retire", authorization.body.version)
            }
            Self::Usage => "usage".into(),
            Self::Delivery { .. } => "delivery".into(),
            Self::Issue { .. } => "issues".into(),
        }
    }
    pub fn mutation(&self) -> bool {
        !matches!(
            self,
            Self::Answer { .. }
                | Self::Recover { .. }
                | Self::Devices
                | Self::Entries { .. }
                | Self::Status { .. }
                | Self::Watch(_)
                | Self::Surplus { .. }
                | Self::Read { .. }
                | Self::Manifest { .. }
                | Self::Usage
        )
    }
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub quota: u64,
    pub reserved: u64,
    pub published: u64,
    pub files: u64,
    pub degraded: u64,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Phase {
    Reserved,
    Replicating,
    Auditing,
    Pinning,
    Published,
    Cancelled,
    Retired,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub version: Id,
    pub phase: Phase,
    pub copies: u8,
    pub expires: u64,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Reply {
    Offer(Box<Signed<Offer>>),
    Answer(Box<Signed<Answer>>),
    Statement(Statement),
    Epoch(u32),
    Accepted,
    Candidate,
    Qualified,
    Admitted(Box<Peer>),
    Binding(Binding),
    Assignment(Box<Assignment>),
    Idle,
    Status(Status),
    Routes(Vec<Route>),
    DeviceList(Vec<Certificate>),
    Entries(Vec<Entry>),
    /// A fresh, authenticated assertion that this exact ordered encrypted
    /// page is still visible to the calling device.
    Unchanged(Id),
    Surplus(Vec<Id>),
    Usage(Usage),
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub nonce: Id,
    pub at: u64,
    pub result: Reply,
}
pub fn entries_digest(realm: Id, entries: &[Entry]) -> Result<Id> {
    Ok(Id::digest(&canonical("entries-snapshot", realm, &entries)?))
}
impl Signed<Response> {
    pub fn open(self, p: &Policy, nonce: Id, at: u64) -> Result<Reply> {
        p.check_time(at)?;
        self.verify(&p.authority, "response", p.realm)?;
        ensure!(
            self.body.nonce == nonce && self.body.at.abs_diff(at) <= CLOCK_SKEW,
            "stale response"
        );
        Ok(self.body.result)
    }
}

/// Integer shadow measurements only. No rate, balance or payout authority.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub held: u64,
    pub draining: bool,
    pub retentions: u64,
    pub verified_jobs: u64,
    pub verified_kib: u64,
    pub verified_mib_hours: u64,
    pub delivered_kib: u64,
    pub relayed_kib: u64,
}

pub const RELEASE_TTL: u64 = 600;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Surplus {
    pub drive: Id,
    pub epoch: u32,
    pub version: Id,
    pub root: Hash,
    pub node: Id,
    pub retained: [Id; 3],
    pub issued: u64,
    pub expires: u64,
}
impl Signed<Surplus> {
    pub fn check_release(&self, realm: Id, drive: &Drive, v: &Version, at: u64) -> Result<()> {
        let b = &self.body;
        ensure!(
            b.drive == drive.id(realm)?
                && b.drive == v.drive
                && b.root == v.root
                && b.version == v.id
                && b.node != Id::ZERO
                && !b.retained.contains(&b.node)
                && !b.retained.contains(&Id::ZERO)
                && b.retained[0] < b.retained[1]
                && b.retained[1] < b.retained[2]
                && b.epoch >= v.epoch
                && b.epoch <= 1024
                && b.issued <= at + CLOCK_SKEW
                && b.expires > at
                && b.expires > b.issued
                && b.expires - b.issued <= RELEASE_TTL,
            "invalid release of superseded copy"
        );
        self.verify(&drive.root, "release-extra", realm)
    }
}
