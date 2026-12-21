//! Offline evidence for an isolated customer import. These records are
//! never valid control commands, storage tickets or HTTP response bodies.
use super::*;
use anyhow::Context;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestorePlan {
    pub trust: Id,
    pub owner: Id,
    pub drive: Id,
    pub device: Id,
    /// Random, stable, per-original-version reconciliation ID. Never a path.
    pub record: Id,
    /// Opaque identifier for the independently inventoried customer host.
    pub host: Id,
    pub size: u64,
    /// Domain-separated, record-specific commitment to the original checksum.
    pub original: Hash,
    pub issued: u64,
    pub expires: u64,
}

impl RestorePlan {
    pub fn commitment(realm: Id, record: Id, size: u64, source_sha384: Hash) -> Result<Hash> {
        Ok(Hash::digest(&canonical(
            "legacy-original",
            realm,
            &(record, size, source_sha384),
        )?))
    }
    pub fn version(&self, realm: Id) -> Result<Id> {
        // Neither a policy refresh nor a second device can turn a retry of
        // this same source record into a second customer purchase.
        Ok(Id::digest(&canonical(
            "legacy-version",
            realm,
            &(self.drive, self.record),
        )?))
    }
    pub fn review(&self, p: &Policy, t: u64) -> Result<Id> {
        p.check(t)?;
        ensure!(
            self.trust == p.anchor()?
                && self.size <= MAX_FILE
                && self.original != Hash::ZERO
                && [self.owner, self.drive, self.device, self.record, self.host]
                    .iter()
                    .all(|v| *v != Id::ZERO)
                && !p.revoked.contains(&self.device)
                && self.issued <= t
                && t < self.expires
                && self.expires <= self.issued.saturating_add(86_400)
                && self.expires <= p.expires,
            "invalid or expired legacy import"
        );
        Ok(Id::digest(&canonical("legacy-review", p.realm, self)?))
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RestorePermit {
    pub plan: RestorePlan,
    pub votes: [Vote; 2],
}
impl RestorePermit {
    pub fn check(&self, p: &Policy, t: u64) -> Result<Id> {
        let review = self.plan.review(p, t)?;
        ensure!(
            self.votes[0].witness != self.votes[1].witness,
            "duplicate source review"
        );
        for v in &self.votes {
            let w = p
                .witnesses
                .iter()
                .find(|w| w.keys.ed == v.witness)
                .context("unrecognized source reviewer")?;
            ensure!(w.keys.ed != self.plan.device, "self-approved recovery");
            w.keys
                .verify("legacy-review", p.realm, &review, &v.signature)?;
        }
        Ok(review)
    }
}

/// Local statement produced only after authenticated readback and a fresh
/// three-copy health check. No plaintext digest or filename is recorded.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reconciliation {
    pub review: Id,
    pub drive: Id,
    pub device: Id,
    pub version: Id,
    pub root: Hash,
    pub verified: u64,
    pub copies: u8,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RestoreReceipt {
    pub statement: Signed<Reconciliation>,
    pub drive: Drive,
    pub device: Certificate,
}
impl RestoreReceipt {
    pub fn check(&self, p: &Policy, permit: &RestorePermit, t: u64) -> Result<()> {
        let s = &self.statement.body;
        let plan = &permit.plan;
        let review = permit.check(p, t)?;
        self.drive.check(p.realm, &self.device)?;
        self.statement
            .verify(&self.device.body.keys, "legacy-reconciliation", p.realm)?;
        ensure!(
            self.drive.owner == plan.owner
                && self.device.body.drive == plan.drive
                && self.device.body.keys.ed == plan.device
                && s.verified >= plan.issued
                && s.verified < plan.expires
                && s.verified <= t + CLOCK_SKEW
                && s.review == review
                && s.drive == plan.drive
                && s.device == plan.device
                && s.version == plan.version(p.realm)?
                && s.root != Hash::ZERO
                && s.copies == 3,
            "wrong reconciliation evidence"
        );
        Ok(())
    }
}
