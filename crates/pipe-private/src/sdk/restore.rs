//! Customer-operated, source-verified import from isolated local media.
//! No bucket, credential, remote locator, or server-side retrieval path.
use super::*;
use sha2::{Digest, Sha384};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

pub struct Import {
    pub permit: RestorePermit,
    pub confirm: Id,
    pub source: PathBuf,
    pub destination: String,
    pub journal_dir: PathBuf,
}

/// Stream authenticated cleartext into a checksum without producing a second
/// cleartext file. Only the matching salted commitment is compared locally.
#[derive(Default)]
struct Readback {
    hash: Sha384,
    bytes: u64,
}
impl AsyncWrite for Readback {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.hash.update(bytes);
        self.bytes += bytes.len() as u64;
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Client {
    /// Construct a review request from verified local media. The original
    /// checksum and the source and destination paths stay on this device.
    pub async fn plan_import(
        &self,
        source: PathBuf,
        record: Id,
        host: Id,
        tx: Transfer,
    ) -> Result<RestorePlan> {
        let p = self.control.policy();
        p.check(now())?;
        let (size, hash) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut file = crate::local::read_file(&source, false)?;
            let size = file.metadata()?.len();
            ensure!(size <= MAX_FILE, "source exceeds the file limit");
            let mut hash = Sha384::new();
            let mut buf = Zeroizing::new(vec![0u8; 1024 * 1024]);
            let mut remaining = size;
            while remaining > 0 {
                tx.check()?;
                let n = remaining.min(buf.len() as u64) as usize;
                file.read_exact(&mut buf[..n])?;
                hash.update(&buf[..n]);
                remaining -= n as u64;
            }
            ensure!(file.read(&mut [0u8])? == 0, "source changed during review");
            Ok((size, Hash::from_slice(&hash.finalize())?))
        })
        .await??;
        let issued = now();
        let plan = RestorePlan {
            trust: p.anchor()?,
            owner: self.credentials.drive.owner,
            drive: self.credentials.cert.body.drive,
            device: self.credentials.signer.id(),
            record,
            host,
            size,
            original: RestorePlan::commitment(p.realm, record, size, hash)?,
            issued,
            expires: p.expires.min(issued + 86400),
        };
        plan.review(p, issued)?;
        Ok(plan)
    }

    /// The permit, host record, customer approval and pre-upload checksum
    /// all have to agree. Replaying a record rechecks the current three-copy
    /// status and the full download. It never creates a second reservation.
    pub async fn import(&self, request: Import, tx: &Transfer) -> Result<Signed<Reconciliation>> {
        let Import {
            permit,
            confirm,
            source,
            destination,
            journal_dir,
        } = request;
        let p = self.control.policy();
        let plan = &permit.plan;
        let review = permit.check(p, now())?;
        ensure!(
            confirm == review
                && plan.owner == self.credentials.drive.owner
                && plan.drive == self.credentials.cert.body.drive
                && plan.device == self.credentials.signer.id(),
            "wrong import device, owner or approval"
        );
        valid_path(&destination)?;
        crate::local::private_dir(&journal_dir)?;
        let version = plan.version(p.realm)?;
        let lock = journal_dir.join(format!("{version}.lock"));
        let _lock = tokio::task::spawn_blocking(move || crate::local::lock_file(&lock)).await??;
        let status = match self.status(version).await {
            Ok(s) => Some(s),
            Err(e)
                if matches!(
                    e.downcast_ref::<ControlError>(),
                    Some(ControlError::Missing)
                ) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        let spool = Journal::location(&journal_dir, version);
        if !matches!(status.as_ref().map(|s| &s.phase), Some(Phase::Published)) {
            ensure!(
                !matches!(
                    status.as_ref().map(|s| &s.phase),
                    Some(Phase::Retired | Phase::Cancelled)
                ),
                "record previously retired or cancelled"
            );
            let prepare = plan.clone();
            let d = self.credentials.clone();
            let handle = tx.clone();
            let path = destination.clone();
            let journal = tokio::task::spawn_blocking(move || {
                if Journal::location(&journal_dir, version).try_exists()? {
                    let journal = Journal::open(&journal_dir, version, &d)?;
                    verify_resume(&journal, &d, &prepare, &path, &handle)?;
                    return Ok(journal);
                }
                ensure!(
                    status.is_none(),
                    "an unfinished import requires its encrypted journal"
                );
                let mut file = crate::local::read_file(&source, false)?;
                ensure!(
                    file.metadata()?.len() == prepare.size,
                    "unexpected source size"
                );
                Journal::prepare_bound(
                    &mut file,
                    &path,
                    prepare.size,
                    &journal_dir,
                    &d,
                    &handle,
                    Some(&prepare),
                )
            })
            .await??;
            let remaining = plan.expires.saturating_sub(now());
            ensure!(remaining > 0, "renew the import approval");
            tokio::time::timeout(
                Duration::from_secs(remaining),
                self.upload(Arc::new(journal), tx, Duration::from_secs(remaining)),
            )
            .await??;
        }
        let entry = self.manifest(version).await?;
        let info = self.inspect(&entry)?;
        ensure!(
            info.size == plan.size && info.path == destination,
            "import record conflicts with destination"
        );
        let mut sink = Readback::default();
        self.download(&entry, 0..plan.size, &mut sink, tx).await?;
        let hash = Hash::from_slice(&sink.hash.finalize())?;
        ensure!(
            sink.bytes == plan.size
                && RestorePlan::commitment(p.realm, plan.record, sink.bytes, hash)?
                    == plan.original,
            "import readback differs from the verified original"
        );
        let health = self.status(version).await?;
        ensure!(
            health.phase == Phase::Published && health.copies == 3,
            "import is not independently durable"
        );
        permit.check(p, now())?;
        let receipt = Signed::issue(
            &self.credentials.signer,
            "legacy-reconciliation",
            p.realm,
            Reconciliation {
                review,
                drive: plan.drive,
                device: plan.device,
                version,
                root: info.root,
                verified: now(),
                copies: health.copies,
            },
        )?;
        if spool.try_exists()? {
            std::fs::remove_file(&spool)?;
            if let Some(parent) = spool.parent() {
                crate::spool::fsync_dir(parent)?;
            }
        }
        Ok(receipt)
    }
}
fn verify_resume(
    journal: &Journal,
    credentials: &Credentials,
    plan: &RestorePlan,
    path: &str,
    tx: &Transfer,
) -> Result<()> {
    let v = journal.version();
    let (prior, key) = credentials.decrypt_metadata(journal.entry())?;
    ensure!(
        v.size == plan.size && prior == path,
        "different legacy import journal"
    );
    let mut hash = Sha384::new();
    for i in 0..v.count() {
        tx.check()?;
        let bytes = key.decrypt(v, i, journal.chunk(i)?)?;
        hash.update(&*bytes);
    }
    ensure!(
        RestorePlan::commitment(
            credentials.realm,
            plan.record,
            v.size,
            Hash::from_slice(&hash.finalize())?
        )? == plan.original,
        "journal differs from the verified original"
    );
    Ok(())
}
