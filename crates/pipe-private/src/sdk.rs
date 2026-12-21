//! Native SDK. Preparation takes a streaming reader. Transfer handles are
//! opaque version IDs. A single pin is reported separately from audited durability.
use super::*;
mod paths;
mod restore;
use crate::transport::RelayLink;
use futures_util::{stream, StreamExt};
use paths::{first_ready, Attempt, Preference};
pub use restore::Import;
use serde::Serialize;
use std::{
    io::Read,
    ops::Range,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::OnceCell,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("transfer paused")]
    Paused,
    #[error("the local encrypted upload journal is unreadable or corrupt")]
    Journal,
    #[error("no authorized replica returned a valid chunk")]
    Unavailable,
    #[error("transfer is awaiting three verified replicas")]
    Pending,
    #[error("transfer is no longer live")]
    Closed,
    #[error("invalid peer or coordinator response")]
    Protocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Encrypting,
    Reserved,
    Uploading,
    Replicating,
    Auditing,
    Pinning,
    Durable,
    SingleCopy,
    Downloading,
    Verified,
}
#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    pub stage: Stage,
    pub transfer: Id,
    pub bytes: u64,
    pub total: u64,
    pub copies: u8,
}
#[derive(Clone)]
pub struct Transfer {
    stop: CancellationToken,
    callback: Arc<dyn Fn(Progress) + Send + Sync>,
}
impl Default for Transfer {
    fn default() -> Self {
        Self::new(|_| {})
    }
}
impl Transfer {
    pub fn new(f: impl Fn(Progress) + Send + Sync + 'static) -> Self {
        Self {
            stop: CancellationToken::new(),
            callback: Arc::new(f),
        }
    }
    pub fn pause(&self) {
        self.stop.cancel();
    }
    pub(crate) fn check(&self) -> Result<()> {
        ensure!(!self.stop.is_cancelled(), TransferError::Paused);
        Ok(())
    }
    pub(crate) fn emit(&self, stage: Stage, v: &Version, bytes: u64, copies: u8) -> Result<()> {
        self.check()?;
        (self.callback)(Progress {
            stage,
            transfer: v.id,
            bytes,
            total: v.size,
            copies,
        });
        Ok(())
    }
    async fn wait<T>(&self, f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            biased;
            _=self.stop.cancelled()=>Err(TransferError::Paused.into()),
            r=f=>r,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct FileInfo {
    pub id: Id,
    pub file: Id,
    pub revision: u32,
    pub head: Id,
    pub path: String,
    pub size: u64,
    pub epoch: u32,
    pub root: Hash,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    Page(Option<Id>),
    Manifest(Id),
}

/// Per-device encrypted entries only. A local hit can never bypass a
/// fresh signed server decision, vault checks, or the rollback journal.
#[derive(Default)]
struct Recent(Vec<(Lookup, Vec<Entry>)>);
impl Recent {
    fn save(&mut self, query: Lookup, entries: &[Entry]) {
        self.0.retain(|(key, _)| *key != query);
        self.0.push((query, entries.to_vec()));
        if self.0.len() > 12 {
            self.0.remove(0);
        }
    }
}
#[derive(Clone)]
pub struct Client {
    recent: Arc<std::sync::Mutex<Recent>>,
    control: Arc<Control>,
    account: Arc<dyn Account>,
    credentials: Arc<Credentials>,
    history: Arc<checkpoint::History>,
    relay_only: bool,
}
impl Client {
    pub fn new(
        control: Arc<Control>,
        account: Arc<dyn Account>,
        device: Credentials,
    ) -> Result<Self> {
        control.policy().check(now())?;
        ensure!(
            device.realm == control.policy().realm && device.drive.owner == account.owner()?,
            "wrong device binding"
        );
        device.drive.check(device.realm, &device.cert)?;
        Ok(Self {
            control,
            account,
            credentials: Arc::new(device),
            history: Arc::default(),
            recent: Arc::default(),
            relay_only: false,
        })
    }
    /// Use a private directory dedicated to this realm and drive for durable
    /// rollback detection. The default SDK history lives for the client lifetime.
    pub fn with_checkpoints(mut self, dir: PathBuf) -> Result<Self> {
        self.history = Arc::new(checkpoint::History::disk(dir)?);
        Ok(self)
    }
    /// On restrictive networks, request only an independently qualified relay.
    /// There is no central proxy and no direct path in this mode.
    pub fn relay_only(mut self, required: bool) -> Self {
        self.relay_only = required;
        self
    }
    pub fn device(&self) -> &Credentials {
        &self.credentials
    }
    async fn send(&self, call: CustomerCall) -> Result<Reply> {
        ensure!(
            self.account.owner()? == self.credentials.drive.owner,
            "account changed"
        );
        self.control
            .customer(self.account.as_ref(), &self.credentials.signer, call)
            .await
    }
    pub async fn devices(&self) -> Result<Vec<Certificate>> {
        let Reply::DeviceList(list) = self.send(CustomerCall::Devices).await? else {
            anyhow::bail!(TransferError::Protocol)
        };
        ensure!(
            (1..=8).contains(&list.len())
                && list.iter().any(|x| x.body == self.credentials.cert.body),
            TransferError::Protocol
        );
        for c in &list {
            self.credentials.drive.check(self.credentials.realm, c)?;
            ensure!(
                c.body.epoch == self.credentials.cert.body.epoch,
                TransferError::Protocol
            );
        }
        Ok(list)
    }
    pub async fn usage(&self) -> Result<Usage> {
        let Reply::Usage(u) = self.send(CustomerCall::Usage).await? else {
            anyhow::bail!(TransferError::Protocol)
        };
        Ok(u)
    }
    pub fn inspect(&self, entry: &Entry) -> Result<FileInfo> {
        let (path, _) = self.credentials.decrypt_metadata(entry)?;
        let v = &entry.manifest.body.version;
        self.history.remember(entry, self.credentials.realm)?;
        let state = entry.checkpoint(self.credentials.realm)?;
        Ok(FileInfo {
            revision: state.number,
            head: state.head,
            id: v.id,
            file: v.file,
            path,
            size: v.size,
            epoch: v.epoch,
            root: v.root,
        })
    }
    async fn lookup(&self, query: Lookup) -> Result<Vec<Entry>> {
        let cached = self
            .recent
            .lock()
            .map_err(|_| TransferError::Protocol)?
            .0
            .iter()
            .find(|(key, _)| *key == query)
            .map(|(_, data)| data.clone());
        let known = cached
            .as_ref()
            .map(|list| entries_digest(self.credentials.realm, list))
            .transpose()?;
        let call = match query {
            Lookup::Page(after) => CustomerCall::Entries { after, known },
            Lookup::Manifest(version) => CustomerCall::Manifest { version, known },
        };
        match self.send(call).await? {
            Reply::Entries(list) => Ok(list),
            Reply::Unchanged(id) if known == Some(id) => {
                cached.ok_or_else(|| TransferError::Protocol.into())
            }
            _ => anyhow::bail!(TransferError::Protocol),
        }
    }
    pub async fn page(&self, after: Option<Id>) -> Result<Vec<FileInfo>> {
        let list = self.lookup(Lookup::Page(after)).await?;
        ensure!(list.len() <= PAGE_SIZE, TransferError::Protocol);
        let mut prev = after;
        let mut files = Vec::with_capacity(list.len());
        for e in &list {
            let info = self.inspect(e)?;
            ensure!(prev.is_none_or(|p| p < info.id), TransferError::Protocol);
            prev = Some(info.id);
            files.push(info);
        }
        let mut recent = self.recent.lock().map_err(|_| TransferError::Protocol)?;
        for e in &list {
            recent.save(
                Lookup::Manifest(e.manifest.body.version.id),
                std::slice::from_ref(e),
            );
        }
        recent.save(Lookup::Page(after), &list);
        Ok(files)
    }
    pub async fn manifest(&self, version: Id) -> Result<Entry> {
        let mut list = self.lookup(Lookup::Manifest(version)).await?;
        ensure!(
            list.len() == 1 && list[0].manifest.body.version.id == version,
            TransferError::Protocol
        );
        self.inspect(&list[0])?;
        self.recent
            .lock()
            .map_err(|_| TransferError::Protocol)?
            .save(Lookup::Manifest(version), &list);
        Ok(list.remove(0))
    }
    async fn state(&self, call: CustomerCall, id: Id) -> Result<Status> {
        let Reply::Status(s) = self.send(call).await? else {
            anyhow::bail!(TransferError::Protocol)
        };
        ensure!(s.version == id && s.copies <= 3, TransferError::Protocol);
        Ok(s)
    }
    pub async fn status(&self, version: Id) -> Result<Status> {
        self.state(CustomerCall::Status { version }, version).await
    }
    pub async fn abort(&self, version: Id) -> Result<Status> {
        self.state(CustomerCall::Abort { version }, version).await
    }
    pub async fn renew(&self, version: Id) -> Result<Status> {
        self.state(
            CustomerCall::Renew {
                version,
                until: now() + RESERVATION_TTL,
            },
            version,
        )
        .await
    }
    /// Pass the head displayed by the UI to prevent overwriting another edit.
    pub async fn rename(&self, version: Id, path: &str, expected: Option<Id>) -> Result<FileInfo> {
        let original = self.manifest(version).await?;
        let state = original.checkpoint(self.credentials.realm)?;
        ensure!(expected.is_none_or(|h| h == state.head), "metadata changed");
        let edit = self.credentials.rename(&original, path)?;
        let Reply::Entries(items) = self
            .send(CustomerCall::Rename {
                revision: edit.revision.clone(),
            })
            .await?
        else {
            anyhow::bail!(TransferError::Protocol)
        };
        ensure!(
            items.len() == 1
                && items[0].manifest.body == original.manifest.body
                && items[0]
                    .change
                    .as_ref()
                    .is_some_and(|c| c.revision.body == edit.revision.body),
            TransferError::Protocol
        );
        self.inspect(&items[0])
    }
    /// Historical holders that still owe an authenticated release. Never
    /// includes a live placement or grants access to its peer endpoint.
    pub async fn surplus(&self, version: Id) -> Result<Vec<Id>> {
        let Reply::Surplus(ids) = self.send(CustomerCall::Surplus { version }).await? else {
            anyhow::bail!(TransferError::Protocol)
        };
        ensure!(
            ids.len() <= 8 && ids.windows(2).all(|v| v[0] < v[1]),
            TransferError::Protocol
        );
        Ok(ids)
    }
    /// Release a specific old commitment only after sampling fresh
    /// authenticated ciphertext from three different current holders.
    /// A relay-only client cannot conduct independent direct verification.
    pub async fn release_extra(
        &self,
        version: Id,
        node: Id,
        kit: &Kit,
        tx: &Transfer,
    ) -> Result<()> {
        use rand::Rng;
        ensure!(
            !self.relay_only,
            "release verification requires direct peer access"
        );
        ensure!(kit.drive()? == self.credentials.drive, "wrong recovery kit");
        ensure!(
            self.surplus(version).await?.contains(&node),
            "holder is not a superseded placement"
        );
        let e = self.manifest(version).await?;
        let v = &e.manifest.body.version;
        let (_, key) = self.credentials.decrypt_metadata(&e)?;
        let s = self.status(version).await?;
        ensure!(
            s.phase == Phase::Published && s.copies == 3,
            "insufficient healthy copies"
        );
        let index = rand::rngs::OsRng.gen_range(0..v.count());
        let routes = self.routes(v, index, index + 1, false, false).await?;
        let peers = routes.iter().map(|r| &r.peer).collect::<Vec<_>>();
        ensure!(
            diverse(&peers) && peers.iter().all(|p| p.id() != node),
            "no independent replacement quorum"
        );
        let mut retained = [peers[0].id(), peers[1].id(), peers[2].id()];
        retained.sort();
        for route in routes {
            tx.check()?;
            let link = tx
                .wait(CustomerLink::connect(
                    &self.control,
                    self.credentials.signer.clone(),
                    route,
                    v,
                    &Operation::Download,
                ))
                .await?;
            let chunk = tx.wait(link.download(index)).await?;
            drop(key.decrypt(v, index, chunk)?);
        }
        tx.check()?;
        let consent = kit.release_extra(&self.credentials, v, node, retained)?;
        let reply = self
            .send(CustomerCall::ReleaseExtra {
                consent: Box::new(consent),
            })
            .await?;
        ensure!(matches!(reply, Reply::Accepted), TransferError::Protocol);
        Ok(())
    }
    pub async fn delete(&self, version: Id, kit: &Kit) -> Result<Status> {
        let e = self.manifest(version).await?;
        let authorization = kit.retire(&self.credentials, &e.manifest.body.version)?;
        let s = self
            .state(CustomerCall::Delete { authorization }, version)
            .await?;
        ensure!(s.phase == Phase::Retired, TransferError::Protocol);
        self.history.retire(version)?;
        Ok(s)
    }
    pub async fn prepare(
        &self,
        mut reader: impl Read + Send + 'static,
        size: u64,
        path: String,
        dir: PathBuf,
        tx: Transfer,
    ) -> Result<Arc<Journal>> {
        let device = self.credentials.clone();
        tokio::task::spawn_blocking(move || {
            Journal::prepare(&mut reader, &path, size, &dir, &device, &tx).map(Arc::new)
        })
        .await?
    }

    async fn routes(
        &self,
        v: &Version,
        first: u64,
        end: u64,
        write: bool,
        via_relay: bool,
    ) -> Result<Vec<Route>> {
        v.bytes(first, end)?;
        let version = v.id;
        let call = if via_relay {
            CustomerCall::Relay {
                version,
                first,
                end,
                upload: write,
                browser: false,
            }
        } else if write {
            CustomerCall::Write {
                version,
                first,
                end,
            }
        } else {
            CustomerCall::Read {
                version,
                first,
                end,
            }
        };
        let Reply::Routes(routes) = self.send(call).await? else {
            anyhow::bail!(TransferError::Protocol)
        };
        ensure!(
            !routes.is_empty() && routes.len() <= if write || via_relay { 1 } else { 3 },
            TransferError::Protocol
        );
        let op = if write {
            Operation::Upload
        } else {
            Operation::Download
        };
        for r in &routes {
            ensure!(
                r.ticket.body.first == first
                    && r.ticket.body.end == end
                    && r.relay.is_some() == via_relay,
                TransferError::Protocol
            );
            r.check(
                self.control.policy(),
                &self.credentials.cert.body.keys,
                v,
                &op,
                now(),
            )?;
        }
        Ok(routes)
    }
    async fn issue(&self, ticket: Id, kind: TransferFault) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.send(CustomerCall::Issue { ticket, kind }),
        )
        .await;
    }
    async fn deliveries(&self, reports: Vec<Delivery>) {
        if reports.is_empty() {
            return;
        }
        // A measurement failure undercounts shadow activity. It must never
        // make a verified transfer retransmit or prevent a customer read.
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.send(CustomerCall::Delivery { reports }),
        )
        .await;
    }
    async fn write_group(
        &self,
        j: &Arc<Journal>,
        pending: &mut u64,
        end: u64,
        tx: &Transfer,
        attempt: Attempt,
    ) -> Result<()> {
        let v = j.version();
        let r = self
            .routes(v, *pending, end, true, attempt == Attempt::Relay)
            .await?
            .remove(0);
        let ticket = r.ticket.id(self.control.policy().realm)?;
        let origin = *pending;
        let mut mask = 0;
        let link = match attempt
            .dial(CustomerLink::connect(
                &self.control,
                self.credentials.signer.clone(),
                r,
                v,
                &Operation::Upload,
            ))
            .await
        {
            Ok(l) => l,
            Err(e) => {
                if !e.is::<TransferError>() {
                    self.issue(ticket, TransferFault::Unreachable).await;
                }
                return Err(e);
            }
        };
        let chunks = stream::iter(*pending..end)
            .map(|i| {
                let j = j.clone();
                let link = &link;
                async move {
                    let c = tokio::task::spawn_blocking(move || j.chunk(i))
                        .await
                        .map_err(|_| TransferError::Journal)?
                        .map_err(|_| TransferError::Journal)?;
                    link.upload(i, &c).await
                }
            })
            .buffered(3);
        tokio::pin!(chunks);
        let mut result = Ok(());
        while let Some(sent) = chunks.next().await {
            let sent = match sent {
                Ok(sent) => sent,
                Err(e) => {
                    // A damaged local journal is not a peer fault. In
                    // either case, report the completed prefix just once.
                    if !e.is::<TransferError>() {
                        self.issue(ticket, TransferFault::Unreachable).await;
                    }
                    result = Err(e);
                    break;
                }
            };
            if sent {
                mask |= 1u64 << (*pending - origin);
            }
            *pending += 1;
            tx.emit(Stage::Uploading, v, (*pending * CHUNK).min(v.size), 0)?;
        }
        if mask != 0 {
            self.deliveries(vec![Delivery::new(ticket, mask)]).await
        }
        result
    }
    /// Idempotent for a prepared journal. A retry gets fresh capabilities,
    /// and the primary checks existing chunks before accepting another body.
    pub async fn upload(&self, j: Arc<Journal>, tx: &Transfer, wait: Duration) -> Result<Status> {
        let v = j.version();
        self.credentials.decrypt_metadata(j.entry())?;
        ensure!(
            j.entry().certificate.body == self.credentials.cert.body,
            "journal belongs to another device"
        );
        let version = v.id;
        let mut s = tx
            .wait(self.state(
                CustomerCall::Reserve {
                    manifest: j.entry().manifest.clone(),
                },
                version,
            ))
            .await?;
        if s.phase == Phase::Reserved {
            tx.emit(Stage::Reserved, v, 0, 0)?;
            let mut first = 0;
            let mut preference = Preference::default();
            while first < v.count() {
                if s.expires < now() + 600 {
                    s = tx.wait(self.renew(version)).await?;
                }
                let end = (first + GROUP).min(v.count());
                let mut tries = preference.initial();
                while first < end {
                    let before = first;
                    let attempt = Attempt::select(self.relay_only, tries);
                    if let Err(e) = tx
                        .wait(self.write_group(&j, &mut first, end, tx, attempt))
                        .await
                    {
                        tx.check()?;
                        if first > before {
                            tries = 0;
                        }
                        if tries == 3
                            || matches!(
                                e.downcast_ref::<TransferError>(),
                                Some(TransferError::Journal)
                            )
                            || e.downcast_ref::<ControlError>()
                                .is_some_and(|e| !matches!(e, ControlError::Unavailable))
                        {
                            return Err(e);
                        }
                        tokio::time::sleep(Duration::from_millis(250 << tries)).await;
                        tries += 1;
                    } else {
                        preference.completed(attempt);
                    }
                }
            }
            s = tx
                .wait(self.state(CustomerCall::Commit { version }, version))
                .await?;
        }
        let started = tokio::time::Instant::now();
        loop {
            let stage = match s.phase {
                Phase::Published if s.copies == 3 => Stage::Durable,
                Phase::Published if s.copies == 1 && self.control.policy().open_enrollment() => {
                    Stage::SingleCopy
                }
                Phase::Replicating | Phase::Published => Stage::Replicating,
                Phase::Auditing => Stage::Auditing,
                Phase::Pinning => Stage::Pinning,
                _ => anyhow::bail!(TransferError::Closed),
            };
            if matches!(stage, Stage::Durable | Stage::SingleCopy) {
                let active = self.manifest(version).await?;
                ensure!(
                    active.manifest.body == j.entry().manifest.body,
                    TransferError::Protocol
                );
            }
            tx.emit(stage, v, v.size, s.copies)?;
            if matches!(stage, Stage::Durable | Stage::SingleCopy) {
                return Ok(s);
            }
            ensure!(started.elapsed() < wait, TransferError::Pending);
            if matches!(s.phase, Phase::Replicating | Phase::Auditing) && s.expires < now() + 600 {
                tx.wait(self.renew(version)).await?;
            }
            tx.wait(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(())
            })
            .await?;
            match tx.wait(self.send(CustomerCall::Watch(s.clone()))).await? {
                Reply::Idle => (),
                Reply::Status(current) if current.version == version && current.copies <= 3 => {
                    s = current
                }
                _ => anyhow::bail!(TransferError::Protocol),
            }
        }
    }

    async fn read_group<W: AsyncWrite + Unpin>(
        &self,
        reader: &ReadContext<'_>,
        out: &mut W,
        first: &mut u64,
        end: u64,
    ) -> Result<()> {
        let v = reader.version;
        let routes = self
            .routes(v, *first, end, false, reader.attempt == Attempt::Relay)
            .await?;
        let links = routes
            .into_iter()
            .map(|r| {
                (
                    r,
                    OnceCell::<Option<CustomerLink>>::new(),
                    AtomicBool::new(false),
                )
            })
            .collect::<Vec<_>>();
        let origin = *first;
        let connect = |index: usize| {
            let (route, cell, failed) = &links[index];
            async move {
                if failed.load(Ordering::Relaxed) {
                    return None;
                }
                cell.get_or_init(|| async {
                    match reader
                        .attempt
                        .dial(CustomerLink::connect(
                            &self.control,
                            self.credentials.signer.clone(),
                            route.clone(),
                            v,
                            &Operation::Download,
                        ))
                        .await
                    {
                        Ok(link) => Some(link),
                        Err(e) => {
                            // A short timeout alone can reflect a blocked local
                            // network. Defer that diagnostic until a different
                            // holder succeeds on this same direct path.
                            if !e.is::<TransferError>() {
                                failed.store(true, Ordering::Relaxed);
                                if let Ok(ticket) = route.ticket.id(self.control.policy().realm) {
                                    self.issue(ticket, TransferFault::Unreachable).await;
                                }
                            }
                            None
                        }
                    }
                })
                .await
                .as_ref()
            }
        };
        let shift = if end - origin == 1 && links.len() > 1 {
            first_ready(links.len(), |offset| {
                let link = connect((origin as usize + offset) % links.len());
                async move { link.await.is_some() }
            })
            .await
            .ok_or(TransferError::Unavailable)?
        } else {
            0
        };
        let mut masks = vec![0u64; links.len()];
        let chunks = stream::iter(*first..end)
            .map(|i| {
                let links = &links;
                async move {
                    for offset in 0..links.len() {
                        let index = (i as usize + offset + shift) % links.len();
                        let (r, _, failed) = &links[index];
                        let Some(link) = connect(index).await else {
                            continue;
                        };
                        let fault = match link.download(i).await {
                            Ok(c) => match reader.key.decrypt(v, i, c) {
                                Ok(b) => return Ok((b, index)),
                                Err(_) => TransferFault::Integrity,
                            },
                            Err(e) if e.is::<crate::peer::Integrity>() => TransferFault::Integrity,
                            Err(_) => TransferFault::Unreachable,
                        };
                        if !failed.swap(true, Ordering::Relaxed) {
                            if let Ok(ticket) = r.ticket.id(self.control.policy().realm) {
                                self.issue(ticket, fault).await;
                            }
                        }
                    }
                    Err(TransferError::Unavailable)
                }
            })
            .buffered(3);
        tokio::pin!(chunks);
        let result: Result<()> = async {
            while let Some(chunk) = chunks.next().await {
                let (b, index): (Zeroizing<Vec<u8>>, usize) = chunk?;
                let pos = *first * CHUNK;
                let a = reader.range.start.saturating_sub(pos) as usize;
                let z = (reader.range.end - pos).min(b.len() as u64) as usize;
                out.write_all(&b[a..z]).await?;
                masks[index] |= 1u64 << (*first - origin);
                *first += 1;
                reader.tx.emit(Stage::Downloading, v, pos + z as u64, 0)?;
            }
            Ok(())
        }
        .await;
        // A later failed read or a local output error must not erase
        // evidence for verified bytes already delivered to this reader.
        let mut reports = Vec::new();
        for ((route, _, _), bits) in links.iter().zip(masks) {
            if bits != 0 {
                reports.push(Delivery::new(
                    route.ticket.id(self.control.policy().realm)?,
                    bits,
                ));
            }
        }
        if !reports.is_empty() {
            self.deliveries(reports).await;
            for (route, cell, failed) in &links {
                if matches!(cell.get(), Some(None)) && !failed.load(Ordering::Relaxed) {
                    if let Ok(ticket) = route.ticket.id(self.control.policy().realm) {
                        self.issue(ticket, TransferFault::Unreachable).await;
                    }
                }
            }
        }
        result
    }
    /// Half-open byte range. A zero-byte file still authenticates its tag.
    /// Never expose unverified plaintext. A filesystem caller should publish
    /// the result with an atomic no-clobber rename after this returns.
    pub async fn download(
        &self,
        entry: &Entry,
        range: Range<u64>,
        mut out: impl AsyncWrite + Unpin,
        tx: &Transfer,
    ) -> Result<()> {
        let v = &entry.manifest.body.version;
        let (_, key) = self.credentials.decrypt_metadata(entry)?;
        self.history.remember(entry, self.credentials.realm)?;
        ensure!(
            range.start <= range.end && range.end <= v.size,
            "invalid download range"
        );
        if v.size > 0 && range.is_empty() {
            return Ok(());
        }
        let mut first = range.start / CHUNK;
        let limit = range.end.div_ceil(CHUNK).max(1);
        let mut reader = ReadContext {
            attempt: Attempt::select(self.relay_only, 0),
            version: v,
            range: &range,
            key: &key,
            tx,
        };
        let mut preference = Preference::default();
        while first < limit {
            let end = (first + GROUP).min(limit);
            let mut retries = preference.initial();
            while first < end {
                let before = first;
                reader.attempt = Attempt::select(self.relay_only, retries);
                if let Err(e) = tx
                    .wait(self.read_group(&reader, &mut out, &mut first, end))
                    .await
                {
                    if (e
                        .downcast_ref::<TransferError>()
                        .is_none_or(|e| !matches!(e, TransferError::Unavailable))
                        && e.downcast_ref::<ControlError>()
                            .is_none_or(|e| !matches!(e, ControlError::Unavailable)))
                        || retries >= 3
                    {
                        return Err(e);
                    }
                    retries = if first > before { 0 } else { retries + 1 };
                } else {
                    preference.completed(reader.attempt);
                }
            }
        }
        out.flush().await?;
        tx.emit(Stage::Verified, v, range.end, 0)
    }
}
enum CustomerLink {
    Direct(Box<Link>),
    Relay(Box<RelayLink>),
}
impl CustomerLink {
    async fn connect(
        control: &Control,
        key: Arc<Identity>,
        route: Route,
        v: &Version,
        op: &Operation,
    ) -> Result<Self> {
        let p = control.policy();
        if route.relay.is_some() {
            Ok(Self::Relay(Box::new(RelayLink::new(p, key, route, v, op)?)))
        } else {
            Ok(Self::Direct(Box::new(
                Link::coordinated(p, key, route, v, op, Some(control)).await?,
            )))
        }
    }
    async fn upload(&self, i: u64, c: &Chunk) -> Result<bool> {
        match self {
            Self::Direct(l) => l.upload(i, c).await,
            Self::Relay(l) => l.upload(i, c).await,
        }
    }
    async fn download(&self, i: u64) -> Result<Chunk> {
        match self {
            Self::Direct(l) => l.download(i).await,
            Self::Relay(l) => l.download(i).await,
        }
    }
}
struct ReadContext<'a> {
    attempt: Attempt,
    version: &'a Version,
    key: &'a keys::FileKey,
    range: &'a Range<u64>,
    tx: &'a Transfer,
}
