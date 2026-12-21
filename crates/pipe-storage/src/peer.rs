use super::*;
use quinn::{Endpoint, RecvStream, SendStream};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{path::PathBuf, time::Duration};
use tokio::time::timeout;

#[derive(Serialize, Deserialize)]
struct Config {
    identity: Identity,
    private: String,
    peer: Peer,
    authority: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    ticket: Ticket,
    index: u64,
    destination: Option<Route>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Response {
    Stored,
    Present,
    Ready,
    Proof(Signature),
}

pub fn init(dir: &Path, authority: String, capacity: u64) -> Result<()> {
    bytes32(&authority)?;
    ensure!(capacity > 0, "empty capacity");
    fs::create_dir(dir)?;
    let identity = Identity::generate();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let peer = Peer {
        port: 0,
        cert: hex::encode(cert.cert.der()),
        keys: identity.keys(),
        capacity,
    };
    let cfg = Config {
        identity,
        private: hex::encode(cert.signing_key.serialize_der()),
        peer,
        authority,
    };
    persist(&dir.join("node"), &encoded(&cfg)?, false)
}

// Match the X25519MLKEM768 policy in pipe-pq without changing the
// process-wide provider used by the existing CLI. No classical fallback.
fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.into()
}

async fn open(
    route: &Route,
    index: u64,
    destination: Option<Route>,
) -> Result<(Endpoint, SendStream, RecvStream)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(hex::decode(&route.peer.cert)?))?;
    let mut endpoint = Endpoint::client(([127, 0, 0, 1], 0).into())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"pipe-storage-v1".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(crypto)));
    let conn = endpoint
        .connect(([127, 0, 0, 1], route.peer.port).into(), "localhost")?
        .await?;
    let (mut tx, rx) = conn.open_bi().await?;
    send(
        &mut tx,
        &Header {
            ticket: route.ticket.clone(),
            index,
            destination,
        },
    )
    .await?;
    Ok((endpoint, tx, rx))
}

pub async fn put(route: &Route, i: u64, data: &[u8]) -> Result<()> {
    ensure!(
        data.len() == route.ticket.grant.version.length(i)?,
        "wrong length"
    );
    let (_ep, mut tx, mut rx) = open(route, i, None).await?;
    tx.write_all(&Sha384::digest(data)).await?;
    match receive(&mut rx).await? {
        Response::Present => return Ok(()),
        Response::Ready => {}
        _ => anyhow::bail!("write refused"),
    }
    for frame in data.chunks(65536) {
        tx.write_all(frame).await?;
    }
    tx.finish()?;
    ensure!(
        matches!(receive(&mut rx).await?, Response::Stored),
        "write failed"
    );
    Ok(())
}
pub async fn get(route: &Route, i: u64) -> Result<Vec<u8>> {
    let (_ep, mut tx, mut rx) = open(route, i, None).await?;
    tx.finish()?;
    Ok(rx
        .read_to_end(route.ticket.grant.version.length(i)?)
        .await?)
}
pub fn target(peer: &Peer) -> Result<String> {
    Ok(hex::encode(Sha384::digest(encoded(peer)?)))
}
pub async fn probe(route: &Route, destination: Option<Route>) -> Result<Signature> {
    let (_ep, mut tx, mut rx) = open(route, 0, destination).await?;
    tx.finish()?;
    let Response::Proof(sig) = receive(&mut rx).await? else {
        anyhow::bail!("no proof")
    };
    route
        .peer
        .keys
        .check(&route.ticket.grant.receipt()?, &sig)?;
    Ok(sig)
}

struct Store {
    dir: PathBuf,
    cfg: Config,
    allocated: u64,
}
impl Store {
    fn reserve(&mut self, v: &Version) -> Result<PathBuf> {
        ensure!(!self.tombstone(v).try_exists()?, "released version");
        let dir = self.dir.join(&v.id);
        let record = dir.join("version");
        if record.exists() {
            ensure!(load::<Version>(&record)? == *v, "version conflict");
        } else {
            ensure!(
                self.cfg.peer.capacity - self.allocated >= v.reserved(),
                "capacity exceeded"
            );
            fs::create_dir_all(&dir)?;
            fs::File::open(&self.dir)?.sync_all()?;
            persist(&record, &encoded(v)?, false)?;
            self.allocated += v.reserved();
        }
        Ok(dir)
    }
    fn tombstone(&self, v: &Version) -> PathBuf {
        self.dir.join(format!("released-{}", v.id))
    }

    fn pin(&self, v: &Version) -> Result<()> {
        let dir = self.dir.join(&v.id);
        ensure!(
            !self.tombstone(v).try_exists()? && load::<Version>(&dir.join("version"))? == *v,
            "unknown version"
        );
        let path = dir.join("pinned");
        if path.try_exists()? {
            ensure!(load::<Version>(&path)? == *v, "pin conflict");
        } else {
            persist(&path, &encoded(v)?, false)?;
        }
        Ok(())
    }

    // Single-writer operation. Fence even an empty assignment before acknowledging
    // release so a delayed Put cannot recreate an abandoned version.
    fn release(&mut self, v: &Version) -> Result<()> {
        v.validate()?;
        let dir = self.dir.join(&v.id);
        let record = dir.join("version");
        let fence = self.tombstone(v);
        ensure!(!dir.join("pinned").try_exists()?, "pinned version");
        if dir.try_exists()? {
            ensure!(
                dir.symlink_metadata()?.is_dir(),
                "invalid storage directory"
            );
        }
        let allocated = record.try_exists()?;
        if allocated {
            ensure!(load::<Version>(&record)? == *v, "version conflict");
        }
        if fence.try_exists()? {
            ensure!(load::<Version>(&fence)? == *v, "release conflict");
        } else {
            persist(&fence, &encoded(v)?, false)?;
        }
        if allocated {
            // Only remove canonical chunk paths belonging to this exact record.
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name();
                if name == "version" {
                    continue;
                }
                let index = name
                    .to_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| anyhow::anyhow!("unexpected storage entry"))?;
                ensure!(
                    index < v.count()
                        && name == std::ffi::OsStr::new(&index.to_string())
                        && entry.file_type()?.is_file(),
                    "invalid chunk path"
                );
                fs::remove_file(entry.path())?;
            }
            fs::File::open(&dir)?.sync_all()?;
            fs::remove_file(&record)?;
            self.allocated = self
                .allocated
                .checked_sub(v.reserved())
                .ok_or_else(|| anyhow::anyhow!("allocation mismatch"))?;
        }
        if dir.try_exists()? {
            fs::remove_dir(&dir)?;
        }
        fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    async fn handle(&mut self, mut tx: SendStream, mut rx: RecvStream) -> Result<()> {
        let Header {
            ticket,
            index,
            destination,
        } = receive(&mut rx).await?;
        let g = ticket.grant;
        verify(&self.cfg.authority, &g.message()?, &ticket.sig)?;
        ensure!(
            g.node == self.cfg.peer.keys.ed && (now()..=now() + TTL).contains(&g.until),
            "grant refused"
        );
        let v = &g.version;
        v.validate()?;
        let len = v.length(index)?;
        let dir = self.dir.join(&v.id);
        let path = dir.join(index.to_string());
        if !matches!(g.op, Op::Release) {
            ensure!(!self.tombstone(v).try_exists()?, "released version");
        }
        match &g.op {
            Op::Release => {
                ensure!(destination.is_none() && index == 0, "invalid release");
                self.release(v)?;
                send(
                    &mut tx,
                    &Response::Proof(self.cfg.identity.attest(&g.receipt()?)?),
                )
                .await?;
            }
            Op::Put => {
                let mut digest = [0; 48];
                rx.read_exact(&mut digest).await?;
                self.reserve(v)?;
                if path.exists() {
                    ensure!(
                        Sha384::digest(fs::read(&path)?)[..] == digest,
                        "immutable chunk conflict"
                    );
                    send(&mut tx, &Response::Present).await?;
                } else {
                    send(&mut tx, &Response::Ready).await?;
                    let bytes = rx.read_to_end(len).await?;
                    ensure!(
                        bytes.len() == len && Sha384::digest(&bytes)[..] == digest,
                        "invalid chunk"
                    );
                    persist(&path, &bytes, false)?;
                    send(&mut tx, &Response::Stored).await?;
                }
            }
            Op::Get | Op::GetChunks { .. } => {
                if let Op::GetChunks { first, end } = g.op {
                    ensure!(
                        first <= index && index < end && end <= v.count(),
                        "outside authorized chunks"
                    );
                }
                ensure!(
                    load::<Version>(&dir.join("version"))? == *v,
                    "unknown version"
                );
                let data = fs::read(path)?;
                ensure!(data.len() == len, "corruption");
                tx.write_all(&data).await?;
            }
            Op::Pin | Op::Prove | Op::Copy(_) => {
                ensure!(
                    load::<Version>(&dir.join("version"))? == *v,
                    "unknown version"
                );
                let dest = match (&g.op, destination) {
                    (Op::Copy(hash), Some(d)) => {
                        ensure!(
                            target(&d.peer)? == *hash
                                && d.peer.keys.ed != g.node
                                && d.ticket.grant.version == *v
                                && matches!(d.ticket.grant.op, Op::Put),
                            "wrong destination"
                        );
                        Some(d)
                    }
                    (Op::Pin | Op::Prove, None) => None,
                    _ => anyhow::bail!("invalid operation"),
                };
                // Verify the entire commitment before propagating any chunk.
                let mut root = commitment();
                for i in 0..v.count() {
                    let data = fs::read(dir.join(i.to_string()))?;
                    ensure!(data.len() == v.length(i)?, "truncation");
                    root.update(Sha384::digest(&data));
                }
                ensure!(hex::encode(root.finalize()) == v.root, "corruption");
                if let Some(d) = dest {
                    for i in 0..v.count() {
                        ensure!(now() <= g.until, "expired");
                        timeout(
                            Duration::from_secs(4),
                            put(&d, i, &fs::read(dir.join(i.to_string()))?),
                        )
                        .await??;
                    }
                }
                if matches!(g.op, Op::Pin) {
                    self.pin(v)?;
                }
                let receipt = self.cfg.identity.attest(&g.receipt()?)?;
                send(&mut tx, &Response::Proof(receipt)).await?;
            }
        }
        tx.finish()?;
        tx.stopped().await?;
        Ok(())
    }
}

fn exclusive_store(dir: &Path) -> Result<fs::File> {
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("store.lock"))?;
    lock.try_lock()?;
    Ok(lock)
}

pub async fn serve(dir: PathBuf) -> Result<()> {
    // The node descriptor is atomically replaced, so lock a stable inode.
    let _lock = exclusive_store(&dir)?;
    let mut cfg: Config = load(&dir.join("node"))?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(hex::decode(&cfg.peer.cert)?)],
            PrivatePkcs8KeyDer::from(hex::decode(&cfg.private)?).into(),
        )?;
    tls.alpn_protocols = vec![b"pipe-storage-v1".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(crypto));
    let ep = Endpoint::server(config, ([127, 0, 0, 1], cfg.peer.port).into())?;
    cfg.peer.port = ep.local_addr()?.port();
    persist(&dir.join("node"), &encoded(&cfg)?, true)?;
    let mut allocated = 0u64;
    for entry in fs::read_dir(&dir)? {
        let p = entry?.path().join("version");
        if p.exists() {
            let v: Version = load(&p)?;
            v.validate()?;
            ensure!(
                p.parent() == Some(dir.join(&v.id).as_path()),
                "misplaced record"
            );
            allocated = allocated
                .checked_add(v.reserved())
                .ok_or_else(|| anyhow::anyhow!("capacity overflow"))?;
        }
    }
    ensure!(allocated <= cfg.peer.capacity, "overcommitted");
    persist(&dir.join("peer"), &encoded(&cfg.peer)?, true)?;
    let mut store = Store {
        dir,
        cfg,
        allocated,
    };
    while let Some(incoming) = ep.accept().await {
        let _ = timeout(Duration::from_secs(TTL), async {
            let conn = incoming.await?;
            let (tx, rx) = conn.accept_bi().await?;
            store.handle(tx, rx).await
        })
        .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_writer_per_store() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let lock = exclusive_store(dir.path())?;
        assert!(exclusive_store(dir.path()).is_err());
        drop(lock);
        exclusive_store(dir.path())?;
        Ok(())
    }

    #[test]
    fn release_is_idempotent_and_fences_stale_writes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("node");
        init(&dir, random(), 1024)?;
        let mut store = Store {
            cfg: load(&dir.join("node"))?,
            dir,
            allocated: 0,
        };
        let mut v = Version {
            file: random(),
            id: random(),
            size: 14,
            root: "ab".repeat(48),
        };
        let chunks = store.reserve(&v)?;
        persist(&chunks.join("0"), &[0; 30], false)?;
        let mut wrong = v.clone();
        wrong.file = random();
        assert!(store.release(&wrong).is_err());
        assert_eq!(store.allocated, 30);
        // Simulate a crash after fencing, before unlinking.
        persist(&store.tombstone(&v), &encoded(&v)?, false)?;
        store.release(&v)?;
        store.release(&v)?;
        assert!(!chunks.exists());
        assert_eq!(store.allocated, 0);
        assert!(store.reserve(&v).is_err());
        v.id = random();
        store.release(&v)?;
        assert!(store.reserve(&v).is_err());
        v.id = random();
        store.reserve(&v)?;
        store.pin(&v)?;
        assert!(store.release(&v).is_err());
        assert_eq!(store.allocated, 30);
        Ok(())
    }
}
