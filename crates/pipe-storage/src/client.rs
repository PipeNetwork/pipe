use super::*;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use std::{io::Read, path::PathBuf, time::Duration};
use tokio::{net::UnixStream, time::timeout};
use zeroize::Zeroizing;

#[derive(clap::Subcommand, Debug)]
pub enum Command {
    /// Generate a synthetic recovery kit. Use only with the local lab.
    Init {
        kit: PathBuf,
    },
    /// Confirm recovery by installing the kit on a fresh lab device.
    Recover {
        kit: PathBuf,
    },
    Upload {
        source: PathBuf,
    },
    /// Extend a pending upload's recovery window by up to 24 hours from now.
    RenewUpload {
        id: String,
    },
    /// Permanently cancel an uncommitted transfer and queue peer cleanup.
    AbortUpload {
        id: String,
    },
    ResumeUpload {
        id: String,
    },
    /// Decrypt names locally and optionally filter by case-insensitive substring.
    List {
        #[arg(long)]
        search: Option<String>,
    },
    /// Fetch an entire file or one inclusive HTTP bytes range.
    Download {
        id: String,
        destination: PathBuf,
        #[arg(long, value_name = "bytes=START-END")]
        range: Option<ByteRange>,
    },
    Status,
    NodeInit {
        authority: PathBuf,
        capacity: u64,
    },
    NodeServe,
}

#[derive(Serialize, Deserialize)]
struct Kit {
    master: [u8; 32],
    identity: Identity,
    confirmation: Signature,
}
impl Kit {
    fn new() -> Result<Self> {
        let master = rand::random();
        let identity = Identity::generate();
        let confirmation = identity.attest(&Self::message(&master))?;
        Ok(Self {
            master,
            identity,
            confirmation,
        })
    }
    fn message(master: &[u8; 32]) -> [u8; 48] {
        Sha384::new_with_prefix(b"pipe-storage-v1/recovery")
            .chain_update(master)
            .finalize()
            .into()
    }
    fn open(path: &Path, keys: &Keys) -> Result<Self> {
        let material: Self = load(path)?;
        ensure!(material.identity.keys() == *keys, "wrong account");
        keys.check(&Self::message(&material.master), &material.confirmation)?;
        Ok(material)
    }
}
impl Drop for Kit {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.master.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
pub struct Access {
    pub socket: PathBuf,
    pub token: String,
}
impl Access {
    async fn request(&self, request: Request) -> Result<Reply> {
        let mut socket = UnixStream::connect(&self.socket).await?;
        send(
            &mut socket,
            &Auth {
                token: self.token.clone(),
                request,
            },
        )
        .await?;
        let reply = receive(&mut socket).await?;
        ensure!(
            !matches!(reply, Reply::Rejected),
            "control request rejected"
        );
        Ok(reply)
    }
}

fn crypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &str,
    data: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    let payload = Payload {
        msg: data,
        aad: aad.as_bytes(),
    };
    let n = &Nonce::from(*nonce);
    if encrypt {
        cipher.encrypt(n, payload)
    } else {
        cipher.decrypt(n, payload)
    }
    .map_err(|_| anyhow::anyhow!("authentication failed"))
}
fn nonce(i: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&i.to_be_bytes());
    n
}
fn binding(v: &Version) -> String {
    format!(
        "pipe-storage-v1/envelope/{}/{}/{}/{}",
        v.file, v.id, v.size, v.root
    )
}

fn prepare(dir: &Path, kit: &Kit, source: &Path) -> Result<Manifest> {
    let mut input = fs::File::open(source)?;
    let meta = input.metadata()?;
    ensure!(meta.is_file() && meta.len() <= LIMIT, "unsupported file");
    let name = source
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid name"))?;
    ensure!(name.len() <= 255, "name too long");
    let mut v = Version {
        file: random(),
        id: random(),
        size: meta.len(),
        root: String::new(),
    };
    let key = Zeroizing::new(rand::random::<[u8; 32]>());
    let mut root = commitment();
    // Cache ciphertext only. Resume never reads a changed source under an old nonce.
    let stage = tempfile::tempdir_in(dir)?;
    for i in 0..v.count() {
        let mut plain = Zeroizing::new(vec![0; v.length(i)? - 16]);
        input.read_exact(&mut plain)?;
        let chunk = crypt(&key, &nonce(i), &v.aad(i), &plain, true)?;
        root.update(Sha384::digest(&chunk));
        persist(&stage.path().join(i.to_string()), &chunk, false)?;
    }
    ensure!(input.read(&mut [0])? == 0, "source grew");
    v.root = hex::encode(root.finalize());
    let mut private = Zeroizing::new([0u8; 512]);
    private[..32].copy_from_slice(&*key);
    private[32] = name.len() as u8;
    private[33..33 + name.len()].copy_from_slice(name.as_bytes());
    let n = rand::random::<[u8; 12]>();
    let mut wrapped = n.to_vec();
    wrapped.extend(crypt(&kit.master, &n, &binding(&v), &private[..], true)?);
    let envelope = hex::encode(wrapped);
    let signature = kit.identity.attest(&Manifest::message(&v, &envelope)?)?;
    let manifest = Manifest {
        version: v,
        envelope,
        signature,
    };
    persist(&stage.path().join("manifest"), &encoded(&manifest)?, false)?;
    fs::rename(stage.path(), dir.join(&manifest.version.id))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(manifest)
}

async fn upload(access: &Access, dir: &Path, kit: &Kit, id: &str) -> Result<()> {
    bytes32(id)?;
    let stage = dir.join(id);
    let m: Manifest = load(&stage.join("manifest"))?;
    m.check(&kit.identity.keys())?;
    ensure!(m.version.id == id, "wrong transfer");
    let v = m.version.clone();
    match access.request(Request::Reserve(m)).await? {
        Reply::Assigned(mut dest) => {
            for i in 0..v.count() {
                if dest.ticket.grant.until <= now() + 5 {
                    let Reply::Assigned(fresh) = access
                        .request(Request::Reserve(load(&stage.join("manifest"))?))
                        .await?
                    else {
                        anyhow::bail!("reservation expired")
                    };
                    dest = fresh;
                }
                ensure!(
                    dest.ticket.grant.version == v && matches!(dest.ticket.grant.op, Op::Put),
                    "wrong assignment"
                );
                peer::put(&dest, i, &fs::read(stage.join(i.to_string()))?).await?;
            }
            ensure!(
                matches!(
                    access.request(Request::Commit(id.into())).await?,
                    Reply::Published
                ),
                "pending replication"
            );
        }
        Reply::Published => {}
        Reply::Finalizing => anyhow::bail!("pinning in progress, resume to check publication"),
        _ => anyhow::bail!("missing reservation"),
    }
    println!("{id}");
    discard_journal(dir, kit, id)
}

// Only touch the signed local spool for this version. An abort may originate
// on another authorized device, or be a retry following partial cleanup.
fn discard_journal(dir: &Path, kit: &Kit, id: &str) -> Result<()> {
    bytes32(id)?;
    let stage = dir.join(id);
    if !stage.try_exists()? {
        return Ok(());
    }
    ensure!(
        stage.symlink_metadata()?.is_dir(),
        "invalid journal directory"
    );
    let path = stage.join("manifest");
    if path.try_exists()? {
        ensure!(
            path.symlink_metadata()?.is_file(),
            "invalid journal manifest"
        );
        let m: Manifest = load(&path)?;
        m.check(&kit.identity.keys())?;
        ensure!(m.version.id == id, "wrong journal");
        for i in 0..m.version.count() {
            let chunk = stage.join(i.to_string());
            if chunk.try_exists()? {
                ensure!(chunk.symlink_metadata()?.is_file(), "invalid journal chunk");
                fs::remove_file(chunk)?;
            }
        }
        fs::File::open(&stage)?.sync_all()?;
        fs::remove_file(path)?;
    }
    fs::remove_dir(stage)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn metadata(kit: &Kit, m: &Manifest) -> Result<Zeroizing<Vec<u8>>> {
    m.check(&kit.identity.keys())?;
    let env = hex::decode(&m.envelope)?;
    Ok(Zeroizing::new(crypt(
        &kit.master,
        env[..12].try_into()?,
        &binding(&m.version),
        &env[12..],
        false,
    )?))
}

async fn list(access: &Access, kit: &Kit, search: Option<&str>) -> Result<()> {
    let query = search.unwrap_or_default().to_lowercase();
    let mut after: Option<String> = None;
    loop {
        let Reply::Entries(page) = access
            .request(Request::Entries {
                after: after.clone(),
            })
            .await?
        else {
            anyhow::bail!("invalid entry page")
        };
        if page.is_empty() {
            break;
        }
        for m in page {
            let fields = metadata(kit, &m)?;
            let name = std::str::from_utf8(&fields[33..33 + fields[32] as usize])?;
            let v = m.version;
            ensure!(after.as_ref().is_none_or(|a| a < &v.id), "invalid cursor");
            if name.to_lowercase().contains(&query) {
                println!(
                    "{}",
                    serde_json::json!({"id":v.id,"name":name,"size":v.size})
                );
            }
            after = Some(v.id);
        }
    }
    Ok(())
}

async fn read_routes(
    access: &Access,
    id: &str,
    requested: Option<ByteRange>,
) -> Result<(Manifest, Vec<Route>)> {
    let req = match requested {
        None => Request::Read(id.into()),
        Some(range) => Request::ReadRange {
            id: id.into(),
            range,
        },
    };
    let Reply::Download(m, routes) = access.request(req).await? else {
        anyhow::bail!("unavailable")
    };
    ensure!(
        m.version.id == id && !routes.is_empty(),
        "wrong version or missing routes"
    );
    Ok((m, routes))
}

async fn download(
    access: &Access,
    kit: &Kit,
    id: &str,
    out: &Path,
    requested: Option<ByteRange>,
) -> Result<()> {
    bytes32(id)?;
    let (m, mut routes) = read_routes(access, id, requested).await?;
    let private = metadata(kit, &m)?;
    let v = &m.version;
    let bytes = match requested {
        Some(spec) => spec.resolve(v.size)?,
        None => 0..v.size,
    };
    let indices = range::chunks(&bytes);
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut root = commitment();
    for i in indices.clone() {
        if routes.iter().all(|r| r.ticket.grant.until <= now() + 5) {
            let (fresh, next) = read_routes(access, id, requested).await?;
            ensure!(encoded(&fresh)? == encoded(&m)?, "manifest changed");
            routes = next;
        }
        let mut ok = false;
        for route in &routes {
            ensure!(
                route.ticket.grant.version == *v
                    && match (requested, &route.ticket.grant.op) {
                        (None, Op::Get) => true,
                        (Some(_), Op::GetChunks { first, end }) =>
                            *first == indices.start && *end == indices.end,
                        _ => false,
                    },
                "wrong assignment"
            );
            let Ok(Ok(data)) = timeout(Duration::from_secs(5), peer::get(route, i)).await else {
                continue;
            };
            if data.len() != v.length(i)? {
                continue;
            }
            if let Ok(plain) = crypt(
                private[..32].try_into()?,
                &nonce(i),
                &v.aad(i),
                &data,
                false,
            ) {
                root.update(Sha384::digest(&data));
                let plain = Zeroizing::new(plain);
                let start = bytes.start.saturating_sub(i * CHUNK) as usize;
                let end = (bytes.end - i * CHUNK).min(plain.len() as u64) as usize;
                tmp.write_all(&plain[start..end])?;
                ok = true;
                break;
            }
        }
        ensure!(ok, "no valid replica");
    }
    if indices == (0..v.count()) {
        ensure!(
            hex::encode(root.finalize()) == v.root,
            "commitment mismatch"
        );
    }
    ensure!(
        tmp.as_file().metadata()?.len() == bytes.end - bytes.start,
        "incomplete output"
    );
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(out)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub async fn run(command: &Command) -> Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("PIPE_STORAGE_LAB")
            .ok_or_else(|| anyhow::anyhow!("set PIPE_STORAGE_LAB to a private lab directory"))?,
    );
    match command {
        Command::NodeInit {
            authority,
            capacity,
        } => peer::init(&dir, load(authority)?, *capacity),
        Command::NodeServe => peer::serve(dir).await,
        Command::Init { kit } => {
            let material = Kit::new()?;
            persist(kit, &encoded(&material)?, false)?;
            persist(
                &dir.join("keys"),
                &encoded(&material.identity.keys())?,
                false,
            )
        }
        Command::Recover { kit } => {
            let material = Kit::open(kit, &load(&dir.join("keys"))?)?;
            persist(&dir.join("device"), &encoded(&material)?, false)
        }
        _ => {
            let access: Access = load(&dir.join("access"))?;
            let kit = Kit::open(&dir.join("device"), &load(&dir.join("keys"))?)?;
            match command {
                Command::Upload { source } => {
                    let m = prepare(&dir, &kit, source)?;
                    eprintln!("transfer {}", m.version.id);
                    upload(&access, &dir, &kit, &m.version.id).await
                }
                Command::RenewUpload { id } => {
                    bytes32(id)?;
                    let Reply::Renewed(until) = access
                        .request(Request::Renew {
                            id: id.clone(),
                            until: now() + WINDOW,
                        })
                        .await?
                    else {
                        anyhow::bail!("renewal failed")
                    };
                    println!("{until}");
                    Ok(())
                }
                Command::AbortUpload { id } => {
                    bytes32(id)?;
                    ensure!(
                        matches!(
                            access.request(Request::Abort(id.clone())).await?,
                            Reply::CleanupQueued
                        ),
                        "cancellation failed"
                    );
                    discard_journal(&dir, &kit, id)?;
                    println!("Cancelled {id}. Check status for outstanding peer cleanup.");
                    Ok(())
                }
                Command::ResumeUpload { id } => upload(&access, &dir, &kit, id).await,
                Command::List { search } => list(&access, &kit, search.as_deref()).await,
                Command::Download {
                    id,
                    destination,
                    range,
                } => download(&access, &kit, id, destination, *range).await,
                Command::Status => {
                    println!(
                        "{}",
                        serde_json::to_string(&access.request(Request::Status).await?)?
                    );
                    Ok(())
                }
                _ => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn damaged_kit_rejected_before_use() -> Result<()> {
        let mut kit = Kit::new()?;
        let keys = kit.identity.keys();
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kit");
        kit.master[0] ^= 1;
        persist(&path, &encoded(&kit)?, false)?;
        assert!(Kit::open(&path, &keys).is_err());
        Ok(())
    }
    #[test]
    fn binding_and_corruption() -> Result<()> {
        let v = Version {
            file: "11".repeat(32),
            id: "22".repeat(32),
            size: 12,
            root: String::new(),
        };
        let mut c = crypt(&[4; 32], &nonce(0), &v.aad(0), b"private data", true)?;
        assert_eq!(
            hex::encode(&c),
            "006e4501e9922543bea9228f053f0cbbf75cdee080d296aacc87dd67"
        );
        assert!(crypt(&[5; 32], &nonce(0), &v.aad(0), &c, false).is_err());
        assert!(crypt(&[4; 32], &nonce(0), &v.aad(1), &c, false).is_err());
        assert!(crypt(&[4; 32], &nonce(0), &v.aad(0), &c[1..], false).is_err());
        c[0] ^= 1;
        assert!(crypt(&[4; 32], &nonce(0), &v.aad(0), &c, false).is_err());
        Ok(())
    }
}
