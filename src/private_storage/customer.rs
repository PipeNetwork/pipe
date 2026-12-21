use super::*;
use crate::auth::ControlClient;
use clap::Subcommand;
use std::time::Duration;

#[async_trait::async_trait]
impl Account for ControlClient {
    fn owner(&self) -> Result<Id> {
        Ok(Id::digest(self.current_wallet()?.as_bytes()))
    }
    fn origin(&self) -> &str {
        &self.profile.control_api_url
    }
    async fn token(&self, refresh: bool) -> Result<Zeroizing<String>> {
        ensure!(
            std::env::var_os("PIPE_CLI_TOKEN").is_none(),
            "private storage requires a customer login"
        );
        if refresh {
            self.refresh().await?;
        }
        let session = self.session()?.context("run pipe auth login")?;
        Ok(Zeroizing::new(session.access_token.clone()))
    }
}

#[derive(Subcommand, Debug)]
pub enum Recovery {
    /// Generate a customer-controlled kit before first enrollment.
    Export { destination: PathBuf },
}
#[derive(Subcommand, Debug)]
pub enum Pair {
    /// On a clean device, save a short-lived public request and show its code.
    Request { destination: PathBuf },
    /// On a kit-enrolled device, verify the request code and save an encrypted approval.
    Approve {
        request: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        confirm: Option<String>,
    },
    /// On the requesting device, confirm the approval code and enroll.
    Accept {
        approval: PathBuf,
        #[arg(long)]
        confirm: Option<String>,
    },
}

#[derive(clap::Args, Debug)]
pub struct Enrollment {
    /// Saved recovery kit. Keep it separate from the device vault.
    #[arg(long)]
    kit: PathBuf,
    /// Last 12 characters of the saved kit. Never paste the secret here.
    #[arg(long)]
    confirm: Option<String>,
}
#[derive(Subcommand, Debug)]
pub enum Migration {
    /// Prepare an offline review of an approved customer-side original.
    Request {
        source: PathBuf,
        #[arg(long)]
        record: Id,
        #[arg(long)]
        host: Id,
        #[arg(long)]
        request: PathBuf,
    },
    /// Import a reviewed original and verify an authenticated readback.
    Apply {
        source: PathBuf,
        #[arg(long)]
        permit: PathBuf,
        /// Exact digest from the independently reviewed import request.
        #[arg(long)]
        confirm: Id,
        #[arg(long)]
        path: String,
        #[arg(long)]
        receipt: PathBuf,
    },
}
#[derive(Subcommand, Debug)]
pub enum CustomerCommands {
    /// Authorize private device operations and reads with a customer session.
    Login {
        #[arg(long)]
        no_browser: bool,
    },
    /// Create an encrypted drive and enroll this device.
    Init(Enrollment),
    /// Authorize a clean device from the customer recovery kit.
    Recover(Enrollment),
    /// Revoke all earlier devices and advance the encryption epoch.
    Rotate(Enrollment),
    /// Generate and save a recovery kit before creating a drive.
    Recovery {
        #[command(subcommand)]
        command: Recovery,
    },
    /// Show current private storage utilization and availability.
    Status,
    /// Show this drive's active devices and how they were enrolled.
    Devices,
    /// Link a device using customer-carried files and separately compared codes.
    Pair {
        #[command(subcommand)]
        command: Pair,
    },
    /// Migrate one isolated legacy export on an approved customer device.
    Migrate {
        #[command(subcommand)]
        command: Migration,
    },
    /// Encrypt a file or folder and send only ciphertext directly to a node.
    Upload {
        source: PathBuf,
        #[arg(long)]
        recursive: bool,
        #[arg(long)]
        path: Option<String>,
    },
    /// Find encrypted journals on this device, including interrupted uploads.
    Pending {
        /// Continue after the last version ID on the preceding page.
        #[arg(long)]
        after: Option<Id>,
    },
    /// Continue an encrypted upload from this device's local journal.
    Resume { id: Id },
    /// Extend the deadline of an uncommitted upload.
    Renew { id: Id },
    /// Cancel a pending upload and remove its local journal.
    Abort { id: Id },
    /// Retrieve and verify a file or byte range at a new path.
    Download {
        id: Id,
        destination: PathBuf,
        #[arg(long, value_name = "bytes=START-END")]
        range: Option<String>,
    },
    /// List encrypted entries, decrypting names locally.
    List {
        #[arg(default_value = "/")]
        prefix: String,
    },
    /// Search private file names on this device.
    Search { query: String },
    /// Show the verified manifest and replica status.
    Inspect {
        id: Id,
        #[arg(long)]
        export: Option<PathBuf>,
    },
    /// Change the encrypted path without moving file contents.
    #[command(visible_alias = "move")]
    Rename {
        id: Id,
        path: String,
        /// Head returned by list or inspect for optimistic concurrency.
        #[arg(long)]
        expected: Option<Id>,
    },
    /// List up to eight superseded holders awaiting release.
    Surplus { id: Id },
    /// Verify three other peers directly and request release on one superseded node.
    ReleaseExtra {
        id: Id,
        #[arg(long)]
        node: Id,
        #[arg(long)]
        kit: PathBuf,
    },
    /// Authorize permanent retirement of an immutable version.
    Delete {
        id: Id,
        #[arg(long)]
        kit: PathBuf,
    },
}
impl CustomerCommands {
    pub fn destructive(&self) -> bool {
        matches!(
            self,
            Self::Delete { .. }
                | Self::ReleaseExtra { .. }
                | Self::Rename { .. }
                | Self::Abort { .. }
                | Self::Rotate(_)
        )
    }
}

fn open_kit(path: &Path) -> Result<Kit> {
    let bytes = protected_file(path, 1024, true)?;
    Kit::parse(std::str::from_utf8(&bytes)?)
}
fn password(a: &ControlClient, realm: Id, create: bool) -> Result<Zeroizing<Vec<u8>>> {
    // Headless devices may bring an independent OS-managed credential.
    if let Some(file) = std::env::var_os("PIPE_STORAGE_PASSPHRASE_FILE") {
        let file = local::canonical_profile_path(Path::new(&file))?;
        ensure!(
            !file.starts_with(home()?.canonicalize()?)
                && !file.starts_with(a.secrets.credential_directory().canonicalize()?),
            "select an absolute vault credential outside both profiles"
        );
        let mut bytes = protected_file(&file, 1026, true)?;
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        ensure!(
            (12..=1024).contains(&bytes.len()),
            "invalid vault password length"
        );
        return Ok(bytes);
    }
    let label = format!("private-v1-{}-{}", realm, a.owner()?);
    if let Some(entry) = a.secrets.storage_keychain(&label)? {
        let unavailable = || anyhow::anyhow!("private device keychain unavailable");
        let key = match entry.get_password() {
            Ok(existing) => Zeroizing::new(existing.into_bytes()),
            Err(keyring::Error::NoEntry) if create => {
                let fresh = Zeroizing::new(hex::encode(Id::random().0));
                entry.set_password(&fresh).map_err(|_| unavailable())?;
                let stored = Zeroizing::new(
                    entry
                        .get_password()
                        .map_err(|_| unavailable())?
                        .into_bytes(),
                );
                ensure!(
                    stored.as_slice() == fresh.as_bytes(),
                    "keychain did not retain the device key"
                );
                stored
            }
            Err(_) => return Err(unavailable()),
        };
        ensure!(
            key.len() == 64 && key.iter().all(u8::is_ascii_hexdigit),
            "invalid keychain item"
        );
        return Ok(key);
    }
    crate::output::require_input()
        .context("set PIPE_STORAGE_PASSPHRASE_FILE to an external owner-only vault credential")?;
    let pass =
        Zeroizing::new(rpassword::prompt_password("Private drive passphrase: ")?.into_bytes());
    ensure!(
        (12..=1024).contains(&pass.len()),
        "use a private drive passphrase of 12 to 1024 bytes"
    );
    if create {
        let confirm = Zeroizing::new(
            rpassword::prompt_password("Repeat private drive passphrase: ")?.into_bytes(),
        );
        ensure!(pass == confirm, "private drive passphrases do not match");
    }
    Ok(pass)
}
fn span(spec: Option<&str>, size: u64) -> Result<std::ops::Range<u64>> {
    let Some(spec) = spec else { return Ok(0..size) };
    let (first, last) = spec
        .strip_prefix("bytes=")
        .and_then(|s| s.split_once('-'))
        .context("use bytes=START-END")?;
    if first.is_empty() {
        let n = last.parse::<u64>()?;
        ensure!(size > 0 && n > 0, "unsatisfiable suffix");
        return Ok(size.saturating_sub(n)..size);
    }
    let a = first.parse::<u64>()?;
    let z = if last.is_empty() {
        size
    } else {
        last.parse::<u64>()?.saturating_add(1).min(size)
    };
    ensure!(a < z, "unsatisfiable range");
    Ok(a..z)
}

async fn enroll(
    c: &Control,
    a: &ControlClient,
    dir: &Path,
    mode: EnrollMode,
    args: Enrollment,
) -> Result<()> {
    let kit = open_kit(&args.kit)?;
    ensure!(
        kit.owner == a.owner()? && kit.realm == c.policy().realm,
        "recovery kit belongs to another account"
    );
    let code = match args.confirm {
        Some(s) => s,
        None => {
            crate::output::require_input()?;
            rpassword::prompt_password("Last 12 characters of saved recovery kit: ")?
        }
    };
    ensure!(
        code.len() == 12 && kit.encode().ends_with(&code),
        "incorrect kit confirmation"
    );
    let vault = dir.join("device.bin");
    let rotate = mode == EnrollMode::Rotate;
    ensure!(
        rotate || !vault.try_exists()?,
        "a device is already present"
    );
    let name = match mode {
        EnrollMode::Create => "initial",
        EnrollMode::Recover => "recover",
        EnrollMode::Rotate => "rotation",
    };
    let temp = dir.join(format!("{name}.pending"));
    let pw = password(a, kit.realm, !vault.try_exists()?)?;
    let device = if temp.try_exists()? {
        Credentials::unlock(&protected_file(&temp, 65536, true)?, &pw)?
    } else {
        let device = kit.prepare(c, a, mode, &code).await?;
        new_file(&temp, &device.protect(&pw)?)?;
        device
    };
    ensure!(
        device.drive() == &kit.drive()? && device.realm() == kit.realm,
        "pending device belongs to another drive"
    );
    device.enroll(c, a, rotate).await?;
    crate::keyring::atomic_private_write(&vault, &protected_file(&temp, 65536, true)?)?;
    std::fs::remove_file(&temp)?;
    print(
        &json!({"drive":device.certificate().body.drive,"device":device.certificate().body.keys.ed,"epoch":device.certificate().body.epoch}),
    )
}

async fn pairing(c: &Control, a: &ControlClient, dir: &Path, cmd: Pair) -> Result<()> {
    let realm = c.policy().realm;
    let owner = a.owner()?;
    let vault = dir.join("device.bin");
    let pending = dir.join("pairing.bin");
    let confirm = |code: Option<String>| -> Result<String> {
        let value = match code {
            Some(v) => v,
            None => {
                crate::output::require_input()?;
                rpassword::prompt_password(
                    "Enter the 24-character code shown on the other device: ",
                )?
            }
        };
        ensure!(
            value.len() == 24 && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid pairing code"
        );
        Ok(value)
    };
    let save = |path: &Path, data: PairFile| -> Result<()> {
        new_file(path, &data.bytes)?;
        print(&json!({"saved":true,"compare_on_other_device":data.code,"expires":data.expires}))
    };
    match cmd {
        Pair::Request { destination } => {
            ensure!(!vault.try_exists()?, "request pairing on a clean device");
            let pw = password(a, realm, true)?;
            let invitation = Pairing::new(realm, owner);
            let public = invitation.request()?;
            ensure!(!destination.try_exists()?, "request file already exists");
            crate::keyring::atomic_private_write(&pending, &invitation.protect(&pw)?)?;
            save(&destination, public)
        }
        Pair::Approve {
            request,
            destination,
            confirm: code,
        } => {
            let proof = protected_file(&request, MAX_PAIR_FILE as u64, false)?;
            let device = Credentials::unlock(
                &protected_file(&vault, 65536, true)?,
                &password(a, realm, false)?,
            )?;
            let approval = device
                .approve_pairing(c, a, &proof, &confirm(code)?)
                .await?;
            save(&destination, approval)
        }
        Pair::Accept {
            approval,
            confirm: code,
        } => {
            ensure!(!vault.try_exists()?, "a device is already present");
            let pw = password(a, realm, false)?;
            let file = protected_file(&approval, MAX_PAIR_FILE as u64, false)?;
            let code = confirm(code)?;
            let fingerprint = Id::digest(&file);
            let temp = dir.join(format!("pair-{fingerprint}.pending"));
            let device = if temp.try_exists()? {
                let staged = Credentials::unlock(&protected_file(&temp, 65536, true)?, &pw)?;
                staged.check_pairing(&file, &code)?;
                staged
            } else {
                let invite =
                    Pairing::unlock(&protected_file(&pending, 512, true)?, &pw, realm, owner)?;
                let d = invite.accept(&file, &code)?;
                new_file(&temp, &d.protect(&pw)?)?;
                d
            };
            ensure!(
                device.certificate().body.issuer.is_some(),
                "missing pairing authorization"
            );
            device.enroll(c, a, false).await?;
            new_file(&vault, &protected_file(&temp, 65536, true)?)?;
            std::fs::remove_file(temp)?;
            if pending.try_exists()? {
                std::fs::remove_file(pending)?;
            }
            print(
                &json!({"drive":device.certificate().body.drive,"device":device.certificate().body.keys.ed,"epoch":device.certificate().body.epoch,"paired":true}),
            )
        }
    }
}

async fn push(client: &Client, dir: &Path, j: Arc<Journal>, tx: &Transfer) -> Result<Status> {
    let version = j.version().id;
    let result = client
        .upload(j, tx, Duration::from_secs(3600))
        .await
        .with_context(|| {
            format!("transfer {version} is incomplete; inspect its state before resuming")
        })?;
    if result.copies < 3 {
        eprintln!("Only one storage node has acknowledged this file. Keep your original until three copies are verified.");
    }
    std::fs::remove_file(Journal::location(dir, version))?;
    Ok(result)
}

async fn migration(
    client: &Client,
    p: &Policy,
    dir: &Path,
    cmd: Migration,
    tx: &Transfer,
) -> Result<()> {
    match cmd {
        Migration::Request {
            source,
            record,
            host,
            request,
        } => {
            let plan = client.plan_import(source, record, host, tx.clone()).await?;
            let review = plan.review(p, now())?;
            new_file(&request, &serde_json::to_vec(&plan)?)?;
            print(
                &json!({"review":review,"version":plan.version(p.realm)?,"size":plan.size,"expires":plan.expires}),
            )
        }
        Migration::Apply {
            source,
            permit,
            confirm,
            path,
            receipt,
        } => {
            let permit: RestorePermit =
                serde_json::from_slice(&protected_file(&permit, 32768, true)?)?;
            ensure!(permit.check(p, now())? == confirm, "wrong review digest");
            let journal_dir = dir.join("imports");
            directory(&journal_dir)?;
            let prior = if receipt.try_exists()? {
                let result: RestoreReceipt =
                    serde_json::from_slice(&protected_file(&receipt, 65536, true)?)?;
                result.check(p, &permit, now())?;
                Some(result)
            } else {
                None
            };
            let statement = client
                .import(
                    Import {
                        permit: permit.clone(),
                        confirm,
                        source,
                        destination: path,
                        journal_dir,
                    },
                    tx,
                )
                .await?;
            let result = RestoreReceipt {
                statement,
                drive: client.device().drive().clone(),
                device: client.device().certificate().clone(),
            };
            result.check(p, &permit, now())?;
            let proof = &result.statement.body;
            if let Some(previous) = prior {
                ensure!(
                    previous.statement.body.root == proof.root,
                    "conflicting reconciliation"
                );
            } else {
                new_file(&receipt, &serde_json::to_vec(&result)?)?;
            }
            print(
                &json!({"version":proof.version,"root":proof.root,"copies":proof.copies,"reconciled":true}),
            )
        }
    }
}

fn check_upload_source(source: &Path) -> Result<()> {
    let source = source.canonicalize()?;
    let state = home()?.canonicalize()?;
    ensure!(
        !state.starts_with(&source) && !source.starts_with(&state),
        "keep the private storage profile outside uploads"
    );
    if let Some(path) = std::env::var_os("PIPE_STORAGE_PASSPHRASE_FILE") {
        ensure!(
            !PathBuf::from(path).canonicalize()?.starts_with(&source),
            "keep the vault credential outside uploads"
        );
    }
    Ok(())
}

async fn upload_path(
    client: &Client,
    dir: &Path,
    file: &Path,
    path: String,
    tx: &Transfer,
) -> Result<Status> {
    ensure!(
        file.symlink_metadata()?.is_file(),
        "only regular files can be uploaded"
    );
    check_upload_source(file)?;
    let f = local::read_file(file, false)?;
    let size = f.metadata()?.len();
    let j = client
        .prepare(f, size, path, dir.to_owned(), tx.clone())
        .await?;
    push(client, dir, j, tx).await
}

pub async fn customer(a: ControlClient, cmd: CustomerCommands, json_output: bool) -> Result<()> {
    let p = policy()?;
    let coordinator = Control::new(p.clone(), a.origin())?;
    if let CustomerCommands::Login { no_browser } = &cmd {
        ensure!(
            std::env::var_os("PIPE_CLI_TOKEN").is_none(),
            "private storage requires a customer login"
        );
        let result = crate::device::login(
            &a,
            "Pipe private storage",
            "storage.read storage.write",
            *no_browser,
        )
        .await?;
        return crate::output::print(&result, json_output);
    }
    let owner = a.owner()?;
    let dir = home()?
        .join("devices")
        .join(p.realm.to_string())
        .join(owner.to_string());
    directory(&dir)?;
    record_policy(&dir, &p)?;
    let vault = dir.join("device.bin");
    use CustomerCommands::*;
    match cmd {
        Recovery {
            command: RecoveryCommand::Export { destination },
        } => {
            ensure!(
                !vault.try_exists()?,
                "the account root is offline; use the original kit"
            );
            let kit = Kit::generate(p.realm, owner);
            let binding = kit.drive()?;
            let mut path = destination
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()?;
            ensure!(
                !path.starts_with(home()?),
                "save the kit outside the storage home"
            );
            path.push(
                destination
                    .file_name()
                    .context("select a private recovery file")?,
            );
            new_file(&path, kit.encode().as_bytes())?;
            return print(
                &json!({"saved":true,"drive":binding.id(p.realm)?,"next":"Keep this file offline. Confirm the trailing code with pipe storage init --kit PATH."}),
            );
        }
        Pair { command } => return pairing(&coordinator, &a, &dir, command).await,
        Init(args) => return enroll(&coordinator, &a, &dir, EnrollMode::Create, args).await,
        Recover(args) => return enroll(&coordinator, &a, &dir, EnrollMode::Recover, args).await,
        Rotate(args) => return enroll(&coordinator, &a, &dir, EnrollMode::Rotate, args).await,
        _ => (),
    }
    if let Upload { source, .. } = &cmd {
        let profile = a.secrets.credential_directory().canonicalize()?;
        let selected = source.canonicalize()?;
        ensure!(
            !selected.starts_with(&profile) && !profile.starts_with(&selected),
            "keep the CLI session profile outside uploads"
        );
    }
    let data =
        protected_file(&vault, 65536, true).context("initialize or recover the drive first")?;
    let credentials = Credentials::unlock(&data, &password(&a, p.realm, false)?)?;
    let history = dir.join("history");
    directory(&history)?;
    let client = Client::new(coordinator, Arc::new(a), credentials)?
        .with_checkpoints(history)?
        .relay_only(match std::env::var("PIPE_STORAGE_RELAY_ONLY").as_deref() {
            Ok("1") => true,
            Ok("0") | Err(std::env::VarError::NotPresent) => false,
            _ => anyhow::bail!("PIPE_STORAGE_RELAY_ONLY must be 0 or 1"),
        });
    let tx = Transfer::new(move |p| {
        if !json_output {
            eprintln!(
                "{}  {:?}  {}/{} bytes  {}/3 replicas",
                p.transfer, p.stage, p.bytes, p.total, p.copies
            )
        }
    });
    let ctrl = tx.clone();
    let handle = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            ctrl.pause()
        }
    });
    let result = match cmd {
        Status => print(&client.usage().await?),
        Devices => {
            let devices = client.devices().await?;
            let list = devices
                .iter()
                .map(|c| {
                    json!({
                        "id": c.body.keys.ed,
                        "epoch": c.body.epoch,
                        "current": c.body == client.device().certificate().body,
                        "paired": c.body.issuer.is_some()
                    })
                })
                .collect::<Vec<_>>();
            print(&list)
        }
        Pending { after } => print(&Journal::pending(&dir, after, client.device())?),
        Resume { id } => {
            let j = Arc::new(Journal::open(&dir, id, client.device())?);
            print(&push(&client, &dir, j, &tx).await?)
        }
        Abort { id } => {
            let status = client.abort(id).await?;
            let file = Journal::location(&dir, id);
            if status.phase == Phase::Cancelled && file.try_exists()? {
                drop(Journal::open(&dir, id, client.device())?);
                std::fs::remove_file(file)?;
            }
            print(&status)
        }
        Renew { id } => print(&client.renew(id).await?),
        Surplus { id } => print(&client.surplus(id).await?),
        ReleaseExtra { id, node, kit } => {
            client
                .release_extra(id, node, &open_kit(&kit)?, &tx)
                .await?;
            print(&json!({"requested":true,"version":id,"node":node}))
        }
        Migrate { command } => migration(&client, &p, &dir, command, &tx).await,
        Upload {
            source,
            recursive,
            path,
        } => {
            let root = match path {
                Some(p) => p,
                None => {
                    let name = source
                        .file_name()
                        .and_then(|s| s.to_str())
                        .context("provide a UTF-8 path")?;
                    format!("/{name}")
                }
            };
            let mut result = vec![];
            if source.symlink_metadata()?.is_dir() {
                ensure!(recursive, "directory upload requires --recursive");
                let source = source.canonicalize()?;
                check_upload_source(&source)?;
                valid_path(&root)?;
                for item in walkdir::WalkDir::new(&source).follow_links(false) {
                    let item = item?;
                    if item.file_type().is_dir() {
                        continue;
                    }
                    ensure!(
                        item.file_type().is_file(),
                        "refusing symbolic link or special file"
                    );
                    let rel = item
                        .path()
                        .strip_prefix(&source)?
                        .to_str()
                        .context("invalid UTF-8 filename")?
                        .replace(std::path::MAIN_SEPARATOR, "/");
                    result.push(
                        upload_path(&client, &dir, item.path(), format!("{root}/{rel}"), &tx)
                            .await?,
                    );
                }
                print(&result)
            } else {
                print(&upload_path(&client, &dir, &source, root, &tx).await?)
            }
        }
        Inspect { id, export } => {
            let s = client.status(id).await?;
            if s.phase == Phase::Published {
                let e = client.manifest(id).await?;
                if let Some(path) = export {
                    new_file(&path, &serde_json::to_vec(&e)?)?;
                }
                print(&json!({"file":client.inspect(&e)?,"status":s}))
            } else {
                print(&s)
            }
        }
        Download {
            id,
            destination,
            range,
        } => {
            ensure!(!destination.try_exists()?, "destination exists");
            let e = client.manifest(id).await?;
            let span = span(range.as_deref(), e.manifest.body.version.size)?;
            let parent = destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let tmp = tempfile::NamedTempFile::new_in(parent)?;
            let mut out = tokio::fs::File::from_std(tmp.reopen()?);
            client.download(&e, span.clone(), &mut out, &tx).await?;
            out.sync_all().await?;
            drop(out);
            tmp.persist_noclobber(&destination).map_err(|e| e.error)?;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
            print(&json!({"verified":true,"id":id,"bytes":span.end-span.start}))
        }
        Rename { id, path, expected } => print(&client.rename(id, &path, expected).await?),
        Delete { id, kit } => print(&client.delete(id, &open_kit(&kit)?).await?),
        List { .. } | Search { .. } => {
            let mut after = None;
            let mut list = vec![];
            loop {
                let items = client.page(after).await?;
                let done = items.len() < PAGE_SIZE;
                for info in items {
                    after = Some(info.id);
                    let include = match &cmd {
                        List { prefix } => info.path.starts_with(prefix),
                        Search { query } => {
                            info.path.to_lowercase().contains(&query.to_lowercase())
                        }
                        _ => false,
                    };
                    if include {
                        list.push(info);
                    }
                }
                if done {
                    break;
                }
            }
            list.sort_by(|a, b| a.path.cmp(&b.path));
            print(&list)
        }
        _ => unreachable!(),
    };
    handle.abort();
    result
}
use self::Recovery as RecoveryCommand;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_ranges() {
        assert_eq!(span(Some("bytes=2-3"), 6).unwrap(), 2..4);
        assert_eq!(span(Some("bytes=2-"), 6).unwrap(), 2..6);
        assert_eq!(span(Some("bytes=-2"), 6).unwrap(), 4..6);
        assert!(span(Some("bytes=4-3"), 6).is_err());
        assert!(span(Some("bytes=3-9,11-15"), 16).is_err());
        assert!(span(Some("bytes=1-2"), 0).is_err());
    }
}
