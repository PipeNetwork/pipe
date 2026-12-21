use super::*;
use clap::{Subcommand, ValueEnum};
use std::{net::SocketAddr, time::Duration};
use tokio_util::sync::CancellationToken;

#[derive(Subcommand, Debug)]
pub enum NodeCommands {
    /// Dedicated private storage, independent of model and cache capacity.
    Storage {
        #[command(subcommand)]
        command: Storage,
    },
}
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Storage,
    Auditor,
    /// Dedicated ciphertext forwarding only. Cannot share a storage or auditor identity.
    Relay,
}

fn bytes(value: &str) -> Result<u64> {
    let n = value.bytes().take_while(u8::is_ascii_digit).count();
    let factor: u64 = match &value[n..] {
        "" | "B" => 1,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        _ => anyhow::bail!("use bytes, MB, GB, TB, MiB, GiB or TiB"),
    };
    let amount = value[..n]
        .parse::<u64>()?
        .checked_mul(factor)
        .context("capacity overflow")?;
    ensure!(
        (MIN_CAPACITY..=MAX_CAPACITY).contains(&amount),
        "unsupported node capacity"
    );
    Ok(amount)
}

#[derive(Subcommand, Debug)]
pub enum Storage {
    /// Report format support offline without loading any profile.
    Compatibility,
    /// Create the dedicated store and register this address and identity.
    Enable {
        #[arg(long,value_parser=bytes)]
        capacity: u64,
        /// Initialize the local store without contacting the control plane.
        #[arg(long)]
        prepare_only: bool,
        #[arg(long)]
        address: SocketAddr,
        #[arg(long)]
        coordinator: String,
        #[arg(long, value_enum, value_delimiter = ',', default_value = "storage")]
        roles: Vec<Role>,
        /// Bind the advertised port on every local interface behind a NAT.
        #[arg(long)]
        any_interface: bool,
        /// Offer browser DataChannels on the next UDP port.
        #[arg(long)]
        webrtc: bool,
        /// Dedicated relay only. Serve WebRTC over passive ICE-TCP instead
        /// of UDP. Port 8443 maps to TCP 443, 443 to 8443, others to port+1.
        #[arg(long, conflicts_with = "webrtc")]
        webrtc_tcp: bool,
    },
    /// Retry candidate registration without changing the identity.
    Register,
    /// Import independent, signed qualification evidence.
    Qualify {
        peer: PathBuf,
    },
    /// Run the transfer listener, heartbeat, scrubber and assignment worker.
    Serve,
    Status,
    Health,
    /// Shadow activity only. Settlement is disabled.
    Earnings,
    /// Decline new placements and request replication elsewhere.
    Drain,
    /// Stop participation only after all retained data has been released.
    Disable,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    realm: Id,
    authority: Id,
    anchor: Id,
    node: Node,
    listen: SocketAddr,
    coordinator: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Health {
    at: u64,
    policy: Id,
    qualified_until: u64,
    live: bool,
    drain: bool,
    stats: Stats,
}

fn read_config(dir: &Path) -> Result<Config> {
    Ok(serde_json::from_slice(&protected_file(
        &dir.join("node.json"),
        16384,
        true,
    )?)?)
}
fn registered(dir: &Path, cfg: &Config, p: &Policy) -> Result<Peer> {
    let peer: Peer = serde_json::from_slice(&protected_file(
        &dir.join("qualification.json"),
        32768,
        true,
    )?)?;
    ensure!(p.anchor()? == cfg.anchor, "unexpected policy anchor");
    p.verify(&peer, now())?;
    ensure!(peer.node == cfg.node, "evidence applies to another node");
    Ok(peer)
}
// Atomic policy and qualification replacements are the only reload inputs.
// A stale or revoked review shuts down listeners. A changed endpoint still
// requires a drain and fresh identity. New work never crosses a refresh.
async fn refresh(
    dir: &Path,
    cfg: &Config,
    current: Id,
    peer: &Peer,
) -> Result<(Arc<Policy>, Peer)> {
    let mut last = None;
    loop {
        let evidence = dir.join("qualification.json");
        let update = tokio::task::spawn_blocking(move || -> Result<_> {
            let raw = protected_file(&policy_path()?, 4 * 1024 * 1024, false)?;
            let proof = protected_file(&evidence, 32768, true)?;
            let stamp = (Id::digest(&raw), Id::digest(&proof));
            if Some(stamp) == last {
                return Ok(None);
            }
            let p: Policy = serde_json::from_slice(&raw)?;
            let e: Peer = serde_json::from_slice(&proof)?;
            p.check(now())?;
            p.verify(&e, now())?;
            let digest = p.snapshot()?;
            Ok(Some((stamp, digest, p, e)))
        })
        .await??;
        if let Some((stamp, digest, p, e)) = update {
            if digest != current || &e != peer {
                let (a, b) = (&e.assessment, &peer.assessment);
                ensure!(
                    p.anchor()? == cfg.anchor
                        && e.node == cfg.node
                        && a.issued >= b.issued
                        && a.expires >= b.expires
                        && a.operator == b.operator
                        && a.network == b.network
                        && a.region == b.region
                        && a.provider == b.provider
                        && a.asn == b.asn
                        && a.risk_group == b.risk_group,
                    "incompatible network review"
                );
                record_policy(dir, &p)?;
                return Ok((Arc::new(p), e));
            }
            last = Some(stamp);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
fn stopped(dir: &Path) -> bool {
    dir.join("disabled").try_exists().unwrap_or(true)
}

async fn establish(dir: &Path, cfg: &Config, key: &Identity, control: &Control) -> Result<()> {
    let result = control
        .node(
            key,
            NodeCall::Register {
                node: cfg.node.clone(),
            },
        )
        .await?;
    if let Reply::Admitted(peer) = result {
        let p = control.policy();
        ensure!(
            p.open_enrollment() && p.anchor()? == cfg.anchor && peer.node == cfg.node,
            "wrong address admission"
        );
        p.verify(&peer, now())?;
        crate::keyring::atomic_private_write(
            &dir.join("qualification.json"),
            &serde_json::to_vec(&peer)?,
        )?;
        return print(&json!({"node":peer.id(),"qualified_until":peer.assessment.expires}));
    }
    ensure!(
        matches!(result, Reply::Candidate | Reply::Qualified)
            && !control.policy().open_enrollment(),
        "registration refused"
    );
    print(
        &json!({"node":cfg.node.keys.ed,"registration":result,"descriptor":dir.join("descriptor.json")}),
    )
}

async fn renew_admission(
    dir: &Path,
    cfg: &Config,
    key: &Identity,
    control: &Control,
    expires: u64,
) -> Result<()> {
    loop {
        let left = expires.saturating_sub(now());
        ensure!(left > 0, "address admission expired");
        tokio::time::sleep(Duration::from_secs(left.saturating_sub(900).max(30))).await;
        if expires > now() + 30 && establish(dir, cfg, key, control).await.is_ok() {
            // A newer credential is picked up by refresh() after atomic replacement.
            std::future::pending::<()>().await;
        }
    }
}

async fn shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {_=term.recv()=>(),_=tokio::signal::ctrl_c()=>()}
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

pub async fn node(cmd: &NodeCommands) -> Result<()> {
    let NodeCommands::Storage { command } = cmd;
    if matches!(command, Storage::Compatibility) {
        return print(&json!({"private_storage_v1":true}));
    }
    let dir = home()?.join("node");
    if let Storage::Enable {
        capacity,
        prepare_only,
        address,
        coordinator,
        roles,
        any_interface,
        webrtc,
        webrtc_tcp,
    } = command
    {
        let p = policy()?;
        let c = Control::new(p.clone(), coordinator)?;
        directory(&dir)?;
        ensure!(
            std::fs::read_dir(&dir)?.next().is_none(),
            "storage home already initialized; use register or serve"
        );
        let mut seed = Zeroizing::new([0u8; 96]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *seed);
        let key = Identity::from_seed(&seed[..64])?;
        let node = Node {
            keys: key.keys(),
            tls: cert_pin(seed[64..].try_into()?)?,
            address: *address,
            generation: 1,
            capacity: *capacity,
            storage: roles.contains(&Role::Storage),
            auditor: roles.contains(&Role::Auditor),
            relay: roles.contains(&Role::Relay),
            webrtc: *webrtc || *webrtc_tcp,
            rtc_tcp: *webrtc_tcp,
        };
        ensure!(
            !node.webrtc || node.storage || node.relay,
            "WebRTC requires storage or a dedicated relay"
        );
        p.check_candidate(&node, now())?;
        let listen = if *any_interface {
            ensure!(
                p.network == Network::Public,
                "test listeners are loopback only"
            );
            SocketAddr::new(
                if address.is_ipv4() {
                    std::net::Ipv4Addr::UNSPECIFIED.into()
                } else {
                    std::net::Ipv6Addr::UNSPECIFIED.into()
                },
                address.port(),
            )
        } else {
            *address
        };
        let cfg = Config {
            realm: p.realm,
            authority: p.authority.ed,
            anchor: p.anchor()?,
            node,
            coordinator: coordinator.clone(),
            listen,
        };
        drop(Store::open(&dir, p.realm, &cfg.node, true)?);
        new_file(&dir.join("identity.seed"), &*seed)?;
        new_file(
            &dir.join("descriptor.json"),
            &serde_json::to_vec(&cfg.node)?,
        )?;
        new_file(&dir.join("node.json"), &serde_json::to_vec(&cfg)?)?;
        record_policy(&dir, &p)?;
        if *prepare_only {
            return print(&json!({"node":cfg.node.keys.ed,"prepared":true}));
        }
        return establish(&dir, &cfg, &key, &c).await;
    }
    let cfg = read_config(&dir)?;
    let peer_id = cfg.node.keys.ed;
    if matches!(command, Storage::Status | Storage::Health) {
        let mut health = None;
        if dir.join("health.json").try_exists()? {
            let state: Signed<Health> =
                serde_json::from_slice(&protected_file(&dir.join("health.json"), 16384, true)?)?;
            state.verify(&cfg.node.keys, "local-health", cfg.realm)?;
            health = Some(state.body);
        }
        let review = policy()
            .and_then(|p| {
                Ok((
                    p.snapshot()?,
                    registered(&dir, &cfg, &p)?.assessment.expires,
                ))
            })
            .ok();
        let qualified = review.is_some();
        let live = !stopped(&dir)
            && qualified
            && health.as_ref().is_some_and(|h| {
                h.at.abs_diff(now()) < SUSPECT
                    && h.live
                    && Some((h.policy, h.qualified_until)) == review
            });
        print(
            &json!({"node":peer_id,"qualified":qualified,"live":live,"disabled":stopped(&dir),
          "draining":dir.join("drain").try_exists()?,"telemetry":health,"capacity":cfg.node.capacity,"settlement":false}),
        )?;
        ensure!(
            !matches!(command, Storage::Health) || live,
            "node is not ready"
        );
        return Ok(());
    }
    ensure!(!stopped(&dir), "node disabled; retained data is preserved");
    let p = policy()?;
    ensure!(
        cfg.realm == p.realm && cfg.authority == p.authority.ed && cfg.anchor == p.anchor()?,
        "policy changed authority or network"
    );
    p.check_candidate(&cfg.node, now())?;
    record_policy(&dir, &p)?;
    let c = Control::new(p.clone(), &cfg.coordinator)?;
    let seed = protected_file(&dir.join("identity.seed"), 96, true)?;
    ensure!(seed.len() == 96, "invalid node credentials");
    let key = Arc::new(Identity::from_seed(&seed[..64])?);
    let tls = seed[64..].try_into()?;
    ensure!(
        key.keys() == cfg.node.keys && cert_pin(tls)? == cfg.node.tls,
        "unbound local identity"
    );
    match command {
        Storage::Register => establish(&dir, &cfg, &key, &c).await,
        Storage::Qualify { peer } => {
            let evidence: Peer = serde_json::from_slice(&protected_file(peer, 32768, false)?)?;
            p.verify(&evidence, now())?;
            ensure!(evidence.node == cfg.node, "wrong evidence");
            let reply = c
                .node(
                    &key,
                    NodeCall::Qualify {
                        peer: Box::new(evidence.clone()),
                    },
                )
                .await?;
            ensure!(matches!(reply, Reply::Qualified), "qualification denied");
            crate::keyring::atomic_private_write(
                &dir.join("qualification.json"),
                &serde_json::to_vec(&evidence)?,
            )?;
            print(&json!({"node":peer_id,"qualified_until":evidence.assessment.expires}))
        }
        Storage::Drain | Storage::Disable => {
            let disable = matches!(command, Storage::Disable);
            crate::keyring::atomic_private_write(&dir.join("drain"), b"draining\n")?;
            let _lock = if disable {
                let store = Store::open(&dir, cfg.realm, &cfg.node, false)
                    .context("stop the node before disabling")?;
                ensure!(
                    store.stats()?.versions == 0,
                    "node retains data; continue serving while draining"
                );
                Some(store)
            } else {
                None
            };
            ensure!(
                matches!(
                    c.node(
                        &key,
                        NodeCall::Heartbeat {
                            health: None,
                            generation: cfg.node.generation,
                            free: 0,
                            drain: true
                        }
                    )
                    .await?,
                    Reply::Accepted
                ),
                "drain not confirmed"
            );
            let Reply::Statement(s) = c.node(&key, NodeCall::Statement).await? else {
                anyhow::bail!("statement unavailable")
            };
            ensure!(s.draining, "drain not recorded");
            if disable {
                ensure!(
                    s.retentions == 0 && s.held == 0,
                    "active commitments remain"
                );
                new_file(&dir.join("disabled"), b"disabled\n")?;
            }
            print(&json!({"draining":true,"disabled":disable,"retentions":s.retentions}))
        }
        Storage::Earnings => {
            let Reply::Statement(s) = c.node(&key, NodeCall::Statement).await? else {
                anyhow::bail!("statement unavailable")
            };
            print(&json!({"shadow":s,"settlement":false}))
        }
        Storage::Serve => {
            let db = Arc::new(Store::open(&dir, cfg.realm, &cfg.node, false)?);
            if p.open_enrollment() {
                establish(&dir, &cfg, &key, &c).await?;
            }
            let mut peer = registered(&dir, &cfg, &p)?;
            let mut current = p;
            let mut control = c;
            let mut restarting = false;
            loop {
                let digest = current.snapshot()?;
                let qualified_until = peer.assessment.expires;
                let stop = CancellationToken::new();
                let service = Service::new(current.clone(), key.clone(), peer.clone(), db.clone())?;
                let mut attempts = if restarting { 50 } else { 0 };
                let (ep, quic) = loop {
                    match service.bind_with_return_path(tls, cfg.listen) {
                        Ok(ep) => break ep,
                        Err(e)
                            if attempts > 0
                                && e.downcast_ref::<std::io::Error>()
                                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                        {
                            attempts -= 1;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        Err(e) => return Err(e),
                    }
                };
                let status = |stats, drain, live| {
                    let record = Signed::issue(
                        &key,
                        "local-health",
                        cfg.realm,
                        Health {
                            at: now(),
                            policy: digest,
                            qualified_until,
                            stats,
                            live,
                            drain,
                        },
                    )?;
                    crate::keyring::atomic_private_write(
                        &dir.join("health.json"),
                        &serde_json::to_vec(&record)?,
                    )
                };
                let drain = || dir.join("drain").try_exists().unwrap_or(true);
                let mut listener = tokio::spawn(service.clone().serve(ep, stop.clone()));
                let result = tokio::select! {
                    r=&mut listener=> r.map_err(anyhow::Error::from).and_then(|r|r).map(|_|None),
                    r=service.clone().serve_relay(tls,cfg.listen,stop.clone())=>r.map(|_|None),
                    r=service.clone().serve_webrtc(control.clone(),cfg.listen,quic,stop.clone())=>r.map(|_|None),
                    r=service.clone().agent(control.clone(),stop.clone(),drain,status)=>r.map(|_|None),
                    r=refresh(&dir,&cfg,digest,&peer)=>r.map(Some),
                    r=renew_admission(&dir,&cfg,&key,&control,qualified_until),if current.open_enrollment()=>r.map(|_|None),
                    _=shutdown()=>Ok(None)
                };
                stop.cancel();
                if !listener.is_finished()
                    && tokio::time::timeout(Duration::from_secs(5), &mut listener)
                        .await
                        .is_err()
                {
                    listener.abort();
                    let _ = listener.await;
                }
                status(db.stats()?, drain(), false)?;
                let Some((new_policy, new_peer)) = result? else {
                    return Ok(());
                };
                control = Control::new(new_policy.clone(), &cfg.coordinator)?;
                peer = new_peer;
                current = new_policy;
                restarting = true;
            }
        }
        _ => unreachable!(),
    }
}
