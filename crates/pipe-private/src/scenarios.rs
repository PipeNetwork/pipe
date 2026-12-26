use super::*;
use std::{net::UdpSocket, sync::Arc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn identity() -> Arc<Identity> {
    Arc::new(Identity::from_seed(&*Identity::generate_seed()).unwrap())
}
struct NetworkFixture {
    authority: Arc<Identity>,
    witnesses: [Arc<Identity>; 2],
    p: Arc<Policy>,
}
struct Host {
    service: Arc<Service>,
    directory: TempDir,
    stop: tokio_util::sync::DropGuard,
    listeners: Vec<tokio::task::JoinHandle<Result<()>>>,
}
impl Host {
    /// `serve_relay` opens its TCP port in a task of its own. Until it has, connections are refused.
    async fn relay_listening(&self) -> Result<()> {
        let address = self.service.me.node.address;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while tokio::net::TcpStream::connect(address).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }
    async fn shutdown(self) -> Result<TempDir> {
        drop(self.stop);
        for listener in self.listeners {
            listener.await??;
        }
        drop(self.service);
        Ok(self.directory)
    }
}
impl NetworkFixture {
    fn new() -> Self {
        let authority = identity();
        let witnesses = [identity(), identity()];
        let p = Arc::new(Policy {
            realm: Id::random(),
            network: Network::Loopback,
            authority: authority.keys(),
            witnesses: witnesses
                .iter()
                .map(|k| Witness {
                    keys: k.keys(),
                    network: Id::random(),
                    operator: Id::random(),
                })
                .collect(),
            issued: now() - 1,
            expires: now() + 1800,
            allocations: vec![],
            denied: vec![],
            revoked: vec![],
            inventory: None,
            min_mbps: 50,
            min_uptime_ppm: 990000,
        });
        Self {
            authority,
            witnesses,
            p,
        }
    }
    fn attest(&self, node: Node) -> Result<Peer> {
        let a = Assessment {
            descriptor: node.fingerprint(self.p.realm)?,
            operator: Id::random(),
            network: Id::random(),
            asn: rand::random::<u32>().max(1),
            provider: Id::random(),
            region: Id::random(),
            risk_group: Id::random(),
            proven_bytes: node.capacity,
            non_gcp: true,
            restart: true,
            scrub: true,
            upload_mbps: 100,
            download_mbps: 100,
            uptime_ppm: 999999,
            evidence: Hash::digest(&Id::random().0),
            issued: now(),
            expires: now() + 1200,
        };
        let votes = self.witnesses.each_ref().map(|w| Vote {
            witness: w.id(),
            signature: w.sign("qualification", self.p.realm, &a).unwrap(),
        });
        Ok(Peer {
            node,
            assessment: a,
            votes: votes.into(),
        })
    }
    fn host(&self) -> Result<Host> {
        self.start(false)
    }
    fn start(&self, relay: bool) -> Result<Host> {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let key = identity();
        let tls = Id::random().0;
        // A relay serves UDP and TCP on the same port, so it has to be free for both.
        let addr = loop {
            let udp = UdpSocket::bind("127.0.0.1:0")?;
            let addr = udp.local_addr()?;
            if std::net::TcpListener::bind(addr).is_ok() {
                break addr;
            }
        };
        let node = Node {
            keys: key.keys(),
            tls: cert_pin(&tls)?,
            address: addr,
            generation: 1,
            capacity: MIN_CAPACITY,
            storage: !relay,
            auditor: !relay,
            webrtc: false,
            rtc_tcp: false,
            relay,
        };
        let store = Arc::new(Store::open(directory.path(), self.p.realm, &node, true)?);
        let service = Service::new(self.p.clone(), key, self.attest(node)?, store)?;
        let stop = CancellationToken::new();
        let ep = service.bind(&tls, addr)?;
        let mut listeners = vec![tokio::spawn(service.clone().serve(ep, stop.clone()))];
        if relay {
            let server = service.clone();
            let shutdown = stop.clone();
            listeners.push(tokio::spawn(async move {
                server.serve_relay(&tls, addr, shutdown).await
            }));
        }
        Ok(Host {
            service,
            directory,
            stop: stop.drop_guard(),
            listeners,
        })
    }
    fn route(&self, target: &Peer, key: &Identity, v: &Version, op: Operation) -> Result<Route> {
        let issued = now();
        let ticket = Signed::issue(
            &self.authority,
            "capability",
            self.p.realm,
            Grant {
                relay: None,
                nonce: Id::random(),
                subject: key.keys(),
                target: target.node.fingerprint(self.p.realm)?,
                version: v.clone(),
                op,
                first: 0,
                end: 1,
                max_bytes: v.reserved(),
                issued,
                expires: issued + 80,
            },
        )?;
        Ok(Route {
            relay: None,
            peer: target.clone(),
            ticket,
        })
    }
    fn order(
        &self,
        host: &Service,
        v: &Version,
        work: Work,
        source: Option<&Peer>,
    ) -> Result<Assignment> {
        let order = Order {
            id: Id::random(),
            fence: 1,
            challenge: Id::random(),
            actor: host.me.node.fingerprint(self.p.realm)?,
            version: v.clone(),
            work,
            issued: now(),
            expires: now() + 100,
        };
        let route = if let Some(source) = source {
            let op = match order.work {
                Work::Inspect { .. } => Operation::Audit {
                    job: order.id,
                    challenge: order.challenge,
                },
                Work::Pull { repair: true, .. } => Operation::Repair,
                _ => Operation::Replicate,
            };
            Some(self.route(source, &host.identity, v, op)?)
        } else {
            None
        };
        Ok(Assignment {
            order: Signed::issue(&self.authority, "order", self.p.realm, order)?,
            route,
        })
    }
}

fn data() -> (Version, Chunk) {
    let c = Chunk {
        path: vec![],
        bytes: vec![93; 151324],
    };
    let v = Version {
        drive: Id::random(),
        epoch: 1,
        file: Id::random(),
        id: Id::random(),
        size: c.bytes.len() as u64 - 16,
        root: leaf(0, c.bytes.len() as u64, Hash::digest(&c.bytes)),
    };
    (v, c)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_quic_replication_inspection_repair() -> Result<()> {
    let net = NetworkFixture::new();
    let signer = identity();
    let (v, c) = data();
    let host = net.host()?;
    let node = &host.service;
    let route = net.route(&node.me, &signer, &v, Operation::Upload)?;
    let link = Link::connect(
        &net.p,
        signer.clone(),
        route.clone(),
        &v,
        &Operation::Upload,
    )
    .await?;
    assert!(link.upload(0, &c).await?);
    assert!(link.upload(0, &c).await.is_err());
    let fresh = net.route(&node.me, &signer, &v, Operation::Upload)?;
    let resume = Link::connect(&net.p, signer.clone(), fresh, &v, &Operation::Upload).await?;
    assert!(!resume.upload(0, &c).await?);
    assert!(
        node.execute(&net.order(node, &v, Work::Seal, None)?)
            .await?
            .success
    );
    let early = net.route(&node.me, &signer, &v, Operation::Download)?;
    assert!(
        Link::connect(&net.p, signer.clone(), early, &v, &Operation::Download)
            .await?
            .download(0)
            .await
            .is_err()
    );
    let auditor = net.host()?;
    let inspect = net.order(
        &auditor.service,
        &v,
        Work::Inspect {
            target: node.me.id(),
            index: 0,
        },
        Some(&node.me),
    )?;
    let verdict = auditor.service.execute(&inspect).await?;
    assert!(verdict.success && verdict.observation.is_some());
    assert!(
        node.execute(&net.order(node, &v, Work::Pin, None)?)
            .await?
            .success
    );
    assert!(
        !node
            .execute(&net.order(node, &v, Work::Release, None)?)
            .await?
            .success
    );
    for repair in [false, true] {
        let other = net.host()?;
        let peer = &other.service;
        let pull = net.order(
            peer,
            &v,
            Work::Pull {
                source: node.me.id(),
                first: 0,
                end: 1,
                repair,
            },
            Some(&node.me),
        )?;
        assert!(peer.execute(&pull).await?.success);
        assert!(
            peer.execute(&net.order(peer, &v, Work::Seal, None)?)
                .await?
                .success
        );
        assert!(
            peer.execute(&net.order(peer, &v, Work::Pin, None)?)
                .await?
                .success
        );
        let r = net.route(&peer.me, &signer, &v, Operation::Download)?;
        let read = Link::connect(&net.p, signer.clone(), r, &v, &Operation::Download).await?;
        assert_eq!(read.download(0).await?.bytes, c.bytes);
        assert_eq!(
            peer.store.stats()?.repaired,
            if repair { v.reserved() } else { 0 }
        );
    }
    Ok(())
}

#[tokio::test]
async fn wrong_identity_tls_pin_and_forwarded_presentation_fail_closed() -> Result<()> {
    let net = NetworkFixture::new();
    let (v, _) = data();
    let host = net.host()?;
    let service = &host.service;
    let key = identity();
    let route = net.route(&service.me, &key, &v, Operation::Upload)?;
    assert!(
        Link::connect(&net.p, identity(), route.clone(), &v, &Operation::Upload)
            .await
            .is_err()
    );
    assert!(
        Link::connect(&net.p, key.clone(), route.clone(), &v, &Operation::Download)
            .await
            .is_err()
    );
    let mut node = service.me.node.clone();
    node.tls = Id::random();
    let wrong = net.route(&net.attest(node)?, &key, &v, Operation::Upload)?;
    assert!(
        Link::connect(&net.p, key.clone(), wrong, &v, &Operation::Upload)
            .await
            .is_err()
    );
    let (mut a, b) = tokio::io::duplex(32768);
    peer::present(&mut a, Id::random(), &route, &key, 0, net.p.realm, None).await?;
    assert!(service
        .stream(b, tokio::io::sink(), Id::random())
        .await
        .is_err());
    assert_eq!(service.store.stats()?.used, 0);
    let (mut a, b) = tokio::io::duplex(32768);
    tokio::io::AsyncWriteExt::write_u32(&mut a, u32::MAX).await?;
    assert!(service
        .stream(b, tokio::io::sink(), Id::random())
        .await
        .is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_checks_both_authorizations_and_never_stores_payload() -> Result<()> {
    use crate::transport::RelayLink;
    let net = NetworkFixture::new();
    let signer = identity();
    let (v, c) = data();
    let host = net.host()?;
    let relay = net.start(true)?;
    relay.relay_listening().await?;
    let other = net.host()?;
    let node = &host.service;
    let hop = &relay.service;
    let route = |op: Operation| -> Result<Route> {
        let mut route = net.route(&node.me, &signer, &v, op)?;
        let mut g = route.ticket.body;
        g.relay = Some(hop.me.assessment.descriptor);
        route.ticket = Signed::issue(&net.authority, "capability", net.p.realm, g)?;
        route.relay = Some(hop.me.clone());
        Ok(route)
    };
    let grant = route(Operation::Upload)?;
    let upload = |r| RelayLink::new(&net.p, signer.clone(), r, &v, &Operation::Upload);
    assert!(upload(Route {
        peer: other.service.me.clone(),
        ..grant.clone()
    })
    .is_err());
    assert!(upload(Route {
        relay: None,
        ..grant.clone()
    })
    .is_err());
    let mut swapped = grant.clone();
    swapped.relay.as_mut().unwrap().node.address = other.service.me.node.address;
    assert!(upload(swapped).is_err());
    assert!(Link::connect(
        &net.p,
        signer.clone(),
        grant.clone(),
        &v,
        &Operation::Upload
    )
    .await
    .is_err());
    assert!(RelayLink::new(&net.p, identity(), grant.clone(), &v, &Operation::Upload).is_err());
    let forged = Signed::issue(
        &hop.identity,
        "presentation",
        net.p.realm,
        Presentation {
            ticket: grant.ticket.id(net.p.realm)?,
            index: 0,
            channel: Id::random(),
        },
    )?;
    assert!(
        Link::forward(&net.p, hop.identity.clone(), grant.clone(), forged)
            .await
            .is_err()
    );
    let mut disallowed = net.p.as_ref().clone();
    disallowed.revoked.push(node.me.id());
    assert!(RelayLink::new(
        &disallowed,
        signer.clone(),
        grant.clone(),
        &v,
        &Operation::Upload
    )
    .is_err());
    let mut disallowed = net.p.as_ref().clone();
    disallowed.revoked.push(hop.me.id());
    assert!(RelayLink::new(
        &disallowed,
        signer.clone(),
        grant.clone(),
        &v,
        &Operation::Upload
    )
    .is_err());
    let link = upload(grant)?;
    assert!(link.upload(0, &c).await?);
    assert!(link.upload(0, &c).await.is_err());
    assert!(!upload(route(Operation::Upload)?)?.upload(0, &c).await?);
    for work in [Work::Seal, Work::Pin] {
        assert!(
            node.execute(&net.order(node, &v, work, None)?)
                .await?
                .success
        );
    }
    let read = RelayLink::new(
        &net.p,
        signer.clone(),
        route(Operation::Download)?,
        &v,
        &Operation::Download,
    )?;
    assert_eq!(read.download(0).await?.bytes, c.bytes);
    assert!(read.download(0).await.is_err());
    let stats = hop.store.stats()?;
    assert_eq!((stats.used, stats.reserved, stats.versions), (0, 0, 0));
    assert!(stats.relayed >= v.reserved());
    // Drain the listeners and close redb before inspecting the durable
    // image. Windows correctly denies a second read of a locked database.
    let directory = relay.shutdown().await?;
    assert!(!std::fs::read(directory.path().join("storage-v1.redb"))?
        .windows(256)
        .any(|w| w == &c.bytes[..256]));
    Ok(())
}

#[tokio::test]
async fn surplus_consent_cannot_authorize_a_different_retirement() -> Result<()> {
    let net = NetworkFixture::new();
    let owner = identity();
    let drive = Drive {
        owner: Id::random(),
        root: owner.keys(),
    };
    let a = net.host()?;
    let b = net.host()?;
    let old = &a.service;
    let other = &b.service;
    let (mut v, _) = data();
    v.drive = drive.id(net.p.realm)?;
    let mut retained = [Id::random(), Id::random(), other.me.id()];
    retained.sort();
    let approval = Surplus {
        drive: v.drive,
        epoch: v.epoch,
        version: v.id,
        root: v.root,
        node: old.me.id(),
        retained,
        issued: now(),
        expires: now() + 300,
    };
    let checked = |holder: &Service, data: Surplus, key: &Identity| -> Result<()> {
        let consent = Signed::issue(key, "release-extra", net.p.realm, data)?;
        let work = Work::ReleaseExtra {
            drive: drive.clone(),
            consent: Box::new(consent),
        };
        let order = net.order(holder, &v, work, None)?;
        order.check(&net.p, &holder.me.node, now())
    };
    checked(old, approval.clone(), &owner)?;
    assert!(checked(other, approval.clone(), &owner).is_err());
    assert!(checked(old, approval.clone(), &net.authority).is_err());
    let mut expired = approval.clone();
    expired.issued = now() - 100;
    expired.expires = now() - 1;
    assert!(checked(old, expired, &owner).is_err());
    let mut conflict = approval.clone();
    conflict.retained[0] = old.me.id();
    conflict.retained.sort();
    assert!(checked(old, conflict, &owner).is_err());
    let mut changed = approval;
    changed.version = Id::random();
    assert!(checked(old, changed, &owner).is_err());
    Ok(())
}
