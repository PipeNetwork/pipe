use anyhow::Result;
use pipe_storage_wire::*;

fn identity() -> Identity {
    Identity::from_seed(&*Identity::generate_seed()).unwrap()
}
fn witness(key: &Identity) -> Witness {
    Witness {
        keys: key.keys(),
        operator: Id::random(),
        network: Id::random(),
    }
}
fn fixture() -> (Policy, Identity, Peer) {
    let authority = identity();
    let keys = [identity(), identity()];
    let realm = Id::random();
    let provider = Id::random();
    let mut policy = Policy {
        realm,
        authority: authority.keys(),
        witnesses: keys.iter().map(witness).collect(),
        network: Network::Public,
        issued: 50,
        expires: 900,
        allocations: vec![Allocation {
            range: "11.12.13.39/32".parse().unwrap(),
            provider,
            asn: 12345,
        }],
        denied: vec![
            "11.12.13.40/32".parse().unwrap(),
            "2600::/64".parse().unwrap(),
        ],
        revoked: vec![],
        inventory: Some(Inventory {
            observed: 49,
            goog: Hash::digest(b"google fixture"),
            cloud: Hash::digest(b"cloud fixture"),
            operators: Some(Hash::digest(b"reviewed fixture")),
            routing: None,
            control_origins: vec![Id::digest(b"https://fixture.invalid")],
            votes: vec![],
        }),
        min_mbps: 10,
        min_uptime_ppm: 990000,
    };
    let review = policy.review_id().unwrap();
    policy.inventory.as_mut().unwrap().votes = keys
        .iter()
        .map(|w| Vote {
            witness: w.id(),
            signature: w.sign("network-review", realm, &review).unwrap(),
        })
        .collect();
    let node = Node {
        keys: identity().keys(),
        tls: Id::random(),
        address: "11.12.13.39:8443".parse().unwrap(),
        generation: 1,
        capacity: MIN_CAPACITY,
        storage: true,
        auditor: false,
        relay: false,
        webrtc: false,
        rtc_tcp: false,
    };
    let assessment = Assessment {
        descriptor: node.fingerprint(realm).unwrap(),
        operator: Id::random(),
        network: Id::random(),
        asn: 12345,
        provider,
        region: Id::random(),
        risk_group: Id::random(),
        proven_bytes: MIN_CAPACITY,
        non_gcp: true,
        restart: true,
        scrub: true,
        upload_mbps: 10,
        download_mbps: 20,
        uptime_ppm: 990000,
        evidence: Hash::digest(b"synthetic evidence"),
        issued: 80,
        expires: 700,
    };
    let votes = keys.map(|w| Vote {
        witness: w.id(),
        signature: w.sign("qualification", realm, &assessment).unwrap(),
    });
    (
        policy,
        authority,
        Peer {
            node,
            assessment,
            votes: votes.into(),
        },
    )
}
fn version() -> Version {
    Version {
        drive: Id::random(),
        epoch: 1,
        file: Id::random(),
        id: Id::random(),
        size: CHUNK + 5,
        root: Hash::digest(b"commitment"),
    }
}

#[test]
fn only_fresh_independent_reviews_can_qualify() -> Result<()> {
    let (mut p, _, peer) = fixture();
    p.check(100)?;
    p.verify(&peer, 100)?;
    assert!(p.verify(&peer, 700).is_err());
    let mut bad = peer.clone();
    bad.votes[0] = bad.votes[1].clone();
    assert!(p.verify(&bad, 100).is_err());
    let mut bad = peer.clone();
    bad.node.capacity += 1;
    assert!(p.verify(&bad, 100).is_err());
    let mut bad = peer.clone();
    bad.node.address.set_port(2443);
    assert!(p.verify(&bad, 100).is_err());
    let mut bad = peer.clone();
    bad.assessment.non_gcp = false;
    assert!(p.verify(&bad, 100).is_err());
    let mut bad = peer.clone();
    bad.votes[1].signature.pq = bad.votes[0].signature.pq.clone();
    assert!(p.verify(&bad, 100).is_err());
    p.witnesses[1].operator = p.witnesses[0].operator;
    assert!(p.check(100).is_err());
    p.witnesses[1].operator = peer.assessment.operator;
    assert!(p.verify(&peer, 100).is_err());
    p.witnesses[1].operator = Id::random();
    p.revoked.push(peer.id());
    assert!(p.verify(&peer, 100).is_err());
    p.revoked.clear();
    p.allocations.clear();
    assert!(p.verify(&peer, 100).is_err());
    Ok(())
}

#[test]
fn no_arbitrary_endpoints_or_network_fallbacks() -> Result<()> {
    let (p, _, _) = fixture();
    for s in [
        "127.0.0.1:4000",
        "[::1]:4000",
        "10.1.1.1:4000",
        "[::ffff:10.1.1.1]:4000",
        "[fe80::1]:4000",
        "169.254.169.254:443",
        "100.64.1.1:9000",
        "11.12.13.40:8080",
        "[2001:db8::1]:9090",
        "224.0.0.1:4040",
        "192.168.1.2:4040",
        "11.12.13.39:22",
        "[64:ff9b::1]:8080",
    ] {
        assert!(p.check_endpoint(s.parse()?).is_err());
    }
    Ok(())
}

#[test]
fn passive_ice_transport_needs_its_own_relay_assessment() -> Result<()> {
    let (policy, _, mut peer) = fixture();
    let old = peer.node.fingerprint(policy.realm)?;
    assert!(!serde_json::to_string(&peer.node)?.contains("rtc_tcp"));
    peer.node.rtc_tcp = true;
    peer.node.webrtc = true;
    assert!(policy.check_candidate(&peer.node, 100).is_err());
    assert!(peer.node.rtc_address().is_err());
    peer.node.storage = false;
    peer.node.relay = true;
    policy.check_candidate(&peer.node, 100)?;
    assert_ne!(peer.node.fingerprint(policy.realm)?, old);
    assert!(policy.verify(&peer, 100).is_err());
    assert_eq!(peer.node.rtc_address()?.port(), 443);
    peer.node.address.set_port(443);
    assert_eq!(peer.node.rtc_address()?.port(), 8443);
    peer.node.address.set_port(4040);
    assert_eq!(peer.node.rtc_address()?.port(), 4041);
    peer.node.webrtc = false;
    assert!(policy.check_candidate(&peer.node, 100).is_err());
    Ok(())
}

#[test]
fn signed_grant_is_bound_to_peer_holder_and_interval() -> Result<()> {
    let (p, k, peer) = fixture();
    let subject = identity().keys();
    let v = version();
    let mut g = Grant {
        relay: None,
        nonce: Id::random(),
        subject: subject.clone(),
        target: peer.node.fingerprint(p.realm)?,
        version: v.clone(),
        op: Operation::Download,
        first: 1,
        end: 2,
        max_bytes: 21,
        issued: 100,
        expires: 200,
    };
    let issue = |g: Grant| -> Result<Route> {
        Ok(Route {
            relay: None,
            peer: peer.clone(),
            ticket: Signed::issue(&k, "capability", p.realm, g)?,
        })
    };
    let route = issue(g.clone())?;
    route.check(&p, &subject, &v, &Operation::Download, 101)?;
    assert!(route
        .check(&p, &subject, &v, &Operation::Download, 200)
        .is_err());
    assert!(route
        .check(&p, &identity().keys(), &v, &Operation::Download, 101)
        .is_err());
    assert!(route
        .check(&p, &subject, &v, &Operation::Upload, 101)
        .is_err());
    let mut bad = route.clone();
    bad.ticket.body.first = 0;
    assert!(bad
        .check(&p, &subject, &v, &Operation::Download, 101)
        .is_err());
    g.max_bytes += 1;
    assert!(issue(g)?
        .check(&p, &subject, &v, &Operation::Download, 101)
        .is_err());
    Ok(())
}

#[test]
fn two_signed_audit_results_cannot_be_mixed() -> Result<()> {
    let (p, k, peer) = fixture();
    let auditor = identity();
    let target = identity();
    let v = version();
    let o = Order {
        id: Id::random(),
        fence: 1,
        challenge: Id::random(),
        actor: peer.id(),
        version: v.clone(),
        work: Work::Inspect {
            target: target.id(),
            index: 1,
        },
        issued: 100,
        expires: 200,
    };
    let order = Signed::issue(&k, "order", p.realm, o)?;
    let mut r = Report::for_order(&order, p.realm)?;
    r.success = true;
    r.bytes = 21;
    assert!(r
        .check(&order, p.realm, auditor.id(), Some(&target.keys()))
        .is_err());
    r.observation = Some(Signed::issue(
        &target,
        "observation",
        p.realm,
        Observation {
            job: r.job,
            challenge: r.challenge,
            version: v.id,
            auditor: auditor.id(),
            index: 1,
            digest: Hash::digest(b"synthetic"),
        },
    )?);
    r.check(&order, p.realm, auditor.id(), Some(&target.keys()))?;
    assert!(r
        .check(&order, p.realm, peer.id(), Some(&target.keys()))
        .is_err());
    r.fence += 1;
    assert!(r
        .check(&order, p.realm, auditor.id(), Some(&target.keys()))
        .is_err());
    Ok(())
}

#[test]
fn typed_requests_reject_unknown_fields_replay_and_stale_sessions() -> Result<()> {
    let k = identity();
    let realm = Id::random();
    let packet = Packet::request(&k, realm, "customer", 100, CustomerCall::Usage)?;
    packet.authenticate(&k.keys(), realm, "customer", 130)?;
    assert!(packet
        .authenticate(&k.keys(), realm, "customer", 131)
        .is_err());
    assert!(packet
        .authenticate(&k.keys(), Id::random(), "customer", 100)
        .is_err());
    assert!(packet.authenticate(&k.keys(), realm, "node", 100).is_err());
    let mut value = serde_json::to_value(packet)?;
    value["body"]["payload"] = "no".into();
    assert!(serde_json::from_value::<Packet<CustomerCall>>(value).is_err());
    assert!("FF".repeat(32).parse::<Id>().is_err());
    assert_eq!(depth(MAX_FILE / CHUNK), MAX_DEPTH);
    Ok(())
}

#[test]
fn packet_filter_is_equivalent_for_overlapping_networks_and_family_boundaries() {
    let (mut p, _, _) = fixture();
    p.denied.extend(
        [
            "11.12.0.0/16",
            "11.12.7.0/24",
            "11.13.0.0/16",
            "2600::/112",
            "2600:0:0:1::/64",
            "2600::/64",
        ]
        .map(|s| s.parse::<ipnet::IpNet>().unwrap()),
    );
    for network in [Network::Loopback, Network::Public] {
        p.network = network;
        let filter = p.endpoint_filter();
        for ip in [
            "::",
            "::1",
            "127.0.0.1",
            "::ffff:11.12.13.39",
            "11.11.255.255",
            "11.12.1.1",
            "11.13.255.255",
            "11.14.0.0",
            "25ff:ffff:ffff:ffff::1",
            "2600::",
            "2600::fff",
            "2600:0:0:1::1",
            "2600:0:0:2::",
            "2601::",
            "2001:db8::1",
            "ffff::1",
        ] {
            for port in [1, 443, 1023, 1024, 32768, 65535] {
                let addr = std::net::SocketAddr::new(ip.parse().unwrap(), port);
                assert_eq!(
                    filter.allows(addr),
                    p.check_endpoint(addr).is_ok(),
                    "{addr}"
                );
            }
        }
    }
}

#[test]
fn permissionless_addresses_still_require_a_bound_authority() -> Result<()> {
    let (mut p, authority, mut peer) = fixture();
    let old_anchor = p.anchor()?;
    p.min_mbps = 0;
    p.min_uptime_ppm = 0;
    p.witnesses.clear();
    p.allocations.clear();
    let inventory = p.inventory.as_mut().unwrap();
    inventory.operators = None;
    inventory.routing = Some(Hash::digest(b"routing table"));
    assert!(p.check(100).is_err());
    let signature = authority.sign("network-policy", p.realm, &p.review_id()?)?;
    p.inventory.as_mut().unwrap().votes = vec![Vote {
        witness: authority.id(),
        signature,
    }];
    p.check(100)?;
    assert_ne!(old_anchor, p.anchor()?);
    assert!(p.verify(&peer, 100).is_err());
    let a = &mut peer.assessment;
    a.scrub = false;
    a.restart = false;
    a.proven_bytes = 0;
    a.uptime_ppm = 0;
    a.upload_mbps = 0;
    a.download_mbps = 0;
    peer.votes = vec![Vote {
        witness: authority.id(),
        signature: authority.sign("network-admission", p.realm, a)?,
    }];
    p.verify(&peer, 100)?;
    let mut b = peer.clone();
    b.votes.clear();
    assert!(p.verify(&b, 100).is_err());
    let mut b = peer.clone();
    b.assessment.network = Id::random();
    assert!(p.verify(&b, 100).is_err());
    let mut b = peer.clone();
    b.node.address.set_port(1244);
    assert!(p.verify(&b, 100).is_err());
    let mut b = peer.clone();
    b.assessment.asn = 396982;
    assert!(p.verify_location(&b.node, &b.assessment, 100).is_err());
    peer.node.webrtc = true;
    let mut binding = Binding {
        endpoint: "11.12.13.38:45678".parse()?,
        target: peer.id(),
        expires: 115,
        browser: true,
    };
    binding.check(&p, &peer.node, 100)?;
    for endpoint in [
        "127.0.0.1:42461",
        "11.12.13.40:42461",
        "11.12.13.39:443",
        "169.254.169.254:9000",
    ] {
        binding.endpoint = endpoint.parse()?;
        assert!(binding.check(&p, &peer.node, 100).is_err());
    }
    p.denied.clear();
    assert!(p.check(100).is_err());
    Ok(())
}
