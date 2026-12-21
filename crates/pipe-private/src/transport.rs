//! QUIC only connects to the literal address in a verified assessment. The
//! ALPN and certificate pin are private to storage. No DNS, public swarm,
//! 0-RTT, proxy selection, migration, arbitrary egress or insecure fallback.
use super::*;
use crate::peer::{self, IO_TIME};
use pipe_pq::tls::{generate_node_self_signed_tls_cert, strict_pq_provider};
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Connection, Endpoint, RecvStream, SendStream, VarInt,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use std::future::IntoFuture;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

const NAME: &str = "storage.pipe.invalid";
const ALPN: &[u8] = b"pipe-storage-v1/private";
const CONNECT: Duration = Duration::from_secs(6);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = strict_pq_provider();
    // Rustls also checks the provider for the mandatory Initial suite.
    // Keep it last, behind the two 256-bit TLS application suites.
    p.cipher_suites
        .push(aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256);
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}
pub fn cert_pin(seed: &[u8; 32]) -> Result<Id> {
    let (certs, _) = generate_node_self_signed_tls_cert(seed, NAME)?;
    Ok(Id::digest(certs[0].as_ref()))
}
#[derive(Debug)]
struct Pin(Id);
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if !chain.is_empty() || Id::digest(leaf.as_ref()) != self.0 || name.to_str() != NAME {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("storage requires TLS 1.3".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
fn windows(server: bool) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(if server { 4 } else { 0 }))
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window((1024u32 * 1024).into())
        .receive_window((2u32 * 1024 * 1024).into())
        .send_window(4 * 1024 * 1024)
        .max_idle_timeout(Some(Duration::from_secs(12).try_into().expect("timeout")))
        .datagram_receive_buffer_size(None);
    Arc::new(t)
}
fn client_tls(tls: Id, alpn: &[u8]) -> Result<rustls::ClientConfig> {
    let mut c = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin(tls)))
        .with_no_client_auth();
    c.enable_early_data = false;
    c.resumption = rustls::client::Resumption::disabled();
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(c)
}
fn client(tls: Id) -> Result<quinn::ClientConfig> {
    let c = client_tls(tls, ALPN)?;
    c.check_quic()?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(c)?));
    cfg.transport_config(windows(false));
    Ok(cfg)
}
fn server_tls(seed: &[u8; 32], alpn: &[u8]) -> Result<rustls::ServerConfig> {
    let (cert, key) = generate_node_self_signed_tls_cert(seed, NAME)?;
    let mut s = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert, key)?;
    s.max_early_data_size = 0;
    s.ignore_client_order = true;
    s.send_tls13_tickets = 0;
    s.alpn_protocols = vec![alpn.to_vec()];
    Ok(s)
}
fn server(seed: &[u8; 32]) -> Result<quinn::ServerConfig> {
    let s = server_tls(seed, ALPN)?;
    s.quic_initial_suite()?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(s)?));
    cfg.transport_config(windows(true))
        .migration(false)
        .max_incoming(64)
        .incoming_buffer_size(16 * 1024)
        .incoming_buffer_size_total(512 * 1024);
    Ok(cfg)
}
fn channel(c: &Connection, s: &SendStream) -> Result<Id> {
    let mut id = Id::ZERO;
    c.export_keying_material(
        &mut id.0,
        b"EXPORTER-pipe-storage-v1/peer",
        &s.id().index().to_be_bytes(),
    )
    .map_err(|_| anyhow::anyhow!("channel binding unavailable"))?;
    Ok(id)
}

pub struct Link {
    _endpoint: Endpoint,
    connection: Connection,
    realm: Id,
    route: Route,
    identity: Arc<Identity>,
    customer: Option<Signed<Presentation>>,
}
impl Link {
    pub async fn connect(
        p: &Policy,
        key: Arc<Identity>,
        route: Route,
        v: &Version,
        op: &Operation,
    ) -> Result<Self> {
        Self::coordinated(p, key, route, v, op, None).await
    }
    pub(crate) async fn coordinated(
        p: &Policy,
        key: Arc<Identity>,
        route: Route,
        v: &Version,
        op: &Operation,
        control: Option<&Control>,
    ) -> Result<Self> {
        p.check(now())?;
        route.check(p, &key.keys(), v, op, now())?;
        ensure!(
            route.relay.is_none(),
            "use relay transport for designated hops"
        );
        Self::dial(p, key, route, None, control).await
    }
    pub(crate) async fn forward(
        p: &Policy,
        key: Arc<Identity>,
        route: Route,
        proof: Signed<Presentation>,
    ) -> Result<Self> {
        let g = &route.ticket.body;
        ensure!(
            route
                .relay
                .as_ref()
                .is_some_and(|r| r.node.keys == key.keys())
                && proof.body.ticket == route.ticket.id(p.realm)?
                && (g.first..g.end).contains(&proof.body.index),
            "wrong relay key or proof"
        );
        route.check(p, &g.subject, &g.version, &g.op, now())?;
        proof.verify(&g.subject, "presentation", p.realm)?;
        Self::dial(p, key, route, Some(proof), None).await
    }
    async fn dial(
        p: &Policy,
        key: Arc<Identity>,
        route: Route,
        customer: Option<Signed<Presentation>>,
        control: Option<&Control>,
    ) -> Result<Self> {
        let node = &route.peer.node;
        let addr = node.address;
        let local = match (addr.is_ipv4(), p.network) {
            (true, Network::Loopback) => "127.0.0.1:0",
            (false, Network::Loopback) => "[::1]:0",
            (true, Network::Public) => "0.0.0.0:0",
            (false, Network::Public) => "[::]:0",
        };
        let endpoint = if let Some(c) =
            control.filter(|_| p.open_enrollment() && node.webrtc && addr.is_ipv4())
        {
            let socket = std::net::UdpSocket::bind(local)?;
            socket.set_nonblocking(true)?;
            let socket = crate::rendezvous::prepare(c, &key, &route, socket).await?;
            Endpoint::new(
                Default::default(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )?
        } else {
            Endpoint::client(local.parse()?)?
        };
        let connection = timeout(
            CONNECT,
            endpoint.connect_with(client(node.tls)?, addr, NAME)?,
        )
        .await??;
        ensure!(connection.remote_address() == addr, "peer moved");
        Ok(Self {
            _endpoint: endpoint,
            connection,
            realm: p.realm,
            route,
            identity: key,
            customer,
        })
    }
    fn ttl(&self) -> Result<Duration> {
        let expires = self.route.ticket.body.expires;
        let t = now();
        ensure!(
            expires > t && self.route.peer.node.address == self.connection.remote_address(),
            "expired or changed peer"
        );
        Ok(IO_TIME.min(Duration::from_secs(expires - t)))
    }
    pub(crate) async fn open(&self, i: u64) -> Result<(SendStream, RecvStream)> {
        ensure!(
            self.customer.as_ref().is_none_or(|p| p.body.index == i),
            "invalid forwarded index"
        );
        let (mut out, src) = self.connection.open_bi().await?;
        let binding = channel(&self.connection, &out)?;
        peer::present(
            &mut out,
            binding,
            &self.route,
            &self.identity,
            i,
            self.realm,
            self.customer.as_ref(),
        )
        .await?;
        Ok((out, src))
    }
    /// Returns false for chunks already present and verified at the primary.
    pub async fn upload(&self, i: u64, chunk: &Chunk) -> Result<bool> {
        ensure!(
            self.route.ticket.body.op == Operation::Upload,
            "read-only link"
        );
        chunk.check(&self.route.ticket.body.version, i)?;
        timeout(self.ttl()?, async {
            let (mut out, mut src) = self.open(i).await?;
            let sent = peer::push(&mut src, &mut out, chunk).await?;
            out.finish()?;
            src.read_to_end(0).await?;
            self.ttl()?;
            Ok(sent)
        })
        .await?
    }
    pub async fn download(&self, i: u64) -> Result<Chunk> {
        Ok(self.retrieve(i).await?.0)
    }
    pub(crate) async fn retrieve(&self, i: u64) -> Result<(Chunk, Option<Signed<Observation>>)> {
        ensure!(
            self.route.ticket.body.op != Operation::Upload,
            "write-only link"
        );
        timeout(self.ttl()?, async {
            let (mut out, mut src) = self.open(i).await?;
            out.finish()?;
            let pair = peer::fetch(&mut src, &self.route, i, self.realm).await?;
            src.read_to_end(0).await?;
            self.ttl()?;
            Ok(pair)
        })
        .await?
    }
}

pub(crate) struct Admission {
    start: Instant,
    counts: HashMap<IpAddr, u32>,
    total: u32,
}
impl Admission {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            counts: HashMap::new(),
            total: 0,
        }
    }
    pub(crate) fn take(&mut self, ip: IpAddr) -> bool {
        if self.start.elapsed() >= Duration::from_secs(1) {
            self.start = Instant::now();
            self.counts.clear();
            self.total = 0;
        }
        if self.total >= 128 {
            return false;
        }
        let n = self.counts.entry(ip).or_default();
        if *n >= 24 {
            return false;
        }
        *n += 1;
        self.total += 1;
        true
    }
}

impl Service {
    fn validate_listener(&self, seed: &[u8; 32], listen: SocketAddr) -> Result<()> {
        let addr = self.me.node.address;
        ensure!(
            cert_pin(seed)? == self.me.node.tls
                && listen.port() == addr.port()
                && (listen.ip() == addr.ip()
                    || (self.policy.network == Network::Public
                        && listen.ip().is_unspecified()
                        && listen.is_ipv4() == addr.is_ipv4())),
            "listener does not match qualified endpoint"
        );
        self.valid()
    }
    pub fn bind_with_return_path(
        &self,
        seed: &[u8; 32],
        listen: SocketAddr,
    ) -> Result<(Endpoint, std::net::UdpSocket)> {
        self.validate_listener(seed, listen)?;
        let socket = std::net::UdpSocket::bind(listen)?;
        socket.set_nonblocking(true)?;
        let ep = Endpoint::new(
            Default::default(),
            Some(server(seed)?),
            socket.try_clone()?,
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok((ep, socket))
    }
    pub fn bind(&self, seed: &[u8; 32], listen: SocketAddr) -> Result<Endpoint> {
        self.validate_listener(seed, listen)?;
        Ok(Endpoint::server(server(seed)?, listen)?)
    }
    pub async fn serve(self: Arc<Self>, endpoint: Endpoint, stop: CancellationToken) -> Result<()> {
        let slots = Arc::new(Semaphore::new(24));
        let mut tasks = JoinSet::new();
        let mut admission = Admission::new();
        loop {
            tokio::select! {
                biased;
                _=stop.cancelled()=>break,
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                item=endpoint.accept()=>{
                    let Some(item)=item else {break};
                    let remote=item.remote_address();
                    if self.valid().is_err() || !self.endpoints.allows(remote) || !admission.take(remote.ip()) {
                        item.ignore();
                        continue;
                    }
                    if !item.remote_address_validated(){
                        let _=item.retry();
                        continue;
                    }
                    let Ok(slot)=slots.clone().try_acquire_owned() else {item.refuse();continue};
                    let service=self.clone();
                    tasks.spawn(async move{
                        let _hold=slot;
                        if let Ok(Ok(c))=timeout(CONNECT,item.into_future()).await{
                            if c.remote_address()==remote {service.connection(c).await;}
                        }
                    });
                }
            }
        }
        endpoint.close(0u32.into(), b"shutdown");
        tasks.shutdown().await;
        Ok(())
    }
    async fn connection(self: Arc<Self>, c: Connection) {
        let mut work = JoinSet::new();
        for _ in 0..GROUP {
            while work.try_join_next().is_some() {}
            let Ok(Ok((mut out, src))) = timeout(Duration::from_secs(12), c.accept_bi()).await
            else {
                break;
            };
            let node = self.clone();
            let Ok(binding) = channel(&c, &out) else {
                break;
            };
            work.spawn(async move {
                if node.stream(src, &mut out, binding).await.is_ok() && out.finish().is_ok() {
                    let _ = timeout(Duration::from_secs(5), out.stopped()).await;
                }
            });
        }
        while work.join_next().await.is_some() {}
    }
}

// One operation per TLS 1.3 connection. Only designated relays listen on TCP.
// Never accept CONNECT, arbitrary destinations, resumption, HTTP or cleartext.
const RELAY_ALPN: &[u8] = b"pipe-storage-v1/relay";
const RELAY_EXPORTER: &[u8] = b"EXPORTER-pipe-storage-v1/relay";
pub(crate) struct RelayLink {
    route: Route,
    identity: Arc<Identity>,
    realm: Id,
    connector: tokio_rustls::TlsConnector,
}
impl RelayLink {
    pub(crate) fn new(
        p: &Policy,
        key: Arc<Identity>,
        route: Route,
        v: &Version,
        op: &Operation,
    ) -> Result<Self> {
        p.check(now())?;
        route.check(p, &key.keys(), v, op, now())?;
        let hop = route
            .relay
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("relay required"))?;
        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(client_tls(hop.node.tls, RELAY_ALPN)?));
        Ok(Self {
            route,
            connector,
            identity: key,
            realm: p.realm,
        })
    }
    fn ttl(&self) -> Result<Duration> {
        let expires = self.route.ticket.body.expires;
        let t = now();
        ensure!(expires > t, "expired relay");
        Ok(IO_TIME.min(Duration::from_secs(expires - t)))
    }
    async fn open(&self, i: u64) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let dest = self.route.recipient().node.address;
        let mut stream = timeout(CONNECT, async {
            let socket = tokio::net::TcpStream::connect(dest).await?;
            ensure!(socket.peer_addr()? == dest, "relay moved");
            socket.set_nodelay(true)?;
            Ok::<_, anyhow::Error>(
                self.connector
                    .connect(ServerName::try_from(NAME)?, socket)
                    .await?,
            )
        })
        .await??;
        let tls = stream.get_ref().1;
        ensure!(
            tls.alpn_protocol() == Some(RELAY_ALPN),
            "wrong relay protocol"
        );
        let channel = Fixed(tls.export_keying_material([0u8; 32], RELAY_EXPORTER, None)?);
        peer::present(
            &mut stream,
            channel,
            &self.route,
            &self.identity,
            i,
            self.realm,
            None,
        )
        .await?;
        Ok(stream)
    }
    pub(crate) async fn upload(&self, i: u64, c: &Chunk) -> Result<bool> {
        ensure!(
            self.route.ticket.body.op == Operation::Upload,
            "read-only relay"
        );
        c.check(&self.route.ticket.body.version, i)?;
        timeout(self.ttl()?, async {
            let (mut r, mut w) = tokio::io::split(self.open(i).await?);
            let sent = peer::push(&mut r, &mut w, c).await?;
            self.ttl()?;
            Ok(sent)
        })
        .await?
    }
    pub(crate) async fn download(&self, i: u64) -> Result<Chunk> {
        ensure!(
            self.route.ticket.body.op == Operation::Download,
            "write-only relay"
        );
        timeout(self.ttl()?, async {
            let mut r = self.open(i).await?;
            let (c, _) = peer::fetch(&mut r, &self.route, i, self.realm).await?;
            self.ttl()?;
            Ok(c)
        })
        .await?
    }
}

impl Service {
    pub async fn serve_relay(
        self: Arc<Self>,
        seed: &[u8; 32],
        listen: SocketAddr,
        stop: CancellationToken,
    ) -> Result<()> {
        if !self.me.node.relay {
            stop.cancelled().await;
            return Ok(());
        }
        self.validate_listener(seed, listen)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(seed, RELAY_ALPN)?));
        let listener = tokio::net::TcpListener::bind(listen).await?;
        let slots = Arc::new(Semaphore::new(24));
        let mut tasks = JoinSet::new();
        let mut admission = Admission::new();
        loop {
            tokio::select! {
                biased;
                _=stop.cancelled()=>break,
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                item=listener.accept()=>{
                    let Ok((socket,remote))=item else{
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue
                    };
                    if self.valid().is_err()||!self.endpoints.allows(remote)||!admission.take(remote.ip()){continue}
                    let Ok(slot)=slots.clone().try_acquire_owned() else{continue};
                    let service=self.clone();
                    let accept=acceptor.clone();
                    tasks.spawn(async move{
                        let _slot=slot;
                        let Ok(Ok(stream))=timeout(CONNECT,accept.accept(socket)).await else{return};
                        let tls=stream.get_ref().1;
                        if tls.alpn_protocol()!=Some(RELAY_ALPN){return}
                        let Ok(binding)=tls.export_keying_material([0u8;32],RELAY_EXPORTER,None) else{return};
                        let (r,mut w)=tokio::io::split(stream);
                        if service.stream(r,&mut w,Fixed(binding)).await.is_ok(){
                            let _=timeout(CONNECT,tokio::io::AsyncWriteExt::shutdown(&mut w)).await;
                        }
                    });
                }
            }
        }
        tasks.shutdown().await;
        Ok(())
    }
}
