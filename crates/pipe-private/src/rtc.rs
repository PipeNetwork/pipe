//! ICE-lite answerer for storage. Only the qualified socket is advertised.
//! No offers provide remote candidates, no generic SDP is accepted and no
//! application data is sent to STUN or to the signaling service.
mod tcp;
use super::*;
use futures_util::FutureExt;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use str0m::{
    change::SdpOffer,
    channel::ChannelId,
    net::{Protocol, Receive, TcpType, Transmit},
    Candidate, Event, Input, Output, Rtc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::{mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;

const FRAME: usize = 16 * 1024;
const LABEL: &str = "pipe-storage-v1";
const PIPE: usize = CHUNK as usize + 64 * 1024;
const PENDING: usize = 512 * 1024;

fn sdp(o: &Ice) -> Result<String> {
    o.check()?;
    let fp = o
        .fingerprint
        .0
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    // Fixed application-only layout. Only validated ICE tokens and a
    // fixed-width SHA-256 fingerprint are interpolated.
    Ok(format!(
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
        m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
        a=ice-ufrag:{}\r\na=ice-pwd:{}\r\na=ice-options:trickle\r\na=fingerprint:sha-256 {fp}\r\n\
        a=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\na=max-message-size:{FRAME}\r\n",
        o.ufrag, o.password
    ))
}

struct Message {
    offer: Box<Signed<Offer>>,
    reply: oneshot::Sender<Signed<Answer>>,
}
struct Session {
    rtc: Rtc,
    id: Id,
    ticket: Id,
    channel: Id,
    expires: u64,
    deadline: Instant,
    next: Instant,
    cid: Option<ChannelId>,
    remaining: u64,
    pipe: DuplexStream,
    other: Option<DuplexStream>,
    pending: Vec<u8>,
    worker: Option<tokio::task::JoinHandle<()>>,
    drain_until: Option<Instant>,
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(w) = self.worker.take() {
            w.abort()
        }
    }
}
impl Session {
    fn accept(
        s: &Service,
        local: SocketAddr,
        offer: &Signed<Offer>,
    ) -> Result<(Self, Signed<Answer>)> {
        let p = &s.policy;
        offer.check(p, &s.me, now())?;
        let o = &offer.body;
        let g = &o.ticket.body;
        let start = Instant::now();
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .set_fingerprint_verification(true)
            .set_sctp_max_buffered_amount(PENDING * 2)
            .set_sctp_max_message_size(FRAME as u32)
            .set_mtu(1232..=1400)
            .build(start);
        let host = if s.me.node.rtc_tcp {
            Candidate::builder()
                .tcp()
                .host(local)
                .tcptype(TcpType::Passive)
                .build()?
        } else {
            Candidate::host(local, "udp")?
        };
        rtc.add_local_candidate(host);
        let request = SdpOffer::from_sdp_string(&sdp(&o.ice)?)?;
        let answer = rtc.sdp_api().accept_offer(request)?.to_sdp_string();
        let active = answer.lines().any(|s| s == "a=setup:active");
        ensure!(
            active || answer.lines().any(|s| s == "a=setup:passive"),
            "invalid DTLS role"
        );
        let creds = rtc.direct_api().local_ice_credentials();
        let fp = rtc.direct_api().local_dtls_fingerprint().clone();
        ensure!(
            fp.hash_func.eq_ignore_ascii_case("sha-256"),
            "invalid fingerprint type"
        );
        let channel = Id::random();
        let ice = Ice {
            ufrag: creds.ufrag,
            password: creds.pass,
            fingerprint: Id::from_slice(&fp.bytes)?,
        };
        ice.check()?;
        let reply = Signed::issue(
            &s.identity,
            "rtc-answer",
            p.realm,
            Answer {
                id: o.id,
                offer: offer.id(p.realm)?,
                channel,
                ice,
                active,
            },
        )?;
        let (pipe, other) = tokio::io::duplex(PIPE);
        Ok((
            Self {
                rtc,
                id: o.id,
                ticket: o.ticket.id(p.realm)?,
                channel,
                expires: g.expires,
                deadline: start + Duration::from_secs(18),
                next: start,
                cid: None,
                remaining: if g.op == Operation::Upload {
                    g.max_bytes
                } else {
                    0
                } + (g.end - g.first) * (65536 + 1024),
                pipe,
                other: Some(other),
                pending: vec![],
                worker: None,
                drain_until: None,
            },
            reply,
        ))
    }

    fn start(&mut self, s: Arc<Service>, cid: ChannelId) -> Result<()> {
        ensure!(self.cid.is_none(), "duplicate channel");
        self.cid = Some(cid);
        let (mut r, mut w) = tokio::io::split(self.other.take().context("no stream")?);
        let (channel, ticket) = (self.channel, self.ticket);
        self.worker = Some(tokio::spawn(async move {
            // Use the exact same presentation, persisted replay bitmap and
            // proof verification as QUIC. At most one active chunk at a time.
            for _ in 0..GROUP {
                if s.bound_stream(&mut r, &mut w, channel, Some(ticket))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }));
        Ok(())
    }

    fn pump(
        &mut self,
        s: &Arc<Service>,
        mut send: impl FnMut(Transmit) -> Result<()>,
    ) -> Result<()> {
        let time = Instant::now();
        ensure!(
            now() < self.expires
                && time < self.deadline
                && self.drain_until.is_none_or(|t| time < t),
            "RTC expired"
        );
        if time >= self.next {
            self.rtc.handle_input(Input::Timeout(time))?;
        }
        if let Some(id) = self.cid {
            if self.drain_until.is_none() {
                let mut ch = self.rtc.channel(id).context("closed channel")?;
                for _ in 0..16 {
                    if ch.buffered_amount() >= PENDING {
                        break;
                    }
                    if self.pending.is_empty() {
                        let mut buf = [0u8; FRAME];
                        match self.pipe.read(&mut buf).now_or_never() {
                            None => break,
                            Some(Ok(0)) => {
                                self.drain_until = Some(time + Duration::from_secs(3));
                                break;
                            }
                            Some(n) => self.pending.extend_from_slice(&buf[..n?]),
                        }
                    }
                    if !ch.write(true, &self.pending)? {
                        break;
                    }
                    self.pending.clear();
                    self.deadline = time + Duration::from_secs(24);
                }
            }
        }
        for _ in 0..512 {
            match self.rtc.poll_output()? {
                Output::Timeout(t) => {
                    self.next = t;
                    break;
                }
                Output::Transmit(tx) => {
                    // ICE-lite learns its only remote candidate from inbound
                    // authenticated checks. Re-check every destination.
                    ensure!(s.endpoints.allows(tx.destination), "excluded destination");
                    send(tx)?;
                }
                Output::Event(Event::ChannelOpen(cid, label)) => {
                    ensure!(label == LABEL, "unknown data channel");
                    self.start(s.clone(), cid)?;
                }
                Output::Event(Event::ChannelData(data)) => {
                    ensure!(
                        Some(data.id) == self.cid
                            && data.binary
                            && !data.data.is_empty()
                            && data.data.len() <= FRAME
                            && (data.data.len() as u64) <= self.remaining,
                        "invalid RTC frame"
                    );
                    self.remaining -= data.data.len() as u64;
                    // Poll one bounded frame without charging a second
                    // cooperative budget on top of the UDP loop. A yield
                    // from Tokio is not evidence that the pipe is full.
                    tokio::task::unconstrained(self.pipe.write_all(&data.data))
                        .now_or_never()
                        .context("input limit")??;
                    self.deadline = time + Duration::from_secs(24);
                }
                Output::Event(
                    Event::ChannelClose(_)
                    | Event::IceConnectionStateChange(str0m::IceConnectionState::Disconnected),
                ) => anyhow::bail!("closed"),
                _ => (),
            }
        }
        Ok(())
    }
}
use anyhow::Context;
impl Service {
    async fn offers(
        &self,
        c: Arc<Control>,
        send: mpsc::Sender<Message>,
        quic: std::net::UdpSocket,
        rtc: Option<std::net::UdpSocket>,
    ) -> Result<()> {
        loop {
            self.valid()?;
            let call = NodeCall::Signals {
                generation: self.me.node.generation,
            };
            match c.node(&self.identity, call).await {
                Ok(Reply::Binding(b)) => {
                    if let Some(socket) = if b.browser { rtc.as_ref() } else { Some(&quic) } {
                        crate::rendezvous::open(&b, &self.policy, &self.me.node, socket);
                    }
                }
                Ok(Reply::Offer(offer)) => {
                    let (reply, wait) = oneshot::channel();
                    send.send(Message { offer, reply })
                        .await
                        .map_err(|_| anyhow::anyhow!("RTC listener stopped"))?;
                    if let Ok(answer) = wait.await {
                        let _ = c.node(&self.identity, NodeCall::Answer { answer }).await;
                    }
                }
                Ok(Reply::Idle) => (),
                _ => tokio::time::sleep(Duration::from_secs(2)).await,
            }
        }
    }
    async fn receive(
        self: &Arc<Self>,
        local: SocketAddr,
        socket: UdpSocket,
        mut inbox: mpsc::Receiver<Message>,
        closed: mpsc::Sender<Id>,
    ) -> Result<()> {
        let mut sessions: Vec<Session> = vec![];
        let mut buf = [0u8; 2048];
        loop {
            self.valid()?;
            let interval = if sessions.is_empty() {
                Duration::from_millis(500)
            } else {
                Duration::from_millis(2)
            };
            tokio::select! {
                item=inbox.recv()=>{
                    let m=item.context("signaling unavailable")?;
                    if sessions.len()<MAX_SESSIONS as usize && !sessions.iter().any(|s|s.id==m.offer.body.id) {
                        if let Ok((session,answer))=Session::accept(self,local,&m.offer){
                            if m.reply.send(answer).is_ok(){sessions.push(session);}
                        }
                    }
                }
                pkt=socket.recv_from(&mut buf),if !sessions.is_empty()=>{
                    let (n,src)=pkt?;
                    if n<buf.len() && self.endpoints.allows(src){
                        if let Ok(recv)=Receive::new(Protocol::Udp,src,local,&buf[..n]){
                            let input=Input::Receive(Instant::now(),recv);
                            if let Some(s)=sessions.iter_mut().find(|s|s.rtc.accepts(&input)){
                                let _=s.rtc.handle_input(input);
                            }
                        }
                    }
                }
                _=tokio::time::sleep(interval)=>()
            }
            sessions.retain_mut(|session| {
                let send = |tx: Transmit| {
                    ensure!(tx.proto == Protocol::Udp, "wrong ICE transport");
                    match socket.try_send_to(&tx.contents, tx.destination) {
                        Ok(_) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
                        Err(e) => Err(e.into()),
                    }
                };
                if session.pump(self, send).is_ok() {
                    return true;
                }
                // Best effort only. The original expiry remains a hard cap.
                let _ = closed.try_send(session.id);
                false
            });
        }
    }

    pub async fn serve_webrtc(
        self: Arc<Self>,
        c: Arc<Control>,
        listen: SocketAddr,
        quic: std::net::UdpSocket,
        stop: CancellationToken,
    ) -> Result<()> {
        if !self.me.node.webrtc {
            stop.cancelled().await;
            return Ok(());
        }
        let addr = self.me.node.rtc_address()?;
        ensure!(
            listen.ip() == addr.ip()
                || (self.policy.network == Network::Public && listen.ip().is_unspecified()),
            "invalid RTC bind address"
        );
        let bind = SocketAddr::new(listen.ip(), addr.port());
        let (send, receive) = mpsc::channel(1);
        let (closed, mut returned) = mpsc::channel(16);
        let report = async {
            while let Some(id) = returned.recv().await {
                let _ = c.node(&self.identity, NodeCall::Disconnect { id }).await;
            }
            Ok(())
        };
        let udp = if self.me.node.rtc_tcp {
            None
        } else {
            let socket = std::net::UdpSocket::bind(bind)?;
            socket.set_nonblocking(true)?;
            Some(socket)
        };
        let rtc = udp
            .as_ref()
            .map(std::net::UdpSocket::try_clone)
            .transpose()?;
        let listen = async {
            if self.me.node.rtc_tcp {
                self.receive_tcp(addr, bind, receive, closed).await
            } else {
                self.receive(
                    addr,
                    UdpSocket::from_std(udp.context("missing RTC socket")?)?,
                    receive,
                    closed,
                )
                .await
            }
        };
        tokio::select! {
            _=stop.cancelled()=>Ok(()),
            r=self.offers(c.clone(),send,quic,rtc)=>r,
            r=report=>r,
            r=listen=>r,
        }
    }
}
