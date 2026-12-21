//! Single bounded operation per bidirectional stream. The client signs the
//! channel binding, chunk index and exact capability. A storage peer cannot
//! forward that proof to another endpoint, stream or connection.
use super::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::timeout,
};

#[derive(Debug, thiserror::Error)]
#[error("peer chunk failed its integrity commitment")]
pub(crate) struct Integrity;

const READY: u8 = 1;
const HAVE: u8 = 2;
const DATA: u8 = 3;
const STORED: u8 = 4;
const HEAD_LIMIT: usize = 64 * 1024;
pub(crate) const IO_TIME: Duration = Duration::from_secs(45);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    ticket: Ticket,
    proof: Signed<Presentation>,
    // Client to relay carries the exact storage descriptor. Relay to storage
    // carries the relay descriptor and the original signed client request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    counterpart: Option<Peer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    customer: Option<Signed<Presentation>>,
}

pub(crate) async fn send_header<W: AsyncWrite + Unpin, T: Serialize>(
    out: &mut W,
    v: &T,
) -> Result<()> {
    let b = serde_json::to_vec(v)?;
    ensure!(!b.is_empty() && b.len() <= HEAD_LIMIT, "header too large");
    out.write_u32(b.len() as u32).await?;
    out.write_all(&b).await?;
    out.flush().await?;
    Ok(())
}
pub(crate) async fn header<R: AsyncRead + Unpin, T: DeserializeOwned>(src: &mut R) -> Result<T> {
    let n = src.read_u32().await? as usize;
    ensure!((1..=HEAD_LIMIT).contains(&n), "invalid header length");
    let mut b = vec![0u8; n];
    src.read_exact(&mut b).await?;
    Ok(serde_json::from_slice(&b)?)
}
async fn send_body<W: AsyncWrite + Unpin>(out: &mut W, c: &Chunk) -> Result<()> {
    for p in &c.path {
        out.write_all(&p.0).await?;
    }
    for frame in c.bytes.chunks(64 * 1024) {
        out.write_all(frame).await?;
    }
    out.flush().await?;
    Ok(())
}
async fn body<R: AsyncRead + Unpin>(src: &mut R, v: &Version, i: u64) -> Result<Chunk> {
    let mut path = vec![Hash::ZERO; depth(v.count())];
    for p in &mut path {
        src.read_exact(&mut p.0).await?;
    }
    let mut bytes = vec![0u8; v.length(i)? as usize];
    src.read_exact(&mut bytes).await?;
    Ok(Chunk { path, bytes })
}

fn observation(g: &Grant, index: u64, bytes: &[u8]) -> Result<Observation> {
    let Operation::Audit { job, challenge } = g.op else {
        anyhow::bail!("not an audit")
    };
    let digest = Fixed(
        Sha384::new_with_prefix(b"pipe-storage-v1/inspection\0")
            .chain_update(challenge.0)
            .chain_update(bytes)
            .finalize()
            .into(),
    );
    Ok(Observation {
        job,
        challenge,
        version: g.version.id,
        auditor: g.subject.ed,
        index,
        digest,
    })
}

pub struct Service {
    pub(crate) endpoints: EndpointFilter,
    pub(crate) policy: Arc<Policy>,
    pub(crate) identity: Arc<Identity>,
    pub(crate) me: Peer,
    pub(crate) store: Arc<Store>,
    pub(crate) transfers: Semaphore,
    next_send: std::sync::Mutex<tokio::time::Instant>,
}
impl Service {
    pub fn new(
        policy: Arc<Policy>,
        identity: Arc<Identity>,
        me: Peer,
        store: Arc<Store>,
    ) -> Result<Arc<Self>> {
        policy.check(now())?;
        policy.verify(&me, now())?;
        ensure!(
            identity.keys() == me.node.keys && store.matches(policy.realm, &me.node)?,
            "unbound storage service"
        );
        Ok(Arc::new(Self {
            endpoints: policy.endpoint_filter(),
            policy,
            identity,
            me,
            store,
            transfers: Semaphore::new(8),
            next_send: std::sync::Mutex::new(tokio::time::Instant::now()),
        }))
    }

    pub(crate) fn valid(&self) -> Result<()> {
        self.policy.check_time(now())?;
        ensure!(self.me.assessment.expires > now(), "expired peer");
        Ok(())
    }

    pub(crate) async fn disk<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.store.clone();
        tokio::task::spawn_blocking(move || f(&db)).await?
    }

    async fn authorize(&self, h: &Hello, channel: Id) -> Result<()> {
        let p = &h.proof.body;
        let g = &h.ticket.body;
        let realm = self.policy.realm;
        self.valid()?;
        ensure!(
            channel != Id::ZERO
                && p.channel == channel
                && p.index >= g.first
                && p.index < g.end
                && g.expires <= self.me.assessment.expires
                && p.ticket == h.ticket.id(realm)?,
            "wrong stream scope"
        );
        h.ticket.check(&self.policy, &self.me.node, now())?;
        match (&h.counterpart, &h.customer, g.relay) {
            (None, None, None) => {
                ensure!(self.me.node.storage, "wrong recipient");
                h.proof.verify(&g.subject, "presentation", realm)?;
            }
            (Some(storage), None, Some(_)) if self.me.node.relay => {
                let route = Route {
                    peer: storage.clone(),
                    relay: Some(self.me.clone()),
                    ticket: h.ticket.clone(),
                };
                route.check(&self.policy, &g.subject, &g.version, &g.op, now())?;
                h.proof.verify(&g.subject, "presentation", realm)?;
            }
            (Some(relay), Some(original), Some(_)) if self.me.node.storage => {
                let route = Route {
                    peer: self.me.clone(),
                    relay: Some(relay.clone()),
                    ticket: h.ticket.clone(),
                };
                route.check(&self.policy, &g.subject, &g.version, &g.op, now())?;
                ensure!(
                    original.body.ticket == p.ticket
                        && original.body.index == p.index
                        && original.body.channel != Id::ZERO
                        && original.body.channel != channel,
                    "invalid customer authorization"
                );
                h.proof.verify(&relay.node.keys, "presentation", realm)?;
                original.verify(&g.subject, "presentation", realm)?;
            }
            _ => anyhow::bail!("wrong relay path"),
        }
        let i = p.index;
        let t = h.ticket.clone();
        self.disk(move |d| d.spend(&t, realm, i)).await
    }

    // Pace the aggregate by the lower witnessed direction rate with at most
    // one chunk of initial burst. No per-request sleep can hold a DB lock.
    async fn pace(&self, amount: u64) -> Result<()> {
        let a = &self.me.assessment;
        let bps = u64::from(a.upload_mbps.min(a.download_mbps).clamp(1, 1000)) * 125000;
        let duration = Duration::from_nanos((amount * 1_000_000_000).div_ceil(bps));
        let start = {
            let mut next = self
                .next_send
                .lock()
                .map_err(|_| anyhow::anyhow!("relay capacity unavailable"))?;
            let now = tokio::time::Instant::now();
            let start = now.max(*next);
            ensure!(start - now < IO_TIME / 2, "relay saturated");
            *next = start + duration;
            start
        };
        tokio::time::sleep_until(start).await;
        Ok(())
    }
    async fn forward<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        src: &mut R,
        out: &mut W,
        h: &Hello,
    ) -> Result<()> {
        let g = &h.ticket.body;
        let i = h.proof.body.index;
        let size = g.version.length(i)?;
        self.pace(size).await?;
        let target = h
            .counterpart
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing destination"))?;
        // No caller-provided streams, DNS names or URLs are forwarded. Create
        // one pinned QUIC operation to the signed, qualified storage endpoint.
        let route = Route {
            peer: target,
            relay: Some(self.me.clone()),
            ticket: h.ticket.clone(),
        };
        let link =
            Link::forward(&self.policy, self.identity.clone(), route, h.proof.clone()).await?;
        if g.op == Operation::Upload {
            let (mut destination, mut ack) = link.open(i).await?;
            let status = ack.read_u8().await?;
            ensure!(status == READY || status == HAVE, "invalid destination");
            out.write_u8(status).await?;
            out.flush().await?;
            if status == HAVE {
                destination.finish()?;
                ack.read_to_end(0).await?;
                return Ok(());
            }
            let c = body(src, &g.version, i).await?;
            c.check(&g.version, i)?;
            ensure!(now() < g.expires, "relay expired");
            send_body(&mut destination, &c).await?;
            destination.finish()?;
            ensure!(ack.read_u8().await? == STORED, "no storage receipt");
            ack.read_to_end(0).await?;
            ensure!(now() < g.expires, "relay expired");
            out.write_u8(STORED).await?;
        } else {
            ensure!(g.op == Operation::Download, "invalid relay operation");
            let chunk = link.download(i).await?;
            ensure!(now() < g.expires, "relay expired");
            out.write_u8(DATA).await?;
            send_body(out, &chunk).await?;
        }
        out.flush().await?;
        let d = Delivery::new(h.proof.body.ticket, 1u64 << (i - g.first));
        let expires = g.expires;
        self.disk(move |s| {
            s.record_relayed(size)?;
            s.delivered(expires, d)
        })
        .await
    }

    pub(crate) async fn stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        src: R,
        out: W,
        channel: Id,
    ) -> Result<()> {
        self.bound_stream(src, out, channel, None).await
    }
    pub(crate) async fn bound_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        mut src: R,
        mut out: W,
        channel: Id,
        expected: Option<Id>,
    ) -> Result<()> {
        let h: Hello = timeout(
            Duration::from_secs(if expected.is_some() { 20 } else { 4 }),
            header(&mut src),
        )
        .await??;
        ensure!(
            expected.is_none_or(|id| id == h.proof.body.ticket),
            "different grant on bound session"
        );
        let _permit = self.transfers.try_acquire()?;
        self.authorize(&h, channel).await?;
        let i = h.proof.body.index;
        let g = &h.ticket.body;
        let v = g.version.clone();
        let expires = g.expires;
        let duration = IO_TIME.min(Duration::from_secs(expires.saturating_sub(now())));
        timeout(duration, async {
            if self.me.node.relay {
                return self.forward(&mut src, &mut out, &h).await;
            }
            if g.op == Operation::Upload {
                let probe = v.clone();
                if self.disk(move |s| s.contains(&probe, i)).await? {
                    out.write_u8(HAVE).await?;
                    return Ok(out.flush().await?);
                } else {
                    out.write_u8(READY).await?;
                    out.flush().await?;
                    let c = body(&mut src, &v, i).await?;
                    self.disk(move |s| s.write(&v, i, &c, expires, false))
                        .await?;
                    ensure!(now() < expires, "expired write");
                    out.write_u8(STORED).await?;
                }
            } else {
                let op = g.op.clone();
                let c = self.disk(move |s| s.read(&v, i, &op)).await?;
                ensure!(now() < expires, "expired read");
                out.write_u8(DATA).await?;
                send_body(&mut out, &c).await?;
                if matches!(g.op, Operation::Audit { .. }) {
                    let obs = observation(g, i, &c.bytes)?;
                    let sig = Signed::issue(&self.identity, "observation", self.policy.realm, obs)?;
                    send_header(&mut out, &sig).await?;
                }
                let size = c.bytes.len() as u64;
                self.disk(move |s| s.record_sent(size)).await?;
            }
            out.flush().await?;
            if matches!(g.op, Operation::Upload | Operation::Download) {
                let d = Delivery::new(h.proof.body.ticket, 1u64 << (i - g.first));
                self.disk(move |s| s.delivered(expires, d)).await?;
            }
            Ok(())
        })
        .await?
    }
}

pub(crate) async fn present<W: AsyncWrite + Unpin>(
    out: &mut W,
    channel: Id,
    route: &Route,
    key: &Identity,
    i: u64,
    realm: Id,
    customer: Option<&Signed<Presentation>>,
) -> Result<()> {
    let t = &route.ticket;
    ensure!(
        (t.body.first..t.body.end).contains(&i) && t.body.expires > now(),
        "expired or invalid interval"
    );
    let proof = Signed::issue(
        key,
        "presentation",
        realm,
        Presentation {
            ticket: t.id(realm)?,
            channel,
            index: i,
        },
    )?;
    send_header(
        out,
        &Hello {
            ticket: t.clone(),
            proof,
            counterpart: if customer.is_some() {
                route.relay.clone()
            } else {
                route.relay.as_ref().map(|_| route.peer.clone())
            },
            customer: customer.cloned(),
        },
    )
    .await
}
pub(crate) async fn push<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut src: R,
    mut out: W,
    chunk: &Chunk,
) -> Result<bool> {
    match src.read_u8().await? {
        HAVE => return Ok(false),
        READY => (),
        _ => anyhow::bail!("invalid upload response"),
    }
    send_body(&mut out, chunk).await?;
    ensure!(src.read_u8().await? == STORED, "upload failed");
    Ok(true)
}
pub(crate) async fn fetch<R: AsyncRead + Unpin>(
    mut src: R,
    route: &Route,
    i: u64,
    realm: Id,
) -> Result<(Chunk, Option<Signed<Observation>>)> {
    let g = &route.ticket.body;
    ensure!(src.read_u8().await? == DATA, "invalid download response");
    let c = body(&mut src, &g.version, i).await?;
    c.check(&g.version, i).map_err(|_| Integrity)?;
    let proof = if matches!(g.op, Operation::Audit { .. }) {
        let proof: Signed<Observation> = header(&mut src).await?;
        ensure!(
            proof.body == observation(g, i, &c.bytes)?,
            "wrong challenge digest"
        );
        proof.verify(&route.peer.node.keys, "observation", realm)?;
        Some(proof)
    } else {
        None
    };
    Ok((c, proof))
}
