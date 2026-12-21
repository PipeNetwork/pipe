//! Passive ICE-TCP (RFC 6544) for a dedicated relay. Only inbound
//! connections can satisfy a pending signed offer. An accepted connection
//! stays attached to that exact session until it closes. No outbound dial,
//! UDP bridge, general TURN service, HTTP upgrade or unbounded frame queue.
use super::*;
use crate::transport::Admission;
use tokio::{
    io::AsyncRead,
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

const DATAGRAM: usize = 2048;
const HANDSHAKES: usize = 16;

async fn frame(input: &mut (impl AsyncRead + Unpin), buf: &mut [u8; DATAGRAM]) -> Result<usize> {
    let n = input.read_u16().await? as usize;
    ensure!((1..=DATAGRAM).contains(&n), "invalid ICE frame");
    input.read_exact(&mut buf[..n]).await?;
    Ok(n)
}

struct Incoming {
    stream: TcpStream,
    remote: SocketAddr,
    first: Vec<u8>,
}

async fn accept(mut stream: TcpStream, remote: SocketAddr) -> Result<Incoming> {
    stream.set_nodelay(true)?;
    let mut data = [0u8; DATAGRAM];
    let n = timeout(Duration::from_secs(3), frame(&mut stream, &mut data)).await??;
    // Require a STUN Binding Request before letting str0m match its
    // username and verify integrity with the per-offer ICE password.
    ensure!(
        n >= 20 && data[..2] == [0, 1] && data[4..8] == [0x21, 0x12, 0xa4, 0x42],
        "expected ICE connectivity check"
    );
    Ok(Incoming {
        stream,
        remote,
        first: data[..n].to_vec(),
    })
}

impl Session {
    async fn run_tcp(
        mut self,
        service: Arc<Service>,
        local: SocketAddr,
        peer: Incoming,
    ) -> Result<()> {
        let (mut read, mut write) = peer.stream.into_split();
        let mut buf = [0u8; DATAGRAM];
        let mut batch = Vec::new();
        loop {
            // Keep partial headers and bodies across the timer branch.
            let n = {
                let next = frame(&mut read, &mut buf);
                tokio::pin!(next);
                loop {
                    service.valid()?;
                    batch.clear();
                    self.pump(&service, |packet| {
                        ensure!(
                            packet.proto == Protocol::Tcp
                                && packet.destination == peer.remote
                                && (1..=DATAGRAM).contains(&packet.contents.len()),
                            "wrong passive ICE destination"
                        );
                        batch.extend_from_slice(&(packet.contents.len() as u16).to_be_bytes());
                        batch.extend_from_slice(&packet.contents);
                        Ok(())
                    })?;
                    if !batch.is_empty() {
                        ensure!(now() < self.expires, "expired ICE connection");
                        timeout(Duration::from_secs(3), write.write_all(&batch)).await??;
                    }
                    tokio::select! {
                        n=&mut next => break n?,
                        _=tokio::time::sleep(Duration::from_millis(2))=>()
                    }
                }
            };
            let packet = Receive::new(Protocol::Tcp, peer.remote, local, &buf[..n])?;
            self.rtc
                .handle_input(Input::Receive(Instant::now(), packet))?;
        }
    }
}

impl Service {
    pub(super) async fn receive_tcp(
        self: &Arc<Self>,
        local: SocketAddr,
        bind: SocketAddr,
        mut offers: mpsc::Receiver<Message>,
        closed: mpsc::Sender<Id>,
    ) -> Result<()> {
        ensure!(
            self.me.node.relay && self.me.node.rtc_tcp,
            "TCP relay is disabled"
        );
        let socket = TcpListener::bind(bind).await?;
        let mut waiting: Vec<Session> = Vec::new();
        let mut starting = JoinSet::new();
        let mut active = JoinSet::new();
        let mut admission = Admission::new();
        loop {
            self.valid()?;
            let time = Instant::now();
            let at = now();
            waiting.retain(|pending| {
                if pending.deadline > time && pending.expires > at {
                    return true;
                }
                let _ = closed.try_send(pending.id);
                false
            });
            tokio::select! {
                item=offers.recv()=>{
                    let m=item.context("signaling unavailable")?;
                    if waiting.len()+active.len()<MAX_SESSIONS as usize
                        && !waiting.iter().any(|s|s.id==m.offer.body.id) {
                        if let Ok((session,answer))=Session::accept(self,local,&m.offer){
                            if m.reply.send(answer).is_ok(){waiting.push(session);}
                        }
                    }
                }
                item=socket.accept()=> {
                    let (stream,remote)=item?;
                    if !waiting.is_empty() && starting.len()<HANDSHAKES
                        && self.endpoints.allows(remote) && admission.take(remote.ip()) {
                        starting.spawn(accept(stream,remote));
                    }
                }
                Some(result)=starting.join_next(),if !starting.is_empty()=>{
                    let Ok(Ok(peer))=result else{continue};
                    let Ok(first)=Receive::new(Protocol::Tcp,peer.remote,local,&peer.first) else{continue};
                    let input=Input::Receive(Instant::now(),first);
                    let Some(i)=waiting.iter().position(|s|s.rtc.accepts(&input)) else {continue};
                    let mut session=waiting.swap_remove(i);
                    if session.rtc.handle_input(input).is_err(){
                        let _=closed.try_send(session.id);
                        continue;
                    }
                    let controller=self.clone();
                    active.spawn(async move{
                        let id=session.id;
                        let _=session.run_tcp(controller,local,peer).await;
                        id
                    });
                }
                Some(result)=active.join_next(),if !active.is_empty()=>{
                    let _=closed.try_send(result?);
                }
                _=tokio::time::sleep(Duration::from_millis(500))=>()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_tcp_frame_sizes_and_truncation_fail_closed() {
        let mut scratch = [0; DATAGRAM];
        for data in [&[0, 0][..], &[0x08, 1], &[0, 5, 1, 2]] {
            let mut input = data;
            assert!(frame(&mut input, &mut scratch).await.is_err());
        }
        let mut input = &[0, 2, 12, 34, 0, 1, 56][..];
        assert_eq!(frame(&mut input, &mut scratch).await.unwrap(), 2);
        assert_eq!(scratch[..2], [12, 34]);
        assert_eq!(frame(&mut input, &mut scratch).await.unwrap(), 1);
        assert_eq!(scratch[0], 56);
    }
}
