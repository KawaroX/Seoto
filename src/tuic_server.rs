//! One optional TUIC v5 endpoint. A staged endpoint has no server config
//! until the rest of the routing generation has passed all fallible steps.
mod auth;
mod fragments;
pub(crate) mod tls;

use crate::{
    engine::Profile,
    inbound,
    listeners::{Ingress, Listener, tuic::Settings},
    runtime::Runtime,
    udp,
};
use anyhow::{Context, Result, bail, ensure};
use auth::{Command, MAX_COMMANDS, authenticate};
use fragments::Fragments;
use futures::{StreamExt, stream::FuturesUnordered};
use meow_common::ConnType;
use meow_proxy::tuic::proto::{self, Target};
use quinn::{Connection, Endpoint, RecvStream};
use smol_str::SmolStr;
use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub(crate) struct Binding {
    settings: Settings,
    fingerprint: [u8; 32],
    config: Arc<quinn::ServerConfig>,
    pub listener: Arc<Listener>,
}

impl Binding {
    pub(crate) fn compile(
        p: &Profile,
        root: &Path,
        old: Option<&Arc<Self>>,
    ) -> Result<Option<Arc<Self>>> {
        let Some(mut settings) = p.tuic_server.parse(p.allow_lan)? else {
            return Ok(None);
        };
        let listener = crate::listeners::tuic_listener(p);
        let (config, fingerprint) = tls::load(&settings, root)?;
        // Keep the parsed key and a content identity, never two additional
        // copies of any inline PEM for the lifetime of a connection.
        settings.private_key = String::new();
        settings.certificate = String::new();
        if let Some(old) = old
            && old.listener == listener
            && old.fingerprint == fingerprint
            && old.settings == settings
        {
            return Ok(Some(old.clone()));
        }
        Ok(Some(Arc::new(Self {
            settings,
            fingerprint,
            config: Arc::new(config),
            listener,
        })))
    }
    pub(crate) fn addr(&self) -> SocketAddr {
        self.settings.addr
    }
}

pub(crate) struct Server {
    binding: Arc<Binding>,
    endpoint: Endpoint,
    task: JoinHandle<()>,
}
impl Server {
    pub(crate) async fn retire(self) {
        self.endpoint.set_server_config(None);
        self.task.abort();
        let _ = self.task.await;
        self.endpoint.close(0u32.into(), b"");
        // The endpoint driver owns a socket until connections drain. Give a
        // subsequent enable on this same address a chance to bind it again.
        let _ = timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }
}

pub(crate) enum Update {
    Keep,
    Stop,
    Start(Endpoint, Arc<Binding>),
}

impl Update {
    pub(crate) fn stage(old: Option<&Server>, new: Option<&Arc<Binding>>) -> Result<Self> {
        let Some(new) = new else {
            return Ok(if old.is_some() {
                Self::Stop
            } else {
                Self::Keep
            });
        };
        if let Some(old) = old.filter(|s| s.binding.addr() == new.addr()) {
            if Arc::ptr_eq(&old.binding, new) && !old.task.is_finished() {
                return Ok(Self::Keep);
            }
            return Ok(Self::Start(old.endpoint.clone(), new.clone()));
        }
        let socket = UdpSocket::bind(new.addr())?;
        socket.set_nonblocking(true)?;
        let endpoint = Endpoint::new(
            Default::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok(Self::Start(endpoint, new.clone()))
    }

    pub(crate) async fn commit(self, active: &mut Option<Server>, runtime: &Arc<Runtime>) {
        if matches!(self, Self::Keep) {
            return;
        }
        if let Some(old) = active.take() {
            if matches!(&self, Self::Start(_, new) if new.addr()==old.binding.addr()) {
                old.endpoint.set_server_config(None);
                old.task.abort();
                let _ = old.task.await;
            } else {
                old.retire().await;
            }
        }
        if let Self::Start(endpoint, binding) = self {
            endpoint.set_server_config(Some((*binding.config).clone()));
            let task = tokio::spawn(serve(endpoint.clone(), binding.clone(), runtime.clone()));
            *active = Some(Server {
                binding,
                endpoint,
                task,
            });
        }
    }
}

async fn serve(endpoint: Endpoint, binding: Arc<Binding>, runtime: Arc<Runtime>) {
    let mut clients = JoinSet::new();
    let handshakes = Arc::new(Semaphore::new(512));
    loop {
        tokio::select! {
            _ = clients.join_next(), if !clients.is_empty() => {},
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {return};
                if !binding.listener.permits(incoming.remote_address().ip()) {
                    incoming.ignore();
                    continue;
                }
                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                    incoming.ignore();
                    continue;
                };
                let Ok(handshake) = incoming.accept_with(binding.config.clone()) else {continue};
                let binding = binding.clone();
                let runtime = runtime.clone();
                clients.spawn(async move {
                    if let Ok(Ok(connection)) = timeout(Duration::from_secs(15), handshake).await {
                        let _ = session(&connection, binding, runtime, permit).await;
                        connection.close(0u32.into(), b"");
                    }
                });
            }
        }
    }
}

fn target(target: Target) -> Result<(SmolStr, u16)> {
    let (host, port) = match target {
        Target::Domain(name, port) => (SmolStr::new(name), port),
        Target::Ip(address) => (
            smol_str::format_smolstr!("{}", address.ip().to_canonical()),
            address.port(),
        ),
    };
    ensure!(
        port != 0
            && meow_common::is_valid_host(&host)
            && !meow_common::metadata_ip_literal(&host)
                .is_some_and(|ip| ip.to_canonical().is_unspecified()),
        "invalid TUIC destination"
    );
    Ok((host, port))
}

async fn connect_header(stream: &mut RecvStream) -> Result<(SmolStr, u16)> {
    let mut bytes = [0; 261];
    stream.read_exact(&mut bytes[..3]).await?;
    ensure!(
        bytes[..2] == [proto::VERSION, proto::CMD_CONNECT],
        "expected TUIC CONNECT"
    );
    let (start, end) = match bytes[2] {
        0 => {
            stream.read_exact(&mut bytes[3..4]).await?;
            (4, 6 + usize::from(bytes[3]))
        }
        1 => (3, 9),
        2 => (3, 21),
        _ => bail!("invalid TUIC address type"),
    };
    stream.read_exact(&mut bytes[start..end]).await?;
    target(proto::decode_address(&mut &bytes[2..end])?.context("missing TUIC address")?)
}

async fn tcp(
    runtime: Arc<Runtime>,
    ingress: Ingress,
    src: SocketAddr,
    send: quinn::SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let (host, port) = timeout(Duration::from_secs(15), connect_header(&mut recv)).await??;
    let engine = runtime.current();
    drop(runtime);
    let mut stream = tokio::io::join(recv, send);
    if let Some(inspect) = engine.inspect_tcp(src, &host, port) {
        return inbound::inspect_and_forward(
            engine,
            stream,
            src,
            host,
            port,
            ConnType::Tuic,
            Some(ingress),
            inspect,
        )
        .await;
    }
    let (mut remote, flow) = inbound::dial(
        &engine,
        src,
        &host,
        port,
        ConnType::Tuic,
        Some(&ingress),
        None,
    )
    .await?;
    drop((engine, host, ingress));
    tokio::select! {
        r = crate::relay::copy(&mut stream,&mut *remote,&flow.up,&flow.down,false)=>r?,
        _ = flow.cancelled() => {}
    }
    Ok(())
}

pub(crate) struct Link {
    conn: Connection,
    session: u16,
    next: AtomicU16,
    mtu: Option<usize>,
    limit: Arc<Semaphore>,
}
impl Link {
    pub(crate) fn admit(&self) -> Option<OwnedSemaphorePermit> {
        self.limit.clone().try_acquire_owned().ok()
    }
    pub(crate) async fn send(&self, host: &str, port: u16, data: &[u8]) -> Result<()> {
        let endpoint = Target::from_host_port(host, port)?;
        let packet = self.next.fetch_add(1, Ordering::Relaxed);
        if let Some(limit) = self.mtu {
            let mtu = limit.min(
                self.conn
                    .max_datagram_size()
                    .context("TUIC datagrams unavailable")?,
            );
            for frame in proto::encode_packets(self.session, packet, &endpoint, data, mtu)? {
                self.conn.send_datagram_wait(frame.into()).await?;
            }
        } else {
            let frame = proto::encode_packet_single(self.session, packet, &endpoint, data)?;
            let mut stream = self.conn.open_uni().await?;
            stream.write_all(&frame).await?;
            stream.finish()?;
        }
        Ok(())
    }
}

struct Packets {
    fragments: Fragments,
    sessions: HashMap<u16, (udp::Flows, Arc<Link>)>,
    mtu: Option<usize>,
    limit: Arc<Semaphore>,
    next_reclaim: usize,
}

impl Packets {
    fn new(mtu: Option<usize>, limit: Arc<Semaphore>) -> Self {
        Self {
            fragments: Fragments::default(),
            sessions: HashMap::new(),
            mtu,
            limit,
            next_reclaim: 32,
        }
    }
    fn remove(&mut self, id: u16) {
        self.sessions.remove(&id);
        self.fragments.dissociate(id);
    }
    fn push(&mut self, buf: &[u8], conn: &Connection, runtime: &Arc<Runtime>, ingress: &Ingress) {
        let Ok(frame) = proto::decode_packet(buf) else {
            return;
        };
        let id = frame.session_id;
        let Some((destination, data)) = self.fragments.push(frame, Instant::now()) else {
            return;
        };
        let Ok((host, port)) = target(destination) else {
            return;
        };
        // A peer may omit DISSOCIATE. Reclaim empty session containers
        // opportunistically with amortized linear work and no periodic sweep.
        if self.sessions.len() >= self.next_reclaim && !self.sessions.contains_key(&id) {
            self.sessions.retain(|_, (flows, _)| !flows.is_empty());
            self.next_reclaim = (self.sessions.len() * 2).max(32);
        }
        let (flows, link) = self.sessions.entry(id).or_insert_with(|| {
            (
                udp::Flows::for_listener(runtime.clone(), ingress.clone()),
                Arc::new(Link {
                    conn: conn.clone(),
                    session: id,
                    next: AtomicU16::new(0),
                    mtu: self.mtu,
                    limit: self.limit.clone(),
                }),
            )
        });
        flows.send_with(conn.remote_address(), host, port, data, || {
            udp::Reply::Tuic(link.clone())
        });
    }
}

// QUIC delivers the streams in order but a long packet need not hold up
// unrelated associations. Only out-of-order completions need a watermark.
// At most one pair per association, even if an early stream stops sending.
#[derive(Default)]
struct CommandOrder {
    reading: std::collections::BTreeSet<u64>,
    marks: HashMap<u16, (u64, u64)>,
}

impl CommandOrder {
    fn completed(&mut self, seq: u64, command: &[u8]) -> bool {
        self.reading.remove(&seq);
        let mut allow = true;
        if let [
            proto::VERSION,
            kind @ (proto::CMD_PACKET | proto::CMD_DISSOCIATE),
            a,
            b,
            ..,
        ] = command
        {
            let id = u16::from_be_bytes([*a, *b]);
            let (mut last, mut closed) = self.marks.get(&id).copied().unwrap_or_default();
            // A late close must still fence older packets, even if the
            // association ID has since been reused by a newer stream.
            if *kind == proto::CMD_DISSOCIATE {
                allow = seq >= last;
                closed = closed.max(seq);
            } else {
                allow = seq >= closed;
            }
            last = last.max(seq);
            if self.reading.first().is_some_and(|&first| first < last) {
                self.marks.insert(id, (last, closed));
            } else if !self.marks.is_empty() {
                self.marks.remove(&id);
            }
        }
        if self.reading.is_empty() && !self.marks.is_empty() {
            self.marks.clear();
            if self.marks.capacity() > 256 {
                self.marks = HashMap::new();
            }
        }
        allow
    }
}

#[test]
fn reordered_dissociate_preserves_reused_id_and_rejects_earlier_packets() {
    let packet = [proto::VERSION, proto::CMD_PACKET, 0, 7];
    let close = [proto::VERSION, proto::CMD_DISSOCIATE, 0, 7];
    let mut order = CommandOrder::default();
    order.reading.extend(1..=7);
    assert!(order.completed(7, &packet));
    assert!(!order.completed(5, &close));
    assert!(order.completed(6, &packet));
    assert!(!order.completed(4, &packet));
    assert!(order.completed(3, &[proto::VERSION, proto::CMD_PACKET, 0, 9]));
    assert!(!order.completed(2, &close));
    assert!(!order.completed(1, &packet));
    assert!(order.marks.is_empty());
    order.reading.extend(8..=10);
    assert!(order.completed(10, &close));
    assert!(!order.completed(8, &packet));
    assert!(order.completed(9, &[]));
    assert!(order.marks.is_empty());
}

async fn session(
    conn: &Connection,
    binding: Arc<Binding>,
    runtime: Arc<Runtime>,
    permit: OwnedSemaphorePermit,
) -> Result<()> {
    let (user, early) = timeout(
        binding.settings.auth_timeout,
        authenticate(conn, &binding.settings),
    )
    .await??;
    drop(permit);
    let ingress = Ingress {
        address: binding.addr(),
        local_ip: conn.local_ip().unwrap_or(binding.addr().ip()),
        user: Some(user),
        accepted: binding.listener.clone(),
    };
    let limit = Arc::new(Semaphore::new(65536));
    let mut datagrams = Packets::new(Some(binding.settings.max_udp), limit.clone());
    let mut streams = Packets::new(None, limit);
    drop(binding);
    let mut tunnels = JoinSet::new();
    let mut commands = FuturesUnordered::new();
    let mut order = CommandOrder::default();
    // Restore the original sequence of all paused commands only after
    // authentication, before accepting additional streams.
    for item in early {
        order.reading.insert(item.seq());
        commands.push(item.finish());
    }
    loop {
        tokio::select! {
            _ = conn.closed() => return Ok(()),
            _ = tunnels.join_next(), if !tunnels.is_empty() => {},
            stream = conn.accept_bi() => {
                let (send, recv) = stream?;
                tunnels.spawn(tcp(runtime.clone(),ingress.clone(),conn.remote_address(),send,recv));
            },
            stream = conn.accept_uni(), if commands.len()<MAX_COMMANDS => {
                let item = Command::new(stream?);
                order.reading.insert(item.seq());
                commands.push(item.finish());
            },
            Some((seq,msg)) = commands.next(), if !commands.is_empty() => {
                let Some(buf) = msg else {
                    order.completed(seq, &[]);
                    continue;
                };
                if !order.completed(seq, &buf) {continue;}
                match buf.as_slice() {
                    [proto::VERSION, proto::CMD_DISSOCIATE, a,b] => {
                        let id = u16::from_be_bytes([*a,*b]);
                        datagrams.remove(id);
                        streams.remove(id);
                    },
                    [proto::VERSION, proto::CMD_PACKET, ..] => {
                        streams.push(&buf,conn,&runtime,&ingress);
                    },
                    [proto::VERSION, proto::CMD_HEARTBEAT] => {},
                    _ => bail!("invalid TUIC command"),
                }
            },
            msg = conn.read_datagram() => {
                let bytes = msg?;
                if bytes.starts_with(&[proto::VERSION, proto::CMD_PACKET]) {
                    datagrams.push(&bytes,conn,&runtime,&ingress);
                }
            },
        }
    }
}
