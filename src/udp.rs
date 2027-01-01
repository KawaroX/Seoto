//! One association per source/destination tuple. There is no global sweep:
//! the timed-out task removes its own sender, and TCP control EOF drops all.
use crate::{Engine, runtime::Runtime};
use anyhow::{Context, Result};
use meow_common::ConnType;
use smol_str::SmolStr;
use std::{
    cell::RefCell,
    future::poll_fn,
    task::{Poll, ready},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};

// Keep space for the longest SOCKS header before the full-size receive
// region. An unblocked direct reply can leave via the same worker scratch.
const SOCKS_HEADROOM: usize = 7 + u8::MAX as usize;
const MAX_DATAGRAM: usize = u16::MAX as usize;
// Raw Shadowsocks decrypts directly in the caller's buffer only when it
// spans 64 KiB. At 65535 it keeps a second 64 KiB Vec in *each* association.
// This is scratch capacity only; it never increases a wire format limit.
const RECEIVE_CAPACITY: usize = 1 << 16;
thread_local! {
    static DATAGRAM: RefCell<Box<[u8]>> =
        RefCell::new(vec![0;SOCKS_HEADROOM + RECEIVE_CAPACITY].into_boxed_slice());
}
pub enum Reply {
    Socks(Arc<UdpSocket>),
    Shadowsocks(std::sync::Weak<UdpSocket>, Arc<crate::ss_server::Server>),
    Vmess(Box<meow_proxy::vmess::server::Writer<TcpStream>>),
    Tuic(Arc<crate::tuic_server::Link>),
    #[cfg(target_os = "macos")]
    Tun(Arc<lwip::UdpSendHalf>, SocketAddr),
}
type Key = (SocketAddr, SmolStr, u16);

fn socks_datagram<'a>(dst: &'a mut [u8], host: &str, port: u16, data: &[u8]) -> Result<&'a [u8]> {
    use bytes::BufMut;
    let addr = host.parse::<IpAddr>().ok();
    let header = match addr {
        Some(IpAddr::V4(_)) => 10,
        Some(IpAddr::V6(_)) => 22,
        None => {
            anyhow::ensure!((1..=255).contains(&host.len()), "invalid SOCKS UDP name");
            7 + host.len()
        }
    };
    anyhow::ensure!(
        header <= dst.len() && data.len() <= dst.len() - header,
        "oversized SOCKS UDP packet"
    );
    let mut buf = &mut dst[..header + data.len()];
    buf.put_slice(&[0, 0, 0]);
    match addr {
        Some(IpAddr::V4(ip)) => {
            buf.put_u8(1);
            buf.put_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            buf.put_u8(4);
            buf.put_slice(&ip.octets());
        }
        None => {
            buf.put_u8(3);
            buf.put_u8(host.len() as u8);
            buf.put_slice(host.as_bytes());
        }
    }
    buf.put_u16(port);
    buf.put_slice(data);
    Ok(&dst[..header + data.len()])
}

fn socks_in_place<'a>(scratch: &'a mut [u8], host: &str, port: u16, n: usize) -> Result<&'a [u8]> {
    let (prefix, body) = scratch.split_at_mut(SOCKS_HEADROOM);
    let size = socks_datagram(prefix, host, port, &[])?.len();
    anyhow::ensure!(
        n <= body.len() && n <= MAX_DATAGRAM - size,
        "oversized SOCKS UDP packet"
    );
    let first = SOCKS_HEADROOM - size;
    prefix.copy_within(..size, first);
    Ok(&scratch[first..SOCKS_HEADROOM + n])
}

fn try_socks(socket: &UdpSocket, dst: SocketAddr, packet: &[u8]) -> Result<bool> {
    match socket.try_send_to(packet, dst) {
        Ok(n) => {
            anyhow::ensure!(n == packet.len(), "incomplete SOCKS UDP send");
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Reply {
    fn try_direct(&self, key: &Key, scratch: &mut [u8], n: usize) -> Result<bool> {
        match self {
            Self::Socks(socket) => {
                try_socks(socket, key.0, socks_in_place(scratch, &key.1, key.2, n)?)
            }
            #[cfg(target_os = "macos")]
            Self::Tun(sender, dst) => {
                // On saturation the queue hasn't consumed the datagram.
                // Keep this flow and wait outside the thread-local borrow.
                match sender.send_to(&scratch[SOCKS_HEADROOM..][..n], dst, &key.0) {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
                    Err(e) => Err(e.into()),
                }
            }
            _ => Ok(false),
        }
    }

    async fn write(&mut self, key: &Key, data: &[u8]) -> Result<()> {
        match self {
            Self::Vmess(writer) => writer.write_record(data).await?,
            Self::Tuic(link) => link.send(&key.1, key.2, data).await?,
            Self::Shadowsocks(socket, server) => {
                let socket = socket.upgrade().context("SS UDP listener retired")?;
                server.send_udp(&socket, key.0, &key.1, key.2, data).await?;
            }
            Self::Socks(socket) => loop {
                // A single UDP socket may have many writers. Each waiter
                // registers independently and borrows scratch only while
                // doing the synchronous syscall. Never park a shared page.
                let sent = DATAGRAM.with_borrow_mut(|scratch| -> Result<_> {
                    let packet = socks_datagram(&mut scratch[..MAX_DATAGRAM], &key.1, key.2, data)?;
                    try_socks(socket, key.0, packet)
                })?;
                if sent {
                    break;
                }
                socket.writable().await?;
            },
            #[cfg(target_os = "macos")]
            Self::Tun(sender, dst) => sender.send_to_wait(data, dst, &key.0).await?,
        }
        Ok(())
    }
}
type Table = HashMap<Key, mpsc::Sender<Vec<u8>>>;
pub struct Flows {
    ingress: Option<crate::listeners::Ingress>,
    runtime: Arc<Runtime>,
    table: Arc<Mutex<Table>>,
    lifetime: tokio::sync::watch::Sender<()>,
    udp_timeout: Duration,
}
impl Flows {
    pub(crate) fn is_empty(&self) -> bool {
        self.table.lock().unwrap().is_empty()
    }
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self::with_lifetime(runtime, tokio::sync::watch::channel(()).0)
    }
    pub(crate) fn for_listener(runtime: Arc<Runtime>, ingress: crate::listeners::Ingress) -> Self {
        let mut flows = Self::new(runtime);
        flows.ingress = Some(ingress);
        flows
    }
    fn with_lifetime(runtime: Arc<Runtime>, lifetime: tokio::sync::watch::Sender<()>) -> Self {
        Self {
            ingress: None,
            runtime,
            table: Default::default(),
            lifetime,
            udp_timeout: IDLE_TIMEOUT,
        }
    }
    #[cfg(target_os = "macos")]
    pub fn with_udp_timeout(mut self, timeout: Duration) -> Self {
        self.udp_timeout = timeout;
        self
    }
    // A live association already owns its return path. Avoid two shared
    // reference-count updates per packet on the listener's socket.
    pub(crate) fn send_with(
        &mut self,
        src: SocketAddr,
        host: SmolStr,
        port: u16,
        data: impl Into<Vec<u8>>,
        reply: impl FnOnce() -> Reply,
    ) {
        let key = (src, host, port);
        let mut map = self.table.lock().unwrap();
        if let Some(tx) = map.get(&key) {
            match tx.try_reserve() {
                Ok(slot) => {
                    slot.send(data.into());
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(_) => {}
            }
        }
        if map.len() >= 65536 {
            return;
        }
        // Share one per-connection admission budget across all TUIC UDP
        // association IDs, both native and stream relay modes.
        let reply = reply();
        let permit = if let Reply::Tuic(link) = &reply {
            let Some(slot) = link.admit() else { return };
            Some(slot)
        } else {
            None
        };
        let (tx, rx) = mpsc::channel(128);
        let _ = tx.try_send(data.into());
        let instance = tx.downgrade();
        map.insert(key.clone(), tx);
        let table = Arc::downgrade(&self.table);
        let engine = self.runtime.current();
        let mut lifetime = self.lifetime.subscribe();
        let udp_timeout = self.udp_timeout;
        let ingress = self.ingress.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // TCP control EOF cancels even a pending dial. A closed mpsc
            // channel on its own would still drain already queued packets.
            tokio::select! {
                biased;
                _=lifetime.changed()=>return,
                _=session(engine, &key, Input::Queue(rx), ingress.as_ref(), reply, udp_timeout)=>{},
            }
            if let (Some(table), Some(old)) = (table.upgrade(), instance.upgrade()) {
                let mut map = table.lock().unwrap();
                if map.get(&key).is_some_and(|s| s.same_channel(&old)) {
                    map.remove(&key);
                    // An idle long-lived listener need not keep a burst's
                    // entire hash table. Never evict live associations.
                    if map.is_empty() && map.capacity() > 1024 {
                        *map = HashMap::new();
                    }
                }
            }
        });
    }
}

pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

// Both halves run in a single select! task. Publish their most recent
// successful I/O without waking a separate watchdog on every packet.
struct Activity {
    epoch: Instant,
    timeout: Duration,
    elapsed_ns: AtomicU64,
}

impl Activity {
    fn new(epoch: Instant, timeout: Duration) -> Self {
        Self {
            epoch,
            timeout,
            elapsed_ns: AtomicU64::new(0),
        }
    }

    fn touch(&self, now: Instant) {
        self.elapsed_ns
            .store((now - self.epoch).as_nanos() as u64, Ordering::Relaxed);
    }

    fn deadline(&self) -> Instant {
        self.epoch + Duration::from_nanos(self.elapsed_ns.load(Ordering::Relaxed)) + self.timeout
    }

    async fn until_idle(&self, io: impl Future<Output = Result<()>>) -> Result<()> {
        tokio::pin!(io);
        let timer = tokio::time::sleep_until(self.deadline());
        tokio::pin!(timer);
        poll_fn(|cx| {
            // Process queued traffic before a simultaneous idle expiry.
            // Update one pinned timer per poll, even if the I/O futures
            // consumed a burst. Tokio can extend it in-place without
            // scheduling the session task at the obsolete deadline.
            if let Poll::Ready(result) = io.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            let deadline = self.deadline();
            if timer.deadline() != deadline {
                timer.as_mut().reset(deadline);
            }
            timer.as_mut().poll(cx).map(|()| Ok(()))
        })
        .await
    }
}

enum Input {
    Queue(mpsc::Receiver<Vec<u8>>),
    Vmess(Box<meow_proxy::vmess::server::Reader<TcpStream>>),
}

// Each authenticated VMess UDP stream owns a single destination. Read
// frames directly under the normal session's deadline and backpressure.
pub(crate) async fn vmess(
    engine: Arc<Engine>,
    src: SocketAddr,
    ingress: crate::listeners::Ingress,
    accepted: meow_proxy::vmess::server::Accepted<TcpStream>,
) -> Result<()> {
    let key = (src, accepted.host.into(), accepted.port);
    session(
        engine,
        &key,
        Input::Vmess(Box::new(accepted.reader)),
        Some(&ingress),
        Reply::Vmess(Box::new(accepted.writer)),
        IDLE_TIMEOUT,
    )
    .await
}

async fn session(
    engine: Arc<Engine>,
    key: &Key,
    mut input: Input,
    ingress: Option<&crate::listeners::Ingress>,
    mut reply: Reply,
    udp_timeout: Duration,
) -> Result<()> {
    let kind = match reply {
        Reply::Socks(_) => ConnType::Socks5,
        Reply::Shadowsocks(..) => ConnType::Shadowsocks,
        Reply::Vmess(_) => ConnType::Vmess,
        Reply::Tuic(_) => ConnType::Tuic,
        #[cfg(target_os = "macos")]
        Reply::Tun(..) => ConnType::Tun,
    };
    let (conn, addr, flow) = meow_common::dial::with_dial_deadline(
        tokio::time::Instant::now() + Duration::from_secs(20),
        async {
            let (p, mut m, rule) = engine
                .route(key.0, &key.1, key.2, kind, true, ingress)
                .await?;
            let flow = engine.connections.track(&engine, p, &m, rule, ingress);
            // A retry with a resolved address must keep the original UDP
            // member, including round-robin fronts and nested selectors.
            let mut lease = meow_proxy::group::UdpSelectionLease::default();
            let conn = match tokio::select! {
                r = flow.dial(&engine, p, lease.dial(p.dial_udp(&m))) => r,
                _ = flow.cancelled() => anyhow::bail!("closed by controller"),
            } {
                // Vision Mux.Cool requires a literal destination. Preserve
                // delegated name resolution on all transports that support it.
                Err(meow_common::MeowError::NotSupported(_)) if m.domain_udp_target().is_some() => {
                    let ip = engine
                        .resolver
                        .resolve_ip(&m.host)
                        .await?
                        .context("UDP target has no address")?;
                    m.dst_ip = Some(ip);
                    m.host = SmolStr::default();
                    tokio::select! {
                        r = flow.dial(&engine, p, lease.dial(p.dial_udp(&m))) => r?,
                        _ = flow.cancelled() => anyhow::bail!("closed by controller"),
                    }
                }
                result => result?,
            };
            let dest = SocketAddr::new(m.dst_ip.unwrap_or(IpAddr::from([0; 4])), key.2);
            Ok::<_, anyhow::Error>((conn, dest, flow))
        },
    )
    .await??;
    // A live packet connection owns its transport. Retain neither the
    // full routing generation nor its provider tables until UDP idle expiry.
    drop(engine);
    let conn: Arc<dyn meow_common::ProxyPacketConn> = conn.into();
    // The outer lifetime select can cancel a pending read on retirement.
    // Release transport-specific queues in that case as well as on EOF.
    struct ClosePacket<'a>(&'a dyn meow_common::ProxyPacketConn);
    impl Drop for ClosePacket<'_> {
        fn drop(&mut self) {
            let _ = self.0.close();
        }
    }
    let _close = ClosePacket(conn.as_ref());
    let activity = Activity::new(Instant::now(), udp_timeout);
    let sender = async {
        let mut data = Vec::new();
        loop {
            match &mut input {
                Input::Queue(rx) => {
                    let Some(packet) = rx.recv().await else { break };
                    if rx.is_closed() {
                        break;
                    }
                    data = packet;
                }
                Input::Vmess(reader) => {
                    if !reader.read_record(&mut data).await? {
                        break;
                    }
                }
            }
            let n = conn.write_packet(&data, &addr).await?;
            activity.touch(Instant::now());
            flow.up.add(n);
            if matches!(input, Input::Queue(_)) || data.capacity() > 4096 {
                data = Vec::new();
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let receiver = async {
        let fast = conn.clone().poll_packet_conn();
        let owned = conn.owned_packet_reader();
        let mut buf = if fast.is_none() && owned.is_none() {
            vec![0; 65535]
        } else {
            Vec::new()
        };
        let accepts = |source: SocketAddr| {
            let peer = conn.local_udp_destination(addr).unwrap_or(addr);
            source.ip().is_unspecified() || peer.ip().is_unspecified() || source == peer
        };
        loop {
            // A queued or framed transport can hand us the complete packet
            // it already owns. Retain it through the downstream await only.
            let n = if let Some(socket) = &fast {
                let outcome = poll_fn(|cx| {
                    DATAGRAM.with_borrow_mut(|scratch| -> Poll<Result<_>> {
                        let (n, source) =
                            ready!(socket.poll_read_packet(cx, &mut scratch[SOCKS_HEADROOM..]))?;
                        if !accepts(source) {
                            return Poll::Ready(Ok(None));
                        }
                        let sent = reply.try_direct(key, scratch, n)?;
                        if !sent {
                            // Asynchronous encoders and a blocked socket need
                            // private storage across their await, never before.
                            buf.extend_from_slice(&scratch[SOCKS_HEADROOM..][..n]);
                        }
                        Poll::Ready(Ok(Some((n, sent))))
                    })
                })
                .await?;
                let Some((n, sent)) = outcome else { continue };
                if !sent {
                    reply.write(key, &buf).await?;
                    // SOCKS and TUN normally send from worker scratch. Free
                    // the temporary copy once the blocked write completes.
                    if buf.capacity() > 4096
                        || !matches!(
                            reply,
                            Reply::Vmess(_) | Reply::Tuic(_) | Reply::Shadowsocks(..)
                        )
                    {
                        buf = Vec::new();
                    } else {
                        buf.clear();
                    }
                }
                n
            } else {
                let packet;
                let (data, source) = if let Some(reader) = owned {
                    packet = reader.read_owned().await?;
                    (packet.data.as_ref(), packet.addr)
                } else {
                    let (n, source) = conn.read_packet(&mut buf).await?;
                    (&buf[..n], source)
                };
                if !accepts(source) {
                    continue;
                }
                reply.write(key, data).await?;
                data.len()
            };
            activity.touch(Instant::now());
            flow.down.add(n);
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    // The same futures stay alive across deadline changes. Cancelling a
    // framed read on each send would discard partially received packets.
    activity
        .until_idle(async {
            tokio::select! {r=sender=>r,r=receiver=>r,_=flow.cancelled()=>Ok(())}
        })
        .await
}
fn parse(packet: &[u8]) -> Option<(SmolStr, u16, &[u8])> {
    if packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let (host, pos) = match packet.get(3)? {
        1 => (
            smol_str::format_smolstr!(
                "{}",
                IpAddr::from(<[u8; 4]>::try_from(packet.get(4..8)?).ok()?)
            ),
            8,
        ),
        4 => (
            smol_str::format_smolstr!(
                "{}",
                IpAddr::from(<[u8; 16]>::try_from(packet.get(4..20)?).ok()?)
            ),
            20,
        ),
        3 => {
            let end = 5 + usize::from(*packet.get(4)?);
            (
                SmolStr::new(std::str::from_utf8(packet.get(5..end)?).ok()?),
                end,
            )
        }
        _ => return None,
    };
    Some((
        host,
        u16::from_be_bytes(packet.get(pos..pos + 2)?.try_into().ok()?),
        &packet[pos + 2..],
    ))
}
pub(crate) async fn ss_listen(
    runtime: Arc<Runtime>,
    address: SocketAddr,
    accepted: Arc<crate::listeners::Listener>,
    socket: Arc<UdpSocket>,
    lifetime: tokio::sync::watch::Sender<()>,
) -> Result<()> {
    let server = accepted.ss.as_ref().context("missing SS server")?.clone();
    let mut flows = Flows::with_lifetime(runtime, lifetime);
    flows.ingress = Some(crate::listeners::Ingress {
        address,
        local_ip: address.ip(),
        user: None,
        accepted: accepted.clone(),
    });
    loop {
        poll_fn(|cx| {
            DATAGRAM.with_borrow_mut(|bytes| {
                let mut buf = tokio::io::ReadBuf::new(bytes);
                let src = ready!(socket.poll_recv_from(cx, &mut buf))?;
                // Reject an unauthenticated datagram before it can allocate
                // an association, initiate DNS or even enter the rule engine.
                if accepted.permits(src.ip())
                    && let Ok((n, host, port)) = server.decrypt_udp(buf.filled_mut())
                    && let Some(data) = buf.filled().get(..n)
                {
                    flows.send_with(src, host, port, data, || {
                        Reply::Shadowsocks(Arc::downgrade(&socket), server.clone())
                    });
                }
                Poll::Ready(std::io::Result::Ok(()))
            })
        })
        .await?;
    }
}

pub async fn associate(
    mut tcp: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    runtime: Arc<Runtime>,
    peer_ip: IpAddr,
    port: u16,
    ingress: crate::listeners::Ingress,
) -> Result<()> {
    let socket = Arc::new(UdpSocket::bind((ingress.local_ip, 0)).await?);
    crate::inbound::socks_reply(&mut tcp, 0, socket.local_addr()?).await?;
    let mut pin = (port != 0).then_some(port);
    let mut flows = Flows::new(runtime);
    flows.ingress = Some(ingress);
    let mut eof = [0];
    loop {
        let receive = poll_fn(|cx| {
            DATAGRAM.with_borrow_mut(|bytes| {
                let mut buf = tokio::io::ReadBuf::new(bytes);
                let src = ready!(socket.poll_recv_from(cx, &mut buf))?;
                if peer_ip == src.ip() && pin.is_none_or(|p| p == src.port()) {
                    if let Some((host, port, data)) =
                        parse(buf.filled()).filter(|(_, p, _)| *p != 0)
                    {
                        pin = Some(src.port());
                        flows.send_with(src, host, port, data, || Reply::Socks(socket.clone()));
                    }
                }
                Poll::Ready(std::io::Result::Ok(()))
            })
        });
        tokio::select! {
            _=tcp.read(&mut eof)=>return Ok(()),
            result=receive=>result?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_udp_scratch_roundtrip_and_bounds() {
        let mut dst = vec![0; 65535];
        for (name, size) in [("127.0.0.1", 10), ("2001:db8::2", 22), ("example.org", 18)] {
            for n in [0, 1200, 65535 - size] {
                let data = vec![0xad; n];
                let packet = socks_datagram(&mut dst, name, 60000, &data).unwrap();
                assert_eq!(packet.len(), size + n);
                assert_eq!(parse(packet), Some((name.into(), 60000, data.as_slice())));
                assert!(socks_datagram(&mut dst[..size + n - 1], name, 60000, &data).is_err());
            }
        }
        assert!(socks_datagram(&mut dst, &"x".repeat(256), 53, &[]).is_err());
    }

    #[test]
    fn direct_socks_framing_leaves_payload_intact_for_blocked_or_full_sends() {
        let mut scratch = DATAGRAM.with_borrow(|scratch| scratch.to_vec());
        assert_eq!(scratch[SOCKS_HEADROOM..].len(), 65536);
        let mut normal = vec![0; MAX_DATAGRAM];
        for (host, header) in [
            ("127.0.0.1", 10),
            ("::1", 22),
            ("test.example", 19),
            (&"a".repeat(255), 262),
        ] {
            for n in [0, 1, 1200, 8190, MAX_DATAGRAM - header] {
                let bytes: Vec<_> = (0..n).map(|x| x as u8).collect();
                scratch[SOCKS_HEADROOM..][..n].copy_from_slice(&bytes);
                let packet = socks_in_place(&mut scratch, host, 5353, n).unwrap();
                assert_eq!(
                    packet,
                    socks_datagram(&mut normal, host, 5353, &bytes).unwrap()
                );
                assert_eq!(&scratch[SOCKS_HEADROOM..][..n], bytes.as_slice());
            }
            assert!(socks_in_place(&mut scratch, host, 5353, MAX_DATAGRAM - header + 1).is_err());
        }
    }

    #[test]
    fn udp_idle_deadline_keeps_subsecond_activity() {
        let now = Instant::now();
        let clock = Activity::new(now, IDLE_TIMEOUT);
        for millis in [0, 999, 1001, 89_999, 90_001] {
            let at = now + Duration::from_millis(millis);
            clock.touch(at);
            assert_eq!(clock.deadline(), at + Duration::from_secs(90));
        }
    }

    #[test]
    fn custom_idle_period_applies_to_the_last_packet_without_rounding_down() {
        let now = Instant::now();
        for seconds in [1, 17, meow_common::MAX_DURATION_SECS] {
            let period = Duration::from_secs(seconds);
            let clock = Activity::new(now, period);
            assert_eq!(clock.deadline(), now + period);
            for micros in [1, 999, 1_001, 999_999, 1_000_001] {
                let at = now + Duration::from_micros(micros);
                clock.touch(at);
                assert_eq!(clock.deadline(), at + period);
            }
        }
    }

    #[tokio::test]
    async fn udp_ready_traffic_wins_over_old_idle_deadline() {
        let expired = Instant::now() - IDLE_TIMEOUT - Duration::from_secs(1);
        let clock = Activity::new(expired, IDLE_TIMEOUT);
        let io = async {
            clock.touch(Instant::now());
            std::future::pending::<Result<()>>().await
        };
        tokio::select! {
            biased;
            _ = clock.until_idle(io) => panic!("closed despite fresh traffic"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => (),
        }
        let old = Activity::new(expired, IDLE_TIMEOUT);
        tokio::time::timeout(
            Duration::from_secs(1),
            old.until_idle(std::future::pending()),
        )
        .await
        .unwrap()
        .unwrap();
    }
}
