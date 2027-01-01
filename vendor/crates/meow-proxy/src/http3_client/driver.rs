//! The quiche driver for one HTTP/3 connection: a single task owning the UDP
//! socket, the `quiche::Connection` and its `quiche::h3::Connection`. It runs
//! the QUIC event loop and bridges quiche's synchronous state machine to the
//! async [`H3Stream`] handles the pool hands out.
//!
//! The pool never touches quiche: it sends [`Cmd`]s (open a CONNECT stream,
//! write bytes) and reads payload over per-stream channels. Read-side
//! backpressure is real — the driver stops pulling a stream's body while that
//! stream's inbound channel is full, so a stalled consumer throttles the
//! endpoint through QUIC flow control, and `read_notify` wakes the driver
//! when the consumer drains.

use super::stream::{H3Stream, WRITE_BUFFER_BYTES};
use http::StatusCode;
use meow_transport::datagram::{try_poll_recv_once, SocketIo};
use quiche::h3::{self, NameValue as _};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::ReadBuf,
    net::UdpSocket,
    sync::{mpsc, mpsc::error::TrySendError, oneshot, Notify, OwnedSemaphorePermit, Semaphore},
};
use tokio_util::sync::CancellationToken;

/// The datagram endpoint the driver reads and writes: either a bound
/// `UdpSocket` (the direct path) or an injected connected `SocketIo` — a
/// `dialer-proxy` front's UDP association bridged by `PacketConnSocket`,
/// whose peer is implicit: `send` ignores `dest`, `recv` reports the
/// association's bound peer.
pub(crate) enum Socket {
    #[allow(dead_code)] // also used by TrustTunnel when enabled
    Raw(UdpSocket),
    #[cfg(target_os = "macos")]
    Pinned {
        socket: UdpSocket,
        peer: SocketAddr,
        refused_at: Option<std::time::Instant>,
    },
    Io {
        io: Box<dyn SocketIo>,
        /// The address quiche sees as this path's peer — the association's
        /// `UdpTarget` (or a locally-resolved cosmetic stand-in for a
        /// `Name` target). Received datagrams report it as `from`.
        peer: SocketAddr,
    },
}

use crate::quic_scratch::{Scratch, RECV_BYTES};
const _: () = assert!(RECV_BYTES >= BODY_CHUNK_BYTES);
const _: () = assert!(RECV_BYTES >= super::tls::MAX_SEND_UDP_PAYLOAD);

impl Socket {
    /// Darwin reports asynchronous port-unreachable on connected UDP. Never
    /// fail a working session on ICMP, or count two fragments of a single
    /// ClientHello as independent evidence. Silence still gets the full PTOs.
    #[cfg(target_os = "macos")]
    fn refusal_is_terminal(&mut self, conn: &quiche::Connection) -> Option<bool> {
        let Self::Pinned { refused_at, .. } = self else {
            return None;
        };
        Some(repeated_refusal(
            refused_at,
            std::time::Instant::now(),
            conn.is_established() || conn.stats().recv != 0,
        ))
    }

    fn transient(
        &mut self,
        conn: &quiche::Connection,
        shared: &Shared,
        error: &io::Error,
        send: bool,
    ) -> bool {
        #[cfg(target_os = "macos")]
        if error.kind() == io::ErrorKind::ConnectionRefused {
            if let Some(terminal) = self.refusal_is_terminal(conn) {
                if conn.is_established() {
                    // Do not kill or replay existing streams on an ICMP
                    // notification. Stop assigning NEW streams to this path.
                    shared.suspect();
                }
                return !terminal;
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (conn, shared);
        if send {
            is_transient_udp_send_error(error)
        } else {
            crate::dialer::is_transient_udp_recv_error(error)
        }
    }

    /// Await one datagram. `Raw` reports the real source; `Io` reports the
    /// association's bound peer — its reads are connected-mode and carry
    /// no source address.
    async fn recv_from(&mut self) -> io::Result<(Scratch, usize, SocketAddr)> {
        std::future::poll_fn(|cx| {
            use std::task::{ready, Poll};
            // Park on the socket's waker without reserving storage in
            // each sleeping driver. The driver is the only socket reader.
            let mut bytes = Scratch::take();
            let mut rb = ReadBuf::new(&mut bytes.0);
            let from = match self {
                Self::Raw(socket) => ready!(socket.poll_recv_from(cx, &mut rb))?,
                #[cfg(target_os = "macos")]
                Self::Pinned { socket, peer, .. } => {
                    ready!(socket.poll_recv(cx, &mut rb))?;
                    *peer
                }
                Self::Io { io, peer } => {
                    ready!(io.poll_recv(cx, &mut rb))?;
                    *peer
                }
            };
            let n = rb.filled().len();
            Poll::Ready(Ok((bytes, n, from)))
        })
        .await
    }

    /// Non-blocking companion to [`Self::recv_from`], for the drain pass
    /// after the select arm's awaited read. `Ok(None)` ends the batch.
    pub(crate) fn try_recv_from(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        match self {
            Self::Raw(socket) => match socket.try_recv_from(buf) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            },
            #[cfg(target_os = "macos")]
            Self::Pinned { socket, peer, .. } => match socket.try_recv(buf) {
                Ok(n) => Ok(Some((n, *peer))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            },
            Self::Io { io, peer } => {
                // The noop-waker contract this relies on — the enclosing
                // select re-polls `poll_recv` on its next wakeup — lives
                // on `try_poll_recv_once`.
                try_poll_recv_once(&mut **io, buf).map(|o| o.map(|n| (n, *peer)))
            }
        }
    }

    /// One datagram out. `Io` ignores `dest` — the endpoint is bound to the
    /// association's peer, so `debug_assert` it matches what quiche asked
    /// for rather than silently routing elsewhere.
    pub(crate) async fn send_to(&mut self, buf: &[u8], dest: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Raw(socket) => socket.send_to(buf, dest).await,
            #[cfg(target_os = "macos")]
            Self::Pinned { socket, peer, .. } => {
                if *peer != dest {
                    return Err(io::Error::other("unexpected QUIC destination"));
                }
                socket.send(buf).await
            }
            Self::Io { io, peer } => {
                debug_assert_eq!(
                    *peer, dest,
                    "injected endpoint must only send to its bound peer"
                );
                std::future::poll_fn(|cx| io.poll_send(cx, buf)).await
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn repeated_refusal(
    first: &mut Option<std::time::Instant>,
    now: std::time::Instant,
    has_reply: bool,
) -> bool {
    !has_reply && now.duration_since(*first.get_or_insert(now)) >= Duration::from_millis(750)
}

/// HTTP/3 error codes this client sends (PROTOCOL.md §10.2).
const H3_NO_ERROR: u64 = 0x100;
const H3_REQUEST_CANCELLED: u64 = 0x10c;

const CMD_CHANNEL_CAP: usize = 256;
const STREAM_READ_CHANNEL_CAP: usize = 16;
const BODY_CHUNK_BYTES: usize = 16 * 1024;
/// Datagrams fed to quiche per socket wakeup before the driver flushes. One
/// flush then acknowledges the whole batch, where a flush per datagram sent
/// an ACK (and a syscall) for every packet of a download. 128 keeps a
/// saturated download draining the socket inside one wakeup — at ~1400 B a
/// pass is ~180 KB, the same order as the queues feeding it.
const RECV_BATCH: usize = 128;
/// Commands handled per wakeup, for the same reason on the upload side.
const CMD_BATCH: usize = 64;
/// An ACK-only flush is held back until this many datagrams have been
/// accepted by quiche across payload-delivering wakeups since the last
/// flush: a pure ACK-only wakeup owes no ACK, so it neither starts a
/// hold nor keeps one alive — though a wakeup that also delivered
/// payload counts every datagram it accepted...
const ACK_COALESCE_PKTS: u32 = 8;
/// ...or the first of them is this old, whichever comes first. The real
/// bound adds the OS timer tick — ~1 ms on Linux, up to ~16 ms at
/// Windows' default 15.6 ms resolution — and still lands far below the
/// 25 ms default `max_ack_delay`, so loss recovery is unaffected. With
/// [`ACK_COALESCE_PKTS`] this is a deliberate RFC 9000 §13.2.2 deviation —
/// fewer ACKs than one-per-two during bursts, bounded by the delay.
const ACK_COALESCE_DELAY: Duration = Duration::from_micros(200);
/// An ACK may ride on upstream data, so nothing is held back while an
/// application command arrived within this window (request/response,
/// uploads).
const ACK_COALESCE_APP_QUIET: Duration = Duration::from_millis(1);
/// A `Sleep` cannot be disarmed, so a hold that ends early parks
/// `ack_timer` this far out instead of leaving the old deadline armed —
/// armed it would fire a wakeup the `ack_since.is_some()` arm guard just
/// discards, an empty loop iteration per hold. The next hold re-arms it.
const ACK_TIMER_PARKED: Duration = Duration::from_secs(86400);

/// The ACK-coalescing thresholds the driver runs with — a parameter rather
/// than the raw constants so a test can pin them: `http3::tests`'s download
/// test holds `delay` open for a whole transfer, leaving [`ACK_COALESCE_PKTS`]
/// the only hold-ender and the measured ACK ratio independent of how fast
/// the runner's timer is. Production always takes `Self::default()`.
pub(crate) struct AckCoalesce {
    pub(crate) pkts: u32,
    pub(crate) delay: Duration,
    /// Optional client PING interval. XHTTP needs it to keep long-lived idle
    /// tunnels inside the QUIC idle timeout; TrustTunnel pools its
    /// connections and re-dials, so it leaves this `None`.
    pub(crate) keepalive: Option<Duration>,
}

impl Default for AckCoalesce {
    fn default() -> Self {
        Self {
            pkts: ACK_COALESCE_PKTS,
            delay: ACK_COALESCE_DELAY,
            keepalive: None,
        }
    }
}

/// Pool → driver commands.
pub(crate) enum Cmd {
    /// Open a request stream and deliver `(status, stream)` once the
    /// response headers arrive (TrustTunnel CONNECT).
    #[cfg_attr(
        not(feature = "trusttunnel-h3"),
        allow(
            dead_code,
            reason = "only TrustTunnel's H3 transport uses buffered opens"
        )
    )]
    Open {
        headers: Vec<h3::Header>,
        fin: bool,
        reply: oneshot::Sender<io::Result<(StatusCode, H3Stream)>>,
    },
    /// Open a request stream whose body the caller streams immediately while
    /// response headers are awaited separately. The stream handle is
    /// delivered as soon as the request HEADERS are queued; the status
    /// settles once the response headers arrive.
    #[cfg_attr(
        not(feature = "xhttp-h3"),
        allow(dead_code, reason = "only XHTTP's HTTP/3 layer uses streaming opens")
    )]
    OpenStreaming {
        headers: Vec<h3::Header>,
        fin: bool,
        stream_reply: oneshot::Sender<io::Result<H3Stream>>,
        status_reply: oneshot::Sender<io::Result<StatusCode>>,
    },
    Write {
        id: u64,
        data: Vec<u8>,
        permit: OwnedSemaphorePermit,
        /// The last DATA chunk of a finite packet-up POST.
        fin: bool,
    },
}

enum OpenKind {
    Buffered(oneshot::Sender<io::Result<(StatusCode, H3Stream)>>),
    Streaming {
        stream_reply: oneshot::Sender<io::Result<H3Stream>>,
        status_reply: oneshot::Sender<io::Result<StatusCode>>,
    },
}

impl OpenKind {
    fn is_closed(&self) -> bool {
        match self {
            Self::Buffered(reply) => reply.is_closed(),
            Self::Streaming {
                stream_reply,
                status_reply,
            } => stream_reply.is_closed() || status_reply.is_closed(),
        }
    }

    fn send_err(self, kind: io::ErrorKind, message: String) {
        match self {
            Self::Buffered(reply) => {
                let _ = reply.send(Err(io::Error::new(kind, message)));
            }
            Self::Streaming {
                stream_reply,
                status_reply,
            } => {
                let _ = stream_reply.send(Err(io::Error::new(kind, message.clone())));
                let _ = status_reply.send(Err(io::Error::new(kind, message)));
            }
        }
    }

    fn send_io_error(self, error: &io::Error) {
        match self {
            Self::Buffered(reply) => {
                let _ = reply.send(Err(clone_error(error)));
            }
            Self::Streaming {
                stream_reply,
                status_reply,
            } => {
                let _ = stream_reply.send(Err(clone_error(error)));
                let _ = status_reply.send(Err(clone_error(error)));
            }
        }
    }
}

enum OpenReply {
    Buffered(oneshot::Sender<io::Result<(StatusCode, H3Stream)>>),
    Streaming(oneshot::Sender<io::Result<StatusCode>>),
}

/// An open request waiting for stream credit.
struct PendingOpen {
    headers: Vec<h3::Header>,
    fin: bool,
    kind: OpenKind,
}

/// Driver → [`H3Stream`] read items.
pub(crate) enum ReadItem {
    Data(Vec<u8>),
    Eof,
    Err(io::ErrorKind),
}

/// What the pool can learn about a live connection without asking the driver.
pub(crate) struct Shared {
    pub(crate) unresponsive: AtomicBool,
    /// Streams already open plus the peer's remaining credit: how many
    /// streams this connection could carry in total, right now. The pool
    /// compares its own lease count against it, so a connection whose credit
    /// has run out stops attracting dials and the pool spreads instead.
    pub(crate) ceiling: AtomicUsize,
    /// The peer's remaining bidirectional stream credit.
    pub(crate) credit: AtomicUsize,
    /// Credit increased or the connection stopped admitting new streams.
    pub(crate) admission_changed: Notify,
    pub(crate) closed: AtomicBool,
    /// Sticky admission state: stream credit cannot undo a GOAWAY.
    pub(crate) accepting: AtomicBool,
}

impl Shared {
    fn suspect(&self) {
        if !self.unresponsive.swap(true, Ordering::AcqRel) {
            self.admission_changed.notify_waiters();
        }
    }
}

struct WriteChunk {
    data: Vec<u8>,
    offset: usize,
    /// Returning this permit makes the corresponding bytes writable again.
    _permit: Option<OwnedSemaphorePermit>,
}

struct StreamState {
    read_tx: mpsc::Sender<ReadItem>,
    out: VecDeque<WriteChunk>,
    capacity: Arc<Semaphore>,
    /// Buffered: the `(status, stream)` reply, taken when response headers
    /// arrive. Streaming: the status reply, with the handle already handed
    /// out at request time (so `handle` is `None`).
    reply: Option<OpenReply>,
    // XHTTP delivers the handle immediately. Keep the larger handle out of
    // every hash bucket, including vacant entries in a long-lived H3 pool.
    handle: Option<Box<H3Stream>>,
    /// Ordinary streams signal shutdown after flushing. For a finite POST,
    /// the driver instead acknowledges the final chunk via the same flag.
    shutdown: Arc<AtomicBool>,
    /// The last queued chunk ends a finite POST. Set only after the driver
    /// has received the final command, so FIN cannot overtake queued DATA.
    packet_end: bool,
    fin_sent: bool,
    /// True once a final (non-1xx) response status was delivered.
    final_response: bool,
    /// The peer has body bytes for us that `recv_body` has not drained yet.
    body_readable: bool,
    // pump_body always flushes the previous chunk before reading another.
    // Even under backpressure there is only one chunk outside the channel.
    inbound: Option<Vec<u8>>,
    eof_pending: bool,
    eof_sent: bool,
    read_closed: bool,
    failure: Option<io::ErrorKind>,
}

impl StreamState {
    fn abandoned(&self) -> bool {
        match (&self.reply, &self.handle) {
            // Still awaiting the response: the caller giving up (a timeout,
            // a cancelled dial, or an aborted status watch) is the way out.
            // For a streaming open the stream handle may already have been
            // dropped once its write half finished — the response status is
            // still owed to the live status receiver.
            (Some(OpenReply::Buffered(reply)), _) => reply.is_closed(),
            (Some(OpenReply::Streaming(reply)), _) => reply.is_closed(),
            // Streaming opens have already handed out the stream handle, so
            // abandonment follows the reader closing just like a delivered
            // buffered stream.
            _ => {
                self.read_tx.is_closed()
                    && (!self.shutdown.load(Ordering::Acquire) || self.fin_sent)
            }
        }
    }

    fn finished(&self) -> bool {
        self.fin_sent && (self.eof_sent || self.read_closed)
    }

    /// Fail the stream: the caller (or the reader) learns why, and nothing
    /// more is written.
    fn fail(&mut self, kind: io::ErrorKind, reason: &'static str) {
        if self.failure.is_some() {
            return;
        }
        self.failure = Some(kind);
        self.capacity.close();
        self.out.clear();
        self.fin_sent = true;
        self.eof_pending = true;
        if let Some(reply) = self.reply.take() {
            self.handle = None;
            let message = reason.to_string();
            match reply {
                OpenReply::Buffered(reply) => {
                    let _ = reply.send(Err(io::Error::new(kind, message)));
                }
                OpenReply::Streaming(status_reply) => {
                    let _ = status_reply.send(Err(io::Error::new(kind, message)));
                }
            }
        }
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        // A fast peer can finish its 200 response before the POST's last
        // DATA. Both halves then finish in this turn, before the sender
        // polls flush again. Its only outstanding operation is collecting
        // the returned permits. Closing them would turn success into EPIPE.
        if !self.packet_end || !self.fin_sent || self.failure.is_some() {
            self.capacity.close();
        }
    }
}

/// Driver state that is *not* the quiche connection, so helpers can borrow it
/// alongside `&mut conn`.
struct State {
    socket: Socket,
    ech: Option<super::tls::EchCheck>,
    local: SocketAddr,
    cmd_tx: mpsc::WeakSender<Cmd>,
    cmd_rx: mpsc::Receiver<Cmd>,
    read_notify: Arc<Notify>,
    streams: HashMap<u64, StreamState>,
    /// CONNECTs quiche has no stream credit for yet. They are retried every
    /// iteration, which is what absorbs the race between the pool reading
    /// [`Shared::credit`] and this driver spending it.
    queued: VecDeque<PendingOpen>,
    // Downlink GETs are complete requests. Publish their handles only
    // after giving the connected UDP socket a chance to report refusal.
    downlinks: Vec<(oneshot::Sender<io::Result<H3Stream>>, H3Stream)>,
    shared: Arc<Shared>,
    /// ACK-coalescing thresholds — see [`AckCoalesce`].
    coalesce: AckCoalesce,
}

/// Dial state through to a connection the pool can use: resolves once the
/// QUIC handshake completes, HTTP/3 is negotiated and its control streams are
/// up. Everything the connection owns stops when `cancel` fires.
pub(crate) async fn spawn(
    socket: Socket,
    local: SocketAddr,
    conn: quiche::Connection,
    ech: Option<super::tls::EchCheck>,
    coalesce: AckCoalesce,
    cancel: CancellationToken,
) -> io::Result<(mpsc::Sender<Cmd>, Arc<Shared>)> {
    let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
    let shared = Arc::new(Shared {
        unresponsive: AtomicBool::new(false),
        ceiling: AtomicUsize::new(usize::MAX),
        credit: AtomicUsize::new(usize::MAX),
        admission_changed: Notify::new(),
        closed: AtomicBool::new(false),
        accepting: AtomicBool::new(true),
    });
    let state = State {
        socket,
        ech,
        local,
        cmd_tx: cmd_tx.downgrade(),
        cmd_rx,
        read_notify: Arc::new(Notify::new()),
        streams: HashMap::new(),
        queued: VecDeque::new(),
        downlinks: Vec::new(),
        shared: Arc::clone(&shared),
        coalesce,
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let driving = Arc::clone(&shared);
    let canceled = cancel.clone();
    super::spawn_scoped(async move {
        tokio::select! {
            () = canceled.cancelled() => {}
            () = run(state, conn, ready_tx) => {}
        }
        driving.closed.store(true, Ordering::Relaxed);
        driving.accepting.store(false, Ordering::Release);
        driving.admission_changed.notify_waiters();
        canceled.cancel();
    });
    match ready_rx.await {
        Ok(Ok(())) => Ok((cmd_tx, shared)),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "HTTP/3 driver stopped before the handshake completed",
        )),
    }
}

static ESTABLISHED: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn established_connections() -> usize {
    ESTABLISHED.load(Ordering::Relaxed)
}

// One guard per negotiated HTTP/3 transport, including an idle pooled
// connection. Cancellation drops this guard just like a clean close.
struct Established;
impl Established {
    fn new() -> Self {
        ESTABLISHED.fetch_add(1, Ordering::Relaxed);
        Self
    }
}
impl Drop for Established {
    fn drop(&mut self) {
        ESTABLISHED.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run(
    mut st: State,
    mut conn: quiche::Connection,
    ready_tx: oneshot::Sender<io::Result<()>>,
) {
    let mut ready_tx = Some(ready_tx);
    let mut _established = None;
    let mut http3: Option<h3::Connection> = None;
    // The hysteria2 driver's `auth_done`: the peer's half of the HTTP/3
    // handshake — the SETTINGS frame that opens its control stream — has
    // been parsed by `poll_events` below. Until then a wakeup still
    // carries handshake traffic, and the ACK coalescer must not hold its
    // acknowledgements back. (`h3::Connection::with_transport` only sends
    // *our* SETTINGS; `http3.is_some()` alone is no proof the peer's
    // arrived.)
    let mut settings_done = false;
    // Set once every command sender is gone. A closed `mpsc::Receiver`
    // resolves `Ready(None)` on every poll, so leaving that `select!` arm
    // enabled would spin the whole drain period (3×PTO) on a worker thread,
    // re-closing an already-closing connection each turn. Reachable today: a
    // dial whose deadline drops `spawn` while it awaits `ready_rx` drops the
    // only strong `cmd_tx`.
    let mut commands_done = false;
    // quiche's timer, re-armed only when its deadline moves rather than
    // rebuilt on every wakeup.
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut armed = None;
    // ACK coalescing: datagrams received (and when the first arrived) since
    // the last flush, and its own deadline timer. The timer is load-bearing:
    // quiche keeps no delayed-ACK timer of its own — an ACK rides on whatever
    // the next `send()` emits — so without it a lone datagram's ACK would
    // leave only when the peer's next PTO probe woke the driver.
    let mut ack_pending: u32 = 0;
    let mut ack_since: Option<tokio::time::Instant> = None;
    let ack_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(ack_timer);
    // `None` means no application command yet — the app counts as quiet.
    let mut last_app_cmd: Option<tokio::time::Instant> = None;
    let mut ka_interval = st.coalesce.keepalive;
    let ka_timer = tokio::time::sleep(ACK_TIMER_PARKED);
    tokio::pin!(ka_timer);
    let mut ka_armed = false;
    let mut ka_sample = None;

    if let Err(error) = flush_send(&mut st, &mut conn, &mut Scratch::take().0).await {
        settle(&mut ready_tx, error);
        return;
    }

    let mut previous_probe = None;
    // Only an idle, previously established low-latency path gets a
    // pre-upload check. Its existing QUIC probe timer remains the sole
    // deadline source. No extra polling, PINGs or periodic timer.
    let mut confirm_downlink = None;
    let exit: io::Error = 'driver: loop {
        if let Some(interval) = ka_interval {
            let want = !st.streams.is_empty();
            if want != ka_armed {
                ka_armed = want;
                ka_sample = None;
                ka_timer.as_mut().reset(
                    tokio::time::Instant::now() + if want { interval } else { ACK_TIMER_PARKED },
                );
            }
        }
        let deadline = conn.timeout_instant();
        if deadline != armed {
            if let Some(after) = conn.timeout() {
                timer.as_mut().reset(tokio::time::Instant::now() + after);
            }
            armed = deadline;
        }
        let mut received = 0u32;
        let mut woke_on_cmd = false;
        let mut woke_on_notify = false;
        let mut keepalive_fired = false;
        tokio::select! {
            result = st.socket.recv_from() => match result {
                Ok((mut batch,n, from)) => {
                    let scratch=&mut batch.0;
                    received = accept(&st, &mut conn, &mut scratch[..n], from);
                    match recv_batch(&mut st, &mut conn, scratch) {
                        Ok(more) => received += more,
                        Err(error) if st.socket.transient(&conn, &st.shared, &error, false) => {
                            tracing::debug!(
                                "HTTP/3 transient UDP recv error ignored: {error}"
                            );
                        }
                        Err(error) => break 'driver error,
                    }
                }
                Err(error) if st.socket.transient(&conn, &st.shared, &error, false) => {
                    tracing::debug!("HTTP/3 transient UDP recv error ignored: {error}");
                }
                Err(error) => break 'driver error,
            },
            cmd = st.cmd_rx.recv(), if !commands_done => {
                woke_on_cmd = true;
                match cmd {
                    Some(cmd) => {
                        handle_cmd(&mut st, cmd);
                        for _ in 1..CMD_BATCH {
                            let Ok(cmd) = st.cmd_rx.try_recv() else { break };
                            handle_cmd(&mut st, cmd);
                        }
                    }
                    // Every handle is gone, including the pool's. Say goodbye
                    // once and stop polling this arm; the loop now wakes only on
                    // socket and timer events until the drain completes.
                    None => {
                        commands_done = true;
                        let _ = conn.close(true, H3_NO_ERROR, b"");
                    }
                }
            }
            () = &mut timer, if armed.is_some() => {
                armed = None;
                // Reuse QUIC's existing loss timer. Two consecutive probe
                // timeouts with no incoming progress signal a silent path;
                // never penalize an idle connection or an ordinary ACK delay.
                let pto = |c: &quiche::Connection| c.path_stats().map(|p| p.total_pto_count).sum::<usize>();
                let before = conn.is_established().then(|| pto(&conn));
                conn.on_timeout();
                if before.is_some_and(|n| pto(&conn) > n) {
                    let packets = conn.stats().recv;
                    if previous_probe.replace(packets) == Some(packets) {
                        st.shared.suspect();
                    }
                }
            }
            () = &mut ack_timer, if ack_since.is_some() => {}
            () = &mut ka_timer, if ka_interval.is_some() && ka_armed => {
                keepalive_fired = true;
                ka_sample = None;
                if let Some(interval) = ka_interval {
                    ka_timer.as_mut().reset(tokio::time::Instant::now() + interval);
                    let _ = conn.send_ack_eliciting();
                }
            }
            _ = st.read_notify.notified() => { woke_on_notify = true; }
        }

        if http3.is_none() && conn.is_established() {
            if let Some(check) = st.ech.take() {
                if let Err(error) = check.verify() {
                    break 'driver error;
                }
            }
            match establish(&mut conn) {
                Ok(negotiated) => {
                    _established = Some(Established::new());
                    http3 = Some(negotiated);
                    // A peer may negotiate a shorter idle lifetime than ours.
                    // Zero means no peer-imposed deadline.
                    if let Some(peer) = conn.peer_transport_params() {
                        ka_interval = ka_interval
                            .map(|interval| cap_keepalive(interval, peer.max_idle_timeout));
                    }
                    // Publish the peer's initial stream limit before waking
                    // a split-mode dial that needs both a GET and a POST.
                    publish(&mut st, &conn);
                    if let Some(ready) = ready_tx.take() {
                        let _ = ready.send(Ok(()));
                    }
                }
                Err(error) => break 'driver error,
            }
        }
        // A connection that starts draining before HTTP/3 is up never
        // handshaked (a rejected certificate, an ALPN the endpoint will not
        // speak). Report it now: quiche only marks such a connection closed
        // once the drain timer elapses, which is long enough to swallow the
        // real reason behind the dial deadline.
        if http3.is_none() && conn.is_draining() {
            break 'driver handshake_failed(&conn);
        }

        // A wakeup that explicitly queued outbound frames — request
        // HEADERS, DATA, FIN, RESET or STOP_SENDING — must not wait on the
        // coalescing deadline. (Frames quiche queues internally still can —
        // they wait at most the delay below, plus the OS timer tick.)
        let mut queued = cleanup(&mut st, &mut conn);
        // Payload this wakeup pulled out of quiche for the app — a CONNECT
        // response, body bytes or a FIN — is the only receive work that may
        // feed a hold: pure ACK-only packets owe no ACK, so a wakeup that
        // delivers none ends a hold instead of feeding it, and an upload's
        // inbound ACK stream never delays its own stream data behind the
        // deadline.
        let mut delivered = false;
        let mut scratch = Scratch::take();
        if let Some(http3) = http3.as_mut() {
            let body_buf = &mut scratch.0[..BODY_CHUNK_BYTES];
            // A full channel stops recv_body while its Data event remains
            // armed. Retry it when the sole reader has released a slot,
            // then consume any FIN uncovered by that read in poll_events.
            if woke_on_notify {
                for (&id, stream) in &mut st.streams {
                    if stream.body_readable && stream.failure.is_none() {
                        delivered |= pump_body(id, stream, &mut conn, http3, body_buf);
                    }
                }
            }
            match poll_events(&mut st, &mut conn, http3, body_buf) {
                Ok(progress) => delivered |= progress,
                Err(error) => break 'driver error,
            }
            settings_done |= http3.peer_settings_raw().is_some();
            queued |= start_queued(&mut st, &mut conn, http3);
            queued |= pump_writes(&mut st, &mut conn, http3);
            queued |= cleanup(&mut st, &mut conn);
            publish(&mut st, &conn);
        }

        // Only a payload-delivering or read-notify wakeup may skip the
        // flush, and only while it queued nothing explicitly; commands,
        // quiche's timer, a closed or draining connection, an unfinished
        // H3 handshake and the coalescing deadline always send. The hold
        // is bounded regardless: a skipped flush may still carry
        // flow-control frames quiche queued internally — they wait at
        // most `coalesce.delay` plus the OS timer tick (see
        // [`ACK_COALESCE_DELAY`]).
        let now = tokio::time::Instant::now();
        let delivered_payload = received > 0 && delivered;
        if let Some(interval) = ka_interval.filter(|_| ka_armed && delivered_payload) {
            let packets = || conn.stats().recv;
            if let Some(next) =
                defer_busy_ping(&mut ka_sample, now, ka_timer.deadline(), interval, packets)
            {
                ka_timer.as_mut().reset(next);
            }
        }
        if confirm_downlink.is_none()
            && !st.downlinks.is_empty()
            && last_app_cmd.is_some_and(|t| now.duration_since(t) >= Duration::from_millis(32))
            && conn
                .path_stats()
                .any(|p| p.active && p.rtt <= Duration::from_millis(8))
        {
            confirm_downlink = Some(conn.stats().recv);
        }
        if woke_on_cmd || keepalive_fired {
            last_app_cmd = Some(now);
        }
        if keepalive_fired {
            queued = true;
        }
        if settings_done
            && st.downlinks.is_empty()
            && last_app_cmd.is_none_or(|t| now.duration_since(t) >= ACK_COALESCE_APP_QUIET)
        {
            if delivered_payload {
                ack_pending += received;
            }
            // An already full batch, a queued request or a closing peer
            // flushes in this turn. Do not arm and then immediately park
            // a timer for it. A notification can extend an existing hold
            // but cannot start or reset its deadline.
            if (delivered_payload || (woke_on_notify && ack_since.is_some()))
                && !queued
                && !conn.is_closed()
                && !conn.is_draining()
                && ack_pending < st.coalesce.pkts
                && now.duration_since(ack_since.unwrap_or(now)) < st.coalesce.delay
            {
                if ack_since.is_none() {
                    ack_since = Some(now);
                    ack_timer.as_mut().reset(now + st.coalesce.delay);
                }
                continue 'driver;
            }
        }
        ack_pending = 0;
        if ack_since.take().is_some() {
            // Park the timer with its flag — see [`ACK_TIMER_PARKED`].
            ack_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + ACK_TIMER_PARKED);
        }

        if let Err(error) = flush_send(&mut st, &mut conn, &mut scratch.0).await {
            break 'driver error;
        }
        if !st.downlinks.is_empty() {
            // A packet-up GET carries no application bytes. A QUIC ACK
            // suffices even when the server waits for a POST before sending
            // HTTP headers. Never wait for the HTTP response itself. The
            // driver keeps pumping all other streams and handling shutdown.
            if confirm_downlink.is_some_and(|n| n == conn.stats().recv)
                && !st.shared.unresponsive.load(Ordering::Acquire)
                && !conn.is_draining()
                && !conn.is_closed()
                && st.downlinks.iter().any(|(r, _)| !r.is_closed())
            {
                continue 'driver;
            }
            confirm_downlink = None;
            for (reply, handle) in st.downlinks.drain(..) {
                let _ = reply.send(Ok(handle));
            }
        }
        // A local TLS failure records the transport error during recv(), but
        // quiche starts draining only when send() emits CONNECTION_CLOSE.
        // Surface it after the flush, without waiting for a further datagram
        // or 3 PTOs. Otherwise an authenticated ECH retry can lose its entire
        // dial budget to an already rejected handshake.
        if http3.is_none() && conn.local_error().is_some() {
            break 'driver handshake_failed(&conn);
        }
        if conn.is_closed() {
            break 'driver closed_reason(&conn);
        }
    };

    settle(&mut ready_tx, clone_error(&exit));
    st.shared.credit.store(0, Ordering::Relaxed);
    st.shared.ceiling.store(0, Ordering::Relaxed);
    // Only a received FIN is a clean EOF; anything still queued here learns
    // the connection failed, after whatever payload already reached it.
    for (_, mut stream) in st.streams.drain() {
        stream.fail(exit.kind(), "HTTP/3 connection closed");
    }
    for open in st.queued.drain(..) {
        open.kind.send_io_error(&exit);
    }
}

/// Create the HTTP/3 layer over an established QUIC connection, refusing an
/// endpoint that did not negotiate `h3` (PROTOCOL.md §3.2).
fn establish(conn: &mut quiche::Connection) -> io::Result<h3::Connection> {
    if conn.application_proto() != super::tls::ALPN_H3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "endpoint did not negotiate h3",
        ));
    }
    let config = h3::Config::new().map_err(|e| io::Error::other(format!("HTTP/3 config: {e}")))?;
    h3::Connection::with_transport(conn, &config)
        .map_err(|e| io::Error::other(format!("HTTP/3 handshake: {e}")))
}

/// Drain HTTP/3 events. An error here is connection-fatal; per-stream
/// failures are recorded on the stream. Returns `true` when an event moved
/// app-visible payload — a CONNECT response, body bytes or a stream's FIN.
/// A Reset is control traffic, not payload; events on a
/// reaped stream reach no reader and do not count either.
fn poll_events(
    st: &mut State,
    conn: &mut quiche::Connection,
    http3: &mut h3::Connection,
    body_buf: &mut [u8],
) -> io::Result<bool> {
    let mut delivered = false;
    loop {
        match http3.poll(conn) {
            Ok((id, h3::Event::Headers { list, .. })) => {
                delivered |= respond(st, id, &list);
            }
            Ok((id, h3::Event::Data)) => {
                if let Some(stream) = st.streams.get_mut(&id).filter(|s| s.final_response) {
                    if stream.failure.is_none() {
                        stream.body_readable = true;
                        delivered |= pump_body(id, stream, conn, http3, body_buf);
                    }
                } else {
                    // A stream without final response headers (or one we have
                    // already reaped) must not leak DATA to the application;
                    // drain it so HTTP/3's own flow control keeps moving.
                    while http3.recv_body(conn, id, body_buf).is_ok() {}
                }
            }
            Ok((id, h3::Event::Finished)) => {
                if let Some(stream) = st.streams.get_mut(&id) {
                    delivered = true;
                    if stream.reply.is_some() {
                        stream.fail(
                            io::ErrorKind::UnexpectedEof,
                            "HTTP/3 request ended without a response",
                        );
                    } else {
                        stream.eof_pending = true;
                    }
                }
            }
            Ok((id, h3::Event::Reset(code))) => {
                if let Some(stream) = st.streams.get_mut(&id) {
                    stream.fail(
                        io::ErrorKind::ConnectionReset,
                        "HTTP/3 endpoint reset the stream",
                    );
                    tracing::debug!(id, code, "HTTP/3 stream reset by the endpoint");
                }
            }
            Ok((goaway_id, h3::Event::GoAway)) => {
                // RFC 9114 §5.2: a server's GOAWAY names the first request it
                // will not process. Earlier streams can continue to drain.
                st.shared.accepting.store(false, Ordering::Release);
                st.shared.admission_changed.notify_waiters();
                st.shared.credit.store(0, Ordering::Relaxed);
                st.shared.ceiling.store(0, Ordering::Relaxed);
                for (&id, stream) in &mut st.streams {
                    if id >= goaway_id {
                        stream.fail(
                            io::ErrorKind::ConnectionAborted,
                            "HTTP/3 GOAWAY: request not processed",
                        );
                    }
                }
                for open in st.queued.drain(..) {
                    open.kind.send_err(
                        io::ErrorKind::ConnectionAborted,
                        "HTTP/3 endpoint is going away".into(),
                    );
                }
            }
            Ok((_, h3::Event::PriorityUpdate)) => {}
            Err(h3::Error::Done) => return Ok(delivered),
            Err(error) => return Err(io::Error::other(format!("HTTP/3 failed: {error}"))),
        }
    }
}

/// Deliver a response's status to whoever is awaiting the CONNECT. Returns
/// `true` when the HEADERS named a live stream — the payload reached the
/// application layer either way, so it counts for ACK coalescing.
fn respond(st: &mut State, id: u64, list: &[h3::Header]) -> bool {
    let Some(stream) = st.streams.get_mut(&id) else {
        return false;
    };
    // Once the final response has been delivered, a later HEADERS event is
    // the trailing field section (trailers carry no `:status`). Ignore it
    // rather than failing an otherwise healthy stream.
    if stream.reply.is_none() {
        return true;
    }
    let status = match status_of(list) {
        Ok(status) => status,
        Err(error) => {
            let kind = error.kind();
            stream.fail(kind, "HTTP/3 response was malformed");
            return true;
        }
    };
    // An informational response is not the answer to the request; the final
    // one is still coming.
    if status.is_informational() {
        return true;
    }
    let Some(reply) = stream.reply.take() else {
        return true;
    };
    stream.final_response = true;
    match reply {
        OpenReply::Buffered(reply) => {
            if let Some(handle) = stream.handle.take() {
                let _ = reply.send(Ok((status, *handle)));
            } else {
                let _ = reply.send(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/3 response stream handle missing",
                )));
            }
        }
        OpenReply::Streaming(reply) => {
            let _ = reply.send(Ok(status));
        }
    }
    true
}

fn status_of(list: &[h3::Header]) -> io::Result<StatusCode> {
    let malformed = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP/3 response has no usable :status",
        )
    };
    let mut statuses = list.iter().filter(|header| header.name() == b":status");
    let raw = statuses.next().ok_or_else(malformed)?;
    if statuses.next().is_some() {
        return Err(malformed());
    }
    let value = raw.value();
    if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
        return Err(malformed());
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or_else(malformed)
}

/// Cancel a request stream that was never handed to a caller: both the
/// request direction and the peer's response direction, so the endpoint stops
/// sending (and stops consuming flow control for) an unread response.
fn discard_stream(conn: &mut quiche::Connection, id: u64) {
    let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, H3_REQUEST_CANCELLED);
    let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, H3_REQUEST_CANCELLED);
}

/// Start the CONNECTs that are waiting for stream credit. Returns `true`
/// when a request's HEADERS were queued into quiche — the wakeup's flush
/// is then not ACK-only and must not be held back.
fn start_queued(st: &mut State, conn: &mut quiche::Connection, http3: &mut h3::Connection) -> bool {
    let mut queued = false;
    while let Some(PendingOpen { headers, fin, kind }) = st.queued.pop_front() {
        if kind.is_closed() {
            continue;
        }
        // Every strong `cmd_tx` is gone — the driver is draining. Refuse
        // this open and all behind it now, as the hysteria2 driver's
        // `handle_cmd` hands each late `Cmd::OpenTcp` an immediate
        // `Closed`: before `send_request`, so nothing is queued on the
        // wire for a stream that will never have state, and without
        // waiting out the drain (3×PTO) for the post-loop teardown to
        // answer the rest of the queue.
        let Some(cmd_tx) = st.cmd_tx.upgrade() else {
            kind.send_err(
                io::ErrorKind::ConnectionAborted,
                "HTTP/3 connection closed".into(),
            );
            for open in st.queued.drain(..) {
                open.kind.send_err(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/3 connection closed".into(),
                );
            }
            return queued;
        };
        match http3.send_request(conn, &headers, fin) {
            Ok(id) => {
                queued = true;
                let (read_tx, read_rx) = mpsc::channel(STREAM_READ_CHANNEL_CAP);
                let capacity = Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize));
                let shutdown = Arc::new(AtomicBool::new(false));
                let handle = H3Stream::new(
                    id,
                    read_rx,
                    Arc::clone(&st.read_notify),
                    cmd_tx,
                    Arc::clone(&capacity),
                    Arc::clone(&shutdown),
                );
                let (reply, stored_handle) = match kind {
                    OpenKind::Buffered(reply) => {
                        (Some(OpenReply::Buffered(reply)), Some(Box::new(handle)))
                    }
                    OpenKind::Streaming {
                        stream_reply,
                        status_reply,
                    } => {
                        if stream_reply.is_closed() {
                            discard_stream(conn, id);
                            let _ = status_reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "HTTP/3 stream handle dropped",
                            )));
                            continue;
                        }
                        // The next shared dial can start on another executor
                        // as soon as this handle is visible.
                        publish(st, conn);
                        if fin {
                            st.downlinks.push((stream_reply, handle));
                        } else if stream_reply.send(Ok(handle)).is_err() {
                            discard_stream(conn, id);
                            let _ = status_reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "HTTP/3 stream handle dropped",
                            )));
                            continue;
                        }
                        (Some(OpenReply::Streaming(status_reply)), None)
                    }
                };
                st.streams.insert(
                    id,
                    StreamState {
                        read_tx,
                        out: VecDeque::new(),
                        capacity,
                        reply,
                        handle: stored_handle,
                        shutdown,
                        packet_end: false,
                        // A `_check` CONNECT is sent with its FIN already
                        // set, so the driver owes no further one.
                        fin_sent: fin,
                        final_response: false,
                        body_readable: false,
                        inbound: None,
                        eof_pending: false,
                        eof_sent: false,
                        read_closed: false,
                        failure: None,
                    },
                );
            }
            // No credit for another stream yet. Keep it at the front and
            // retry on a later iteration; the caller's dial deadline is what
            // bounds the wait.
            Err(
                h3::Error::StreamBlocked
                | h3::Error::TransportError(quiche::Error::StreamLimit | quiche::Error::Done),
            ) => {
                st.queued.push_front(PendingOpen { headers, fin, kind });
                return queued;
            }
            // After a GOAWAY quiche refuses new requests outright.
            Err(h3::Error::FrameUnexpected) => {
                kind.send_err(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/3 endpoint is going away".into(),
                );
            }
            Err(error) => {
                kind.send_err(
                    io::ErrorKind::Other,
                    format!("HTTP/3 request could not be sent: {error}"),
                );
            }
        }
    }
    queued
}

/// quiche suppresses FIN on partial writes. Keep offering it with the
/// unconsumed suffix and acknowledge it only when that suffix is exhausted.
fn pump_data(
    stream: &mut StreamState,
    queued: &mut bool,
    mut send: impl FnMut(&[u8], bool) -> Result<usize, h3::Error>,
) -> Result<(), h3::Error> {
    while !stream.out.is_empty() {
        let fin = stream.packet_end && stream.out.len() == 1;
        let chunk = &mut stream.out[0];
        match send(&chunk.data[chunk.offset..], fin) {
            Ok(0) | Err(h3::Error::Done | h3::Error::StreamBlocked) => break,
            Ok(written) => {
                *queued = true;
                chunk.offset += written;
                if chunk.offset == chunk.data.len() {
                    if fin {
                        stream.fin_sent = true;
                        // Publish before returning the byte permit to the
                        // sender. An early 200 cannot acknowledge a write.
                        stream.shutdown.store(true, Ordering::Release);
                    }
                    stream.out.pop_front();
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Move buffered payload into HTTP/3 DATA frames, and send the FIN once the
/// app has shut the write half down. Returns `true` when a frame was queued
/// into quiche's send buffer — the wakeup's flush is then not ACK-only and
/// must not be held back.
fn pump_writes(st: &mut State, conn: &mut quiche::Connection, http3: &mut h3::Connection) -> bool {
    let mut queued = false;
    for (&id, stream) in &mut st.streams {
        if let Err(error) = pump_data(stream, &mut queued, |data, fin| {
            http3.send_body(conn, id, data, fin)
        }) {
            tracing::debug!(id, %error, "HTTP/3 stream write failed");
            stream.fail(io::ErrorKind::BrokenPipe, "HTTP/3 stream write failed");
        }
        if stream.out.is_empty() && stream.shutdown.load(Ordering::Acquire) && !stream.fin_sent {
            match http3.send_body(conn, id, &[], true) {
                Ok(_) => {
                    stream.fin_sent = true;
                    queued = true;
                }
                Err(h3::Error::Done | h3::Error::StreamBlocked) => {}
                Err(error) => {
                    tracing::debug!(id, %error, "HTTP/3 stream finish failed");
                    stream.fail(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 stream could not be finished",
                    );
                }
            }
        }
        let _ = flush_pending(stream);
    }
    queued
}

/// Drain one readable body until quiche runs out of data or the bounded
/// channel fills. Only a blocked body needs a future space notification.
/// The caller must poll HTTP/3 again before sleeping, since recv_body can
/// make trailers and Finished visible without another datagram.
fn pump_body(
    id: u64,
    stream: &mut StreamState,
    conn: &mut quiche::Connection,
    http3: &mut h3::Connection,
    body_buf: &mut [u8],
) -> bool {
    let mut delivered = false;
    loop {
        if !flush_pending(stream) {
            // The consumer is full: stop here with the flag set, so QUIC
            // flow control throttles the endpoint until it drains.
            break;
        }
        match http3.recv_body(conn, id, body_buf) {
            Ok(0) => break,
            Ok(read) => {
                delivered = true;
                debug_assert!(stream.inbound.is_none());
                stream.inbound = Some(body_buf[..read].to_vec());
            }
            Err(h3::Error::Done) => {
                stream.body_readable = false;
                break;
            }
            Err(error) => {
                tracing::debug!(id, %error, "HTTP/3 stream read failed");
                stream.fail(io::ErrorKind::ConnectionReset, "HTTP/3 stream read failed");
                break;
            }
        }
    }
    let _ = flush_pending(stream);
    delivered
}

/// Try to hand buffered inbound chunks to the consumer. Returns `false` when
/// the consumer's channel is full.
fn flush_pending(stream: &mut StreamState) -> bool {
    if let Some(chunk) = stream.inbound.take() {
        match stream.read_tx.try_send(ReadItem::Data(chunk)) {
            Ok(()) => {}
            Err(TrySendError::Full(ReadItem::Data(chunk))) => {
                stream.inbound = Some(chunk);
                return false;
            }
            Err(TrySendError::Full(_)) => unreachable!("only Data is sent here"),
            Err(TrySendError::Closed(_)) => {
                stream.read_closed = true;
                return true;
            }
        }
    }
    if stream.eof_pending && !stream.eof_sent && !stream.read_closed {
        let terminal = stream.failure.map_or(ReadItem::Eof, ReadItem::Err);
        match stream.read_tx.try_send(terminal) {
            Ok(()) => stream.eof_sent = true,
            Err(TrySendError::Full(_)) => return false,
            Err(TrySendError::Closed(_)) => stream.read_closed = true,
        }
    }
    true
}

fn handle_cmd(st: &mut State, cmd: Cmd) {
    match cmd {
        Cmd::Write {
            id,
            data,
            permit,
            fin,
        } => {
            if let Some(stream) = st.streams.get_mut(&id) {
                if stream.failure.is_none() {
                    stream.packet_end = fin;
                    stream.out.push_back(WriteChunk {
                        data,
                        offset: 0,
                        _permit: Some(permit),
                    });
                }
            }
        }
        Cmd::Open {
            headers,
            fin,
            reply,
        } => st.queued.push_back(PendingOpen {
            headers,
            fin,
            kind: OpenKind::Buffered(reply),
        }),
        Cmd::OpenStreaming {
            headers,
            fin,
            stream_reply,
            status_reply,
        } => st.queued.push_back(PendingOpen {
            headers,
            fin,
            kind: OpenKind::Streaming {
                stream_reply,
                status_reply,
            },
        }),
    }
}

/// Reap finished and abandoned streams, resetting whatever the endpoint still
/// believes is live. Returns `true` when a RESET_STREAM/STOP_SENDING was
/// queued into quiche — same flush rule as [`pump_writes`]. `stream_shutdown`
/// may report `Ok` without queueing; that errs toward an early flush — the
/// safe direction.
fn cleanup(st: &mut State, conn: &mut quiche::Connection) -> bool {
    let mut queued = false;
    st.streams.retain(|&id, stream| {
        if !stream.finished() && !stream.abandoned() {
            return true;
        }
        let graceful = stream.fin_sent && stream.failure.is_none();
        if !graceful {
            queued |= conn
                .stream_shutdown(id, quiche::Shutdown::Write, H3_REQUEST_CANCELLED)
                .is_ok();
        }
        queued |= conn
            .stream_shutdown(id, quiche::Shutdown::Read, H3_REQUEST_CANCELLED)
            .is_ok();
        false
    });
    queued
}

/// Publish what the pool reads between dials.
fn publish(st: &mut State, conn: &quiche::Connection) {
    if !st.shared.accepting.load(Ordering::Acquire) {
        st.shared.credit.store(0, Ordering::Relaxed);
        st.shared.ceiling.store(0, Ordering::Relaxed);
        return;
    }
    let credit = usize::try_from(conn.peer_streams_left_bidi()).unwrap_or(usize::MAX);
    let queued = st.queued.len();
    // Opens still waiting for credit have no stream of their own yet, so
    // count them with the open ones: without that the pool would keep
    // electing a connection whose whole credit is already promised.
    let ceiling = st
        .streams
        .len()
        .saturating_add(queued)
        .saturating_add(credit);
    let available = credit.saturating_sub(queued);
    // Only the driver writes this value. Avoid an atomic read-modify-write
    // on every UDP wakeup.
    let previous = st.shared.credit.load(Ordering::Relaxed);
    st.shared.credit.store(available, Ordering::Release);
    st.shared.ceiling.store(ceiling, Ordering::Relaxed);
    if available > previous {
        st.shared.admission_changed.notify_waiters();
    }
}

pub(crate) fn cap_keepalive(interval: Duration, idle_ms: u64) -> Duration {
    if idle_ms == 0 {
        interval
    } else {
        interval.min(Duration::from_millis(idle_ms) / 2)
    }
}

/// Only sample on payload delivery in the latter half of the PING interval.
/// quiche can return Ok for a discarded datagram, and a read may drain old
/// buffered data. Its received packet counter, however, advances only after
/// processing a packet and refreshing the QUIC idle timer. Use the earlier
/// sample as a conservative lower bound for when that happened. Continuous
/// downloads thus move the existing timer only once per half interval.
fn defer_busy_ping(
    sample: &mut Option<(tokio::time::Instant, usize)>,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    interval: Duration,
    received_packets: impl FnOnce() -> usize,
) -> Option<tokio::time::Instant> {
    if deadline.checked_duration_since(now)? > interval / 2 {
        return None;
    }
    let count = received_packets();
    match *sample {
        Some((start, before)) if count != before => {
            *sample = None;
            Some(start + interval)
        }
        Some(_) => None,
        None => {
            *sample = Some((now, count));
            None
        }
    }
}

/// Feed one received datagram to quiche. Returns 1 when quiche accepted it
/// (counts toward ACK coalescing), 0 when the datagram was rejected.
fn accept(st: &State, conn: &mut quiche::Connection, pkt: &mut [u8], from: SocketAddr) -> u32 {
    let info = quiche::RecvInfo { from, to: st.local };
    let before = st
        .shared
        .unresponsive
        .load(Ordering::Relaxed)
        .then(|| conn.stats().recv);
    match conn.recv(pkt, info) {
        Ok(_) => {
            if before.is_some_and(|n| conn.stats().recv > n) {
                st.shared.unresponsive.store(false, Ordering::Release);
            }
            1
        }
        Err(error) => {
            tracing::debug!(%error, "HTTP/3 dropped a QUIC packet");
            0
        }
    }
}

/// Drain the datagrams still queued on the socket after the select arm's
/// awaited read — at most [`RECV_BATCH`] per wakeup. Returns how many
/// datagrams quiche accepted — packets `conn.recv` refuses owe no ACK, so
/// they don't count toward coalescing.
fn recv_batch(st: &mut State, conn: &mut quiche::Connection, buf: &mut [u8]) -> io::Result<u32> {
    let mut received = 0;
    for _ in 0..RECV_BATCH {
        let Some((n, from)) = st.socket.try_recv_from(buf)? else {
            return Ok(received);
        };
        received += accept(st, conn, &mut buf[..n], from);
    }
    Ok(received)
}

/// UDP `send_to` errors that represent per-datagram drop/PMTU refusal rather
/// than a broken socket: treating `EMSGSIZE` (DPLPMTUD probe exceeding path
/// MTU) and `ENOBUFS` (transient macOS/BSD socket buffer exhaustion) as packet
/// loss lets quiche's PMTUD and congestion controller recover cleanly.
fn is_transient_udp_send_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10040 | 10055)) {
        return true;
    }
    let _ = err;
    false
}

/// Drain quiche's send queue to the socket.
async fn flush_send(
    st: &mut State,
    conn: &mut quiche::Connection,
    scratch: &mut [u8],
) -> io::Result<()> {
    let out = &mut scratch[..super::tls::MAX_SEND_UDP_PAYLOAD];
    loop {
        let (written, info) = match conn.send(out) {
            Ok(value) => value,
            Err(quiche::Error::Done) => return Ok(()),
            Err(error) => return Err(io::Error::other(format!("HTTP/3 QUIC send: {error}"))),
        };
        // quiche drives the TLS callbacks inside conn.send(). Check setup
        // before the first datagram escapes, including after a QUIC Retry.
        if let Some(check) = &st.ech {
            check.before_send()?;
        }
        if let Err(err) = st.socket.send_to(&out[..written], info.to).await {
            if st.socket.transient(conn, &st.shared, &err, true) {
                tracing::debug!(
                    bytes = written,
                    %err,
                    "HTTP/3 QUIC send dropped datagram (transient/PMTU error)"
                );
                continue;
            }
            return Err(err);
        }
    }
}

/// Why a handshake failed. The TLS alert the endpoint sent arrives as a
/// CONNECTION_CLOSE error code, and a locally rejected certificate shows up
/// as our own; either is more useful than "the connection closed".
fn handshake_failed(conn: &quiche::Connection) -> io::Error {
    let Some(error) = conn.local_error().or_else(|| conn.peer_error()) else {
        return closed_reason(conn);
    };
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "HTTP/3 QUIC handshake failed (error {:#x})",
            error.error_code
        ),
    )
}

/// Why a closed connection closed, with the errno preserved when there is
/// one: a local resource failure must not look like an unhealthy endpoint.
fn closed_reason(conn: &quiche::Connection) -> io::Error {
    if let Some(error) = conn.peer_error() {
        return io::Error::other(format!(
            "HTTP/3 endpoint closed the connection (error {:#x})",
            error.error_code
        ));
    }
    if conn.is_timed_out() {
        return io::Error::new(io::ErrorKind::TimedOut, "HTTP/3 connection timed out");
    }
    io::Error::new(io::ErrorKind::ConnectionAborted, "HTTP/3 connection closed")
}

/// `io::Error` is not `Clone`; the dial reply and the stream teardown both
/// need the reason, and both only read its kind and message.
fn clone_error(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )
}

fn settle(ready_tx: &mut Option<oneshot::Sender<io::Result<()>>>, error: io::Error) {
    if let Some(ready) = ready_tx.take() {
        let _ = ready.send(Err(error));
    }
}

#[cfg(test)]
mod tests {
    use super::status_of;
    use quiche::h3::Header;

    #[cfg(feature = "xhttp-h3")]
    #[test]
    fn packet_fin_survives_partial_and_blocked_writes() {
        use super::*;
        let capacity = Arc::new(Semaphore::new(8));
        let chunk = |data: &[u8]| WriteChunk {
            data: data.to_vec(),
            offset: 0,
            _permit: Some(
                capacity
                    .clone()
                    .try_acquire_many_owned(data.len() as u32)
                    .unwrap(),
            ),
        };
        let (read_tx, _rx) = mpsc::channel(1);
        let mut stream = StreamState {
            read_tx,
            out: VecDeque::from([chunk(b"abc"), chunk(b"defgh")]),
            capacity: capacity.clone(),
            reply: None,
            handle: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            packet_end: true,
            fin_sent: false,
            final_response: false,
            body_readable: false,
            inbound: None,
            eof_pending: false,
            eof_sent: false,
            read_closed: false,
            failure: None,
        };
        let mut queued = false;
        let mut calls = 0;
        pump_data(&mut stream, &mut queued, |data, fin| {
            calls += 1;
            match calls {
                1 => {
                    assert_eq!(data, b"abc");
                    assert!(!fin);
                    Ok(3)
                }
                2 => {
                    assert_eq!(data, b"defgh");
                    assert!(fin);
                    Ok(2)
                }
                3 => {
                    assert_eq!(data, b"fgh");
                    assert!(fin);
                    Err(h3::Error::Done)
                }
                _ => panic!("unexpected write"),
            }
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert!(queued);
        assert_eq!(capacity.available_permits(), 3);
        assert!(!stream.fin_sent);
        assert!(!stream.shutdown.load(Ordering::Acquire));
        queued = false;
        pump_data(&mut stream, &mut queued, |_, _| {
            Err(h3::Error::StreamBlocked)
        })
        .unwrap();
        assert!(!queued);
        assert!(!stream.fin_sent);
        pump_data(&mut stream, &mut queued, |data, fin| {
            assert_eq!(data, b"fgh");
            assert!(fin);
            Ok(data.len())
        })
        .unwrap();
        assert!(queued);
        assert!(stream.fin_sent);
        assert!(stream.shutdown.load(Ordering::Acquire));
        assert_eq!(capacity.available_permits(), 8);
        pump_data(&mut stream, &mut queued, |_, _| panic!("duplicate FIN")).unwrap();
        drop(stream);
        assert!(!capacity.is_closed(), "an early 200 may reap before flush");
    }

    #[tokio::test]
    async fn sleeping_reads_release_scratch_and_ready_datagrams_have_unique_storage() {
        use super::{Scratch, Socket, RECV_BYTES};
        use tokio::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut socket = Socket::Raw(rx);
        let ptr = Scratch::take().0.as_ptr();
        let mut parked = Box::pin(socket.recv_from());
        assert!(futures::poll!(&mut parked).is_pending());
        assert_eq!(ptr, Scratch::take().0.as_ptr());
        let data = vec![0x5a; 8192];
        tx.send_to(&data, addr).await.unwrap();
        let (one, n, from) = tokio::time::timeout(std::time::Duration::from_secs(3), parked)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, tx.local_addr().unwrap());
        assert_eq!(one.0.len(), RECV_BYTES);
        assert_eq!(&one.0[..n], &data);
        let mut other = Scratch::take();
        assert_ne!(other.0.as_ptr(), one.0.as_ptr());
        other.0[..n].fill(0);
        assert_eq!(&one.0[..n], &data);
    }

    #[test]
    fn single_refusal_bursts_and_live_sessions_are_not_terminal() {
        use std::time::{Duration, Instant};
        let mut first = None;
        let t = Instant::now();
        assert!(!super::repeated_refusal(&mut first, t, false));
        assert!(!super::repeated_refusal(
            &mut first,
            t + Duration::from_millis(80),
            false
        ));
        assert!(!super::repeated_refusal(
            &mut first,
            t + Duration::from_secs(2),
            true
        ));
        assert!(super::repeated_refusal(
            &mut first,
            t + Duration::from_secs(3),
            false
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_certificate_returns_without_waiting_for_drain() {
        use super::{spawn, AckCoalesce, Socket, SocketIo};
        use std::{
            io,
            task::{Context, Poll},
            time::Duration,
        };
        use tokio::io::ReadBuf;

        // Drive a real server entirely in memory. After the client rejects
        // its self-signed certificate no network or timer event is needed.
        struct Peer(quiche::Connection, quiche::RecvInfo);
        impl SocketIo for Peer {
            fn poll_send(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
                let _ = self.0.recv(&mut data.to_vec(), self.1);
                Poll::Ready(Ok(data.len()))
            }
            fn poll_recv(
                &mut self,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.0.send(buf.initialize_unfilled()) {
                    Ok((n, _)) => {
                        buf.advance(n);
                        Poll::Ready(Ok(()))
                    }
                    Err(quiche::Error::Done) => Poll::Pending,
                    Err(error) => panic!("unexpected server send error: {error}"),
                }
            }
        }

        let local = "127.0.0.1:12345".parse().unwrap();
        let peer = "127.0.0.1:443".parse().unwrap();
        let mut config =
            super::super::tls::build(false, None, &[], Duration::from_secs(30)).unwrap();
        let client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&[1; 16]),
            local,
            peer,
            &mut config,
        )
        .unwrap();

        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut ssl = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
        ssl.set_certificate(&boring::x509::X509::from_der(identity.cert.der()).unwrap())
            .unwrap();
        ssl.set_private_key(
            &boring::pkey::PKey::private_key_from_der(&identity.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
        let mut config =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl).unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        let server =
            quiche::accept(&client.destination_id(), None, peer, local, &mut config).unwrap();
        let socket = Socket::Io {
            io: Box::new(Peer(
                server,
                quiche::RecvInfo {
                    from: local,
                    to: peer,
                },
            )),
            peer,
        };
        let start = tokio::time::Instant::now();
        let result = spawn(
            socket,
            local,
            client,
            None,
            AckCoalesce::default(),
            Default::default(),
        );
        let error = tokio::time::timeout(Duration::from_secs(1), result)
            .await
            .expect("already rejected handshake should settle immediately")
            .err()
            .expect("untrusted certificate must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(
            error.to_string().contains("QUIC handshake failed"),
            "{error}"
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[test]
    fn busy_ping_needs_fresh_quic_input_and_never_extends_past_one_idle_interval() {
        use super::defer_busy_ping;
        use std::time::Duration;
        let start = tokio::time::Instant::now();
        let interval = Duration::from_secs(10);
        let deadline = start + interval;
        let mut sample = None;
        let at = |sec| start + Duration::from_secs(sec);
        assert_eq!(
            defer_busy_ping(&mut sample, at(4), deadline, interval, || panic!(
                "too early"
            )),
            None
        );
        assert_eq!(
            defer_busy_ping(&mut sample, at(5), deadline, interval, || 42),
            None
        );
        // A discarded UDP packet accompanying a drain of buffered data.
        assert_eq!(
            defer_busy_ping(&mut sample, at(6), deadline, interval, || 42),
            None
        );
        let next = defer_busy_ping(&mut sample, at(9), deadline, interval, || 43).unwrap();
        assert_eq!(next, at(15));
        assert!(sample.is_none());
        // Do not postpone an overdue PING after a scheduler stall.
        assert_eq!(
            defer_busy_ping(&mut sample, at(11), next, interval, || 44),
            None
        );
        assert_eq!(
            defer_busy_ping(&mut sample, at(16), next, interval, || 45),
            None
        );
    }

    #[test]
    fn keepalive_honors_the_shorter_nonzero_idle_deadline() {
        use super::cap_keepalive;
        use std::time::Duration;
        let local = cap_keepalive(Duration::from_secs(30), 30_000);
        assert_eq!(local, Duration::from_secs(15));
        assert_eq!(cap_keepalive(local, 0), local);
        assert_eq!(cap_keepalive(local, 60_000), local);
        assert_eq!(cap_keepalive(local, 8_000), Duration::from_secs(4));
        assert_eq!(cap_keepalive(local, 1), Duration::from_micros(500));
    }

    #[test]
    fn status_of_rejects_duplicate_and_noncanonical_status() {
        assert_eq!(
            status_of(&[Header::new(b":status", b"200")]).unwrap(),
            http::StatusCode::OK
        );
        for headers in [
            vec![],
            vec![Header::new(b":status", b"20")],
            vec![Header::new(b":status", b"0200")],
            vec![Header::new(b":status", b"+200")],
            vec![Header::new(b":status", b"2xx")],
            vec![
                Header::new(b":status", b"200"),
                Header::new(b":status", b"403"),
            ],
        ] {
            assert!(status_of(&headers).is_err(), "{headers:?}");
        }
    }
}
