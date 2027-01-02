//! XHTTP over HTTP/3 (`xhttp-h3` feature): the Xray-core / mihomo `splithttp`
//! modes (`stream-one`, `stream-up`, `packet-up`) over QUIC streams, using
//! the shared quiche HTTP/3 driver (`crate::http3_client`).
//!
//! The config parser selects this layer for VLESS `network: xhttp` with
//! `alpn: ["h3"]`. QUIC owns the UDP association, so the VLESS
//! adapter calls this layer directly without a TCP or relay stream.

mod stream;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use meow_common::ProxyPacketConn;
use meow_transport::datagram::SocketIo;
use meow_transport::xhttp::reuse::{ReusePool, ReuseSettings};
use meow_transport::xhttp::{
    Download, FailureState, Reader, RequestFactory, XhttpConfig, XhttpMode, XhttpPacketSender,
    packet_stream_external, split_stream, validate_config,
};
use meow_transport::{Result as TransportResult, Stream, TransportError};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};
use crate::http3_client::driver::{self, Cmd, Socket};
use crate::http3_client::stream::H3Stream;
use crate::http3_client::tls;

use stream::{H3CheckedStream, H3Connection, H3GateRead, H3PacketSender, H3PostUpload};

const H3_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Negotiated transports still owned by the shared HTTP/3 driver.
/// Count once per connection, regardless of the number of logical streams.
pub fn established_connections() -> usize {
    driver::established_connections()
}
const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Keep idle tunnels alive inside the 30 s QUIC idle timeout (server and
/// client both negotiate it; without PINGs an idle VLESS flow dies).
const H3_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Bound for waiting on an HTTP/3 stream slot (mirrors h2 OPEN_TIMEOUT).
const H3_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for the XHTTP HTTP/3 layer, constructed by the config parser.
pub struct XhttpH3Config {
    pub xhttp: XhttpConfig,
    /// Dial host (`server` from the proxy config).
    pub host: String,
    pub port: u16,
    /// TLS server name (SNI and certificate verify name); an IP literal is
    /// verified against its `iPAddress` SAN without sending SNI.
    pub server_name: String,
    pub skip_cert_verify: bool,
    pub additional_roots: Vec<Vec<u8>>,
    /// `dialer-proxy` front for the QUIC UDP association, when configured.
    pub dialer: Option<Arc<dyn TcpDialer>>,
}

struct H3SlotState {
    connection: Option<(Arc<H3Connection>, u64)>,
    // Keep one authenticated replacement per layer, scoped to the same
    // peer and network generation. Never persist it across session resets.
    ech: Option<(SocketAddr, Arc<[u8]>)>,
    generation: u64,
}

struct H3Slot {
    state: std::sync::Mutex<H3SlotState>,
    dial: tokio::sync::Mutex<()>,
    reset: tokio::sync::Notify,
}

impl Default for H3Slot {
    fn default() -> Self {
        Self {
            state: std::sync::Mutex::new(H3SlotState {
                connection: None,
                ech: None,
                generation: 0,
            }),
            dial: tokio::sync::Mutex::new(()),
            reset: tokio::sync::Notify::new(),
        }
    }
}

impl H3Slot {
    /// Return the shared connection when it is healthy and has at least
    /// `needed` stream slots left. Running out of credit is temporary (the
    /// peer replenishes MAX_STREAMS as responses finish), so a credit-short
    /// connection stays in the slot rather than being forgotten.
    fn live(&self, needed: usize) -> Option<Arc<H3Connection>> {
        let connection = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let live = match &state.connection {
                Some((connection, generation)) if *generation == state.generation => {
                    Some(Arc::clone(connection))
                }
                _ => {
                    state.connection = None;
                    None
                }
            };
            live?
        };
        if connection
            .shared
            .unresponsive
            .load(std::sync::atomic::Ordering::Acquire)
        {
            // Preserve existing streams and the option to resume if the
            // peer answers before the next dial. Do not spend its credit.
            return None;
        }
        if connection
            .shared
            .accepting
            .load(std::sync::atomic::Ordering::Acquire)
            && !connection
                .shared
                .closed
                .load(std::sync::atomic::Ordering::Relaxed)
            && !connection.cmd_tx.is_closed()
        {
            if connection
                .shared
                .credit
                .load(std::sync::atomic::Ordering::Relaxed)
                >= needed
            {
                Some(connection)
            } else {
                None
            }
        } else {
            self.forget(&connection);
            None
        }
    }

    fn needs_recovery(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.connection.as_ref().is_some_and(|(c, generation)| {
            *generation == state.generation
                && c.shared
                    .unresponsive
                    .load(std::sync::atomic::Ordering::Acquire)
        })
    }

    fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }

    fn watch_reset(&self) -> (u64, impl std::future::Future<Output = ()> + '_) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // notify_waiters also wakes a Notified created but not yet polled.
        // Register under the generation lock so a handoff cannot be missed.
        (state.generation, self.reset.notified())
    }

    fn set(&self, connection: Arc<H3Connection>, generation: u64) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != generation {
            return false;
        }
        state.connection = Some((connection, generation));
        true
    }

    fn clear(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation = state.generation.wrapping_add(1);
        self.reset.notify_waiters();
        if let Some((connection, _)) = state.connection.take() {
            connection.shared.admission_changed.notify_waiters();
        }
        state.ech = None;
    }

    fn forget(&self, stale: &Arc<H3Connection>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .connection
            .as_ref()
            .is_some_and(|(connection, _)| Arc::ptr_eq(connection, stale))
        {
            state.connection = None;
        }
    }

    fn ech_list(&self, peer: Option<SocketAddr>, initial: &Arc<[u8]>) -> (u64, Arc<[u8]>) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = match &state.ech {
            Some((addr, list)) if Some(*addr) == peer => list,
            _ => initial,
        };
        (state.generation, Arc::clone(list))
    }

    fn update_ech(&self, generation: u64, peer: SocketAddr, old: &Arc<[u8]>, new: &Arc<[u8]>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != generation
            || state
                .ech
                .as_ref()
                .is_some_and(|(addr, list)| *addr == peer && !Arc::ptr_eq(list, old))
        {
            return;
        }
        state.ech = Some((peer, Arc::clone(new)));
    }
}

enum QuicTls {
    Plain(Box<std::sync::Mutex<quiche::Config>>),
    // None means that the DNS lookup did not yield a usable list. Allow
    // offline validation but keep every connection fail-closed.
    RequiredEch(Option<Arc<[u8]>>),
}

/// XHTTP transport layer over HTTP/3 (QUIC).
pub struct XhttpH3Layer {
    download: Option<Arc<dyn Download>>,
    config: XhttpH3Config,
    quic_tls: QuicTls,
    /// `None` when the SNI is an IP literal (no SNI; SAN verified by address).
    quic_server_name: Option<String>,
    slot: H3Slot,
    pool: Option<Box<ReusePool<H3Slot>>>,
    single_connection: bool,
    keepalive: Option<Duration>,
    on_recovery: Option<Box<dyn Fn() + Send + Sync>>,
}

impl XhttpH3Layer {
    pub(crate) fn paced_upload(&self) -> bool {
        self.config.xhttp.mode.eq_ignore_ascii_case("packet-up")
            && self.config.xhttp.sc_min_posts_interval_ms.0 > 0
    }

    pub fn new(config: XhttpH3Config) -> io::Result<Self> {
        let quic_config = tls::build(
            config.skip_cert_verify,
            meow_common::metadata_ip_literal(&config.server_name),
            &config.additional_roots,
            H3_IDLE_TIMEOUT,
        )?;
        Ok(Self::build(
            config,
            QuicTls::Plain(Box::new(std::sync::Mutex::new(quic_config))),
        ))
    }

    /// Require an accepted Encrypted ClientHello on every fresh connection.
    /// A DNS miss must never turn this into a non-ECH connection.
    pub fn new_with_ech(
        config: XhttpH3Config,
        ech: Option<meow_transport::tls::EchOpts>,
    ) -> io::Result<Self> {
        let list = ech.map(|meow_transport::tls::EchOpts::Config(bytes)| Arc::from(bytes));
        Self::new_with_shared_ech(config, list)
    }

    /// Share only the immutable DNS answer between nodes. Each connection
    /// still builds and verifies its own TLS offer, and authenticated retry
    /// configs remain local to their layer, peer and network generation.
    pub fn new_with_shared_ech(config: XhttpH3Config, list: Option<Arc<[u8]>>) -> io::Result<Self> {
        if config.server_name.is_empty()
            || meow_common::metadata_ip_literal(&config.server_name).is_some()
        {
            return Err(io::Error::other("xhttp h3: ECH requires a DNS server name"));
        }
        if let Some(bytes) = &list {
            meow_transport::tls::ensure_ech_config_list_usable(bytes).map_err(io::Error::other)?;
        }
        Ok(Self::build(config, QuicTls::RequiredEch(list)))
    }

    fn build(config: XhttpH3Config, quic_tls: QuicTls) -> Self {
        if config.skip_cert_verify {
            tracing::warn!(
                server_name = %config.server_name,
                "xhttp h3: skip-cert-verify=true: TLS certificate verification is disabled; \
                 the connection is NOT authenticated against a trusted CA"
            );
        }
        let ip = meow_common::metadata_ip_literal(&config.server_name);
        Self {
            download: None,
            quic_server_name: ip.is_none().then(|| config.server_name.clone()),
            config,
            quic_tls,
            slot: H3Slot::default(),
            pool: None,
            single_connection: false,
            keepalive: Some(H3_KEEPALIVE_INTERVAL),
            on_recovery: None,
        }
    }

    /// Drop only process-local resumption state tied to a lost server,
    /// after the replacement connection has completed its handshake.
    pub fn on_recovery(mut self, callback: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_recovery = Some(Box::new(callback));
        self
    }

    /// Restrict shared tunnels to one live QUIC session. Dedicated probes
    /// and chained dials still use their own connections.
    #[must_use]
    pub fn with_reuse_settings(
        mut self,
        single_connection: bool,
        keepalive: Option<Duration>,
    ) -> Self {
        self.single_connection = single_connection;
        if let Some(interval) = keepalive.filter(|d| !d.is_zero()) {
            self.keepalive = Some(interval.min(H3_IDLE_TIMEOUT / 2));
        }
        self
    }

    /// An explicitly negative mihomo interval disables periodic PINGs.
    pub fn without_keepalive(mut self) -> Self {
        self.keepalive = None;
        self
    }

    /// Reuse limits apply to user tunnels. Independent probes and chained
    /// sockets keep their dedicated association and consume no pool entries.
    pub fn with_pool(mut self, mut settings: ReuseSettings) -> TransportResult<Self> {
        // Zero means elastic sharing and one means strict stream admission.
        // These two choices both bypass the general pool on their own.
        if settings.max_connections == (0, 1) {
            let selected = u32::from(rand::random::<bool>());
            settings.max_connections = (selected, selected);
        }
        self.pool = ReusePool::new(settings)?.map(Box::new);
        self.single_connection = self.pool.is_some() || settings.max_connections == (1, 1);
        Ok(self)
    }

    async fn resolve_peers(&self) -> io::Result<Vec<SocketAddr>> {
        if let Some(ip) = meow_common::metadata_ip_literal(&self.config.host) {
            return Ok(vec![SocketAddr::new(ip, self.config.port)]);
        }
        meow_common::resolve_host_all(&self.config.host, self.config.port).await
    }

    async fn bind_association(
        &self,
        internal: bool,
    ) -> io::Result<(Arc<dyn ProxyPacketConn>, UdpTarget, SocketAddr)> {
        let dialer = self
            .config
            .dialer
            .as_ref()
            .expect("bind_association is only called with a dialer");
        let target = UdpTarget::named(&self.config.host, self.config.port);
        match crate::dialer::dial_udp_with_name_fallback(
            dialer.as_ref(),
            target,
            internal,
            true,
            "xhttp-h3",
            || self.resolve_peers(),
        )
        .await
        {
            Ok(association) => Ok(association),
            Err(
                crate::dialer::UdpNameFallbackError::Resolve(error)
                | crate::dialer::UdpNameFallbackError::Dial { error, .. },
            ) => Err(error),
            Err(crate::dialer::UdpNameFallbackError::NoCandidates) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "xhttp h3 endpoint resolved to no address",
            )),
        }
    }

    async fn dial_peer(
        &self,
        peer: SocketAddr,
        socket_io: Option<Box<dyn SocketIo>>,
        offer: Option<&Arc<tls::EchOffer>>,
    ) -> io::Result<Arc<H3Connection>> {
        let peer = meow_common::canonical_socket_addr(peer);
        let (socket, local, mtu_hint) = match socket_io {
            Some(io) => {
                let local = io.local_addr_hint().unwrap_or_else(|| {
                    SocketAddr::new(
                        if peer.is_ipv6() {
                            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                        } else {
                            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                        },
                        0,
                    )
                });
                let mtu_hint = io.mtu_hint();
                (Socket::Io { io, peer }, local, mtu_hint)
            }
            None => {
                let socket = meow_common::bind_udp_for_peer(peer.ip()).await?;
                meow_common::enlarge_udp_recv_buffer(&socket);
                #[cfg(target_os = "macos")]
                socket.connect(peer).await?;
                let local = socket.local_addr()?;
                #[cfg(target_os = "macos")]
                let io = Socket::Pinned {
                    socket,
                    peer,
                    refused_at: None,
                };
                #[cfg(not(target_os = "macos"))]
                let io = Socket::Raw(socket);
                (io, local, None)
            }
        };
        let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
        for byte in &mut scid {
            *byte = rand::random();
        }
        let connect = |config: &mut quiche::Config| {
            config.set_max_send_udp_payload_size(mtu_hint.unwrap_or(tls::MAX_SEND_UDP_PAYLOAD));
            quiche::connect(
                self.quic_server_name.as_deref(),
                &quiche::ConnectionId::from_ref(&scid),
                local,
                peer,
                config,
            )
            .map_err(|error| io::Error::other(format!("xhttp h3 QUIC setup: {error}")))
        };
        let (connection, ech) = match &self.quic_tls {
            QuicTls::Plain(shared) => {
                let mut config = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (connect(&mut config)?, None)
            }
            QuicTls::RequiredEch(Some(_)) => {
                let offer = offer.ok_or_else(|| io::Error::other("xhttp h3: missing ECH offer"))?;
                let (mut config, check) = tls::EchCheck::build(
                    self.config.skip_cert_verify,
                    &self.config.additional_roots,
                    H3_IDLE_TIMEOUT,
                    Arc::clone(offer),
                )?;
                (connect(&mut config)?, Some(check))
            }
            QuicTls::RequiredEch(None) => {
                return Err(io::Error::other("xhttp h3: missing required ECHConfigList"));
            }
        };
        let cancel = CancellationToken::new();
        let guard = cancel.clone().drop_guard();
        let spawn = driver::spawn(
            socket,
            local,
            connection,
            ech,
            driver::AckCoalesce {
                keepalive: self.keepalive,
                ..driver::AckCoalesce::default()
            },
            cancel,
        );
        match tokio::time::timeout(H3_CONNECT_TIMEOUT, spawn).await {
            Ok(Ok((cmd_tx, shared))) => {
                guard.disarm();
                Ok(Arc::new(H3Connection { cmd_tx, shared }))
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("xhttp h3 QUIC handshake timed out for {peer}"),
            )),
        }
    }

    async fn dial_endpoint(
        &self,
        peer: SocketAddr,
        bound: Option<(Arc<dyn ProxyPacketConn>, UdpTarget)>,
        internal: bool,
        retried: &mut bool,
    ) -> io::Result<Arc<H3Connection>> {
        let socket = |conn| Box::new(PacketConnSocket::new(conn, peer)) as Box<dyn SocketIo>;
        let pinned = !matches!(&bound, Some((_, UdpTarget::Name { .. })));
        let io = bound.map(|(conn, _)| socket(conn));
        let initial = match &self.quic_tls {
            QuicTls::Plain(_) => return self.dial_peer(peer, io, None).await,
            QuicTls::RequiredEch(None) => {
                return Err(io::Error::other("xhttp h3: missing required ECHConfigList"));
            }
            QuicTls::RequiredEch(Some(list)) => list,
        };
        // A front that resolves the hostname remotely supplies only a
        // cosmetic peer address. It cannot pin a retry to the same endpoint.
        let (generation, list) = self.slot.ech_list(pinned.then_some(peer), initial);
        let first = tls::EchOffer::new(list);
        let error = match self.dial_peer(peer, io, Some(&first)).await {
            Ok(conn) => return Ok(conn),
            Err(error) => error,
        };
        let Some(next) = first.retry.get() else {
            return Err(error);
        };
        if !pinned
            || next == &first.list
            || meow_transport::tls::ensure_ech_config_list_usable(next).is_err()
        {
            return Err(error);
        }
        // RFC 9849 section 6.1.6: one new connection to the same address
        // under the existing dial deadline, before any HTTP data was sent.
        *retried = true;
        tracing::debug!("xhttp h3: retrying with authenticated ECH replacement");
        let io = match &self.config.dialer {
            Some(dialer) => Some(socket(
                dialer
                    .dial_udp_conn(UdpTarget::Addr(peer), internal)
                    .await?,
            )),
            None => None,
        };
        let retry = tls::EchOffer::new(Arc::clone(next));
        let conn = self.dial_peer(peer, io, Some(&retry)).await?;
        // Publish only after ECH and the inner certificate both succeeded.
        self.slot.update_ech(generation, peer, &first.list, next);
        Ok(conn)
    }

    async fn dial_fresh(&self, internal: bool) -> io::Result<Arc<H3Connection>> {
        if matches!(self.quic_tls, QuicTls::RequiredEch(None)) {
            return Err(io::Error::other("xhttp h3: missing required ECHConfigList"));
        }
        let mut retried = false;
        if self.config.dialer.is_some() {
            let attempt = async {
                let (conn, target, peer) = self.bind_association(internal).await?;
                self.dial_endpoint(peer, Some((conn, target)), internal, &mut retried)
                    .await
            };
            return match tokio::time::timeout(H3_CONNECT_TIMEOUT, attempt).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "xhttp h3 QUIC handshake timed out",
                )),
            };
        }
        let peers = self.resolve_peers().await?;
        let deadline = tokio::time::Instant::now() + H3_CONNECT_TIMEOUT;
        let total = peers.len();
        let mut last = None;
        for (index, peer) in peers.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                last = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("xhttp h3 QUIC handshake timed out for {peer}"),
                ));
                break;
            }
            let left = u32::try_from(total - index).unwrap_or(u32::MAX).max(1);
            let per_peer = remaining / left;
            match tokio::time::timeout(
                per_peer,
                self.dial_endpoint(peer, None, internal, &mut retried),
            )
            .await
            {
                Ok(Ok(connection)) => return Ok(connection),
                Ok(Err(error)) => {
                    if retried {
                        return Err(error);
                    }
                    last = meow_common::MeowError::prefer_errno_io(last, error);
                }
                Err(_) => {
                    last = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("xhttp h3 QUIC handshake timed out for {peer}"),
                    ));
                    if retried {
                        break;
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "xhttp h3 endpoint resolved to no address",
            )
        }))
    }

    pub fn with_download(mut self, download: Arc<dyn Download>) -> Self {
        self.download = Some(download);
        self
    }

    async fn get_on(
        &self,
        id: &str,
        connection: &Arc<H3Connection>,
        factory: &RequestFactory,
        submitted: &mut bool,
        internal: bool,
    ) -> TransportResult<Reader> {
        if let Some(download) = &self.download {
            // A downlink GET is observable. It is unsafe to retry the pair
            // with another session ID after the server has received it.
            *submitted = true;
            return download.open(id, internal).await;
        }
        let headers =
            encode_h3_request(&factory.build(http::Method::GET, Some(id), None, false)?)?;
        let (stream, status) = open_streaming(&connection.cmd_tx, headers, true, submitted).await?;
        Ok(Reader::new(H3GateRead::new(stream, status)))
    }

    async fn open_on(
        &self,
        connection: Arc<H3Connection>,
        factory: &RequestFactory,
        submitted: &mut bool,
        internal: bool,
    ) -> TransportResult<Box<dyn Stream>> {
        let mode = XhttpMode::parse(&self.config.xhttp.mode)?;
        if mode != XhttpMode::StreamOne
            && self.download.is_none()
            && connection
                .shared
                .credit
                .load(std::sync::atomic::Ordering::Acquire)
                < 2
        {
            return Err(TransportError::Xhttp(
                "xhttp h3: split modes require at least two bidirectional streams".into(),
            ));
        }
        match mode {
            XhttpMode::StreamOne => {
                let headers =
                    encode_h3_request(&factory.build(http::Method::POST, None, None, true)?)?;
                let (stream, status_rx) =
                    open_streaming(&connection.cmd_tx, headers, false, submitted).await?;
                Ok(Box::new(H3CheckedStream::new(stream, status_rx)))
            }
            XhttpMode::StreamUp => {
                let session_id = meow_transport::xhttp::generate_session_id();
                let failure = FailureState::new();
                // quiche owns its encoded fields. Release the original
                // request (including any padding) before waiting for credit.
                let down = self
                    .get_on(&session_id, &connection, factory, submitted, internal)
                    .await?;

                let post_headers = encode_h3_request(&factory.build(
                    http::Method::POST,
                    Some(&session_id),
                    None,
                    true,
                )?)?;
                let (post_stream, post_status) =
                    open_streaming(&connection.cmd_tx, post_headers, false, submitted).await?;
                let upload = H3PostUpload::new(post_stream, post_status, Arc::clone(&failure));
                Ok(split_stream(down, Box::new(upload), failure))
            }
            XhttpMode::PacketUp => {
                let session_id = meow_transport::xhttp::generate_session_id();
                let failure = FailureState::new();
                let down = self
                    .get_on(&session_id, &connection, factory, submitted, internal)
                    .await?;
                let sender: Arc<dyn XhttpPacketSender> = Arc::new(H3PacketSender::new(
                    Arc::clone(&connection),
                    Arc::clone(&failure),
                ));
                packet_stream_external(
                    down,
                    &self.config.xhttp,
                    factory.clone(),
                    sender,
                    session_id,
                    failure,
                )
            }
        }
    }
}

/// Encode an `http::Request` as an HTTP/3 field section.
pub(super) fn encode_h3_request(
    request: &http::Request<()>,
) -> io::Result<Vec<quiche::h3::Header>> {
    let uri = request.uri();
    let scheme = uri.scheme_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp h3: request URI has no scheme",
        )
    })?;
    let authority = uri.authority().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp h3: request URI has no authority",
        )
    })?;
    let path = uri.path_and_query().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp h3: request URI has no path",
        )
    })?;
    let mut headers = Vec::with_capacity(4 + request.headers().len());
    headers.push(quiche::h3::Header::new(
        b":method",
        request.method().as_str().as_bytes(),
    ));
    headers.push(quiche::h3::Header::new(b":scheme", scheme.as_bytes()));
    headers.push(quiche::h3::Header::new(
        b":authority",
        authority.as_str().as_bytes(),
    ));
    headers.push(quiche::h3::Header::new(b":path", path.as_str().as_bytes()));
    for (name, value) in request.headers() {
        let name = name.as_str();
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        headers.push(quiche::h3::Header::new(name.as_bytes(), value.as_bytes()));
    }
    Ok(headers)
}

pub(super) async fn open_streaming(
    cmd_tx: &mpsc::Sender<Cmd>,
    headers: Vec<quiche::h3::Header>,
    fin: bool,
    submitted: &mut bool,
) -> TransportResult<(H3Stream, oneshot::Receiver<io::Result<http::StatusCode>>)> {
    let (stream_tx, stream_rx) = oneshot::channel();
    let (status_tx, status_rx) = oneshot::channel();
    let open = async {
        cmd_tx
            .send(Cmd::OpenStreaming {
                headers,
                fin,
                stream_reply: stream_tx,
                status_reply: status_tx,
            })
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3: HTTP/3 connection closed".into()))?;
        // After handoff the driver can enqueue HEADERS even if our wait for
        // its reply times out or the reply is lost. A closed command channel
        // or a timeout *before* handoff, on the other hand, submitted nothing.
        let prior = std::mem::replace(submitted, true);
        stream_rx
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3: HTTP/3 stream reply dropped".into()))?
            .map_err(|error| {
                // Only OpenKind::send_err/send_io_error for an unaccepted
                // open report Err on stream_reply. Once accepted, errors
                // arrive via status_reply or the stream. A preceding GET
                // remains committed even when the POST is refused.
                *submitted = prior;
                TransportError::Xhttp(format!("xhttp h3: {error}"))
            })
    };
    let stream = tokio::time::timeout(H3_OPEN_TIMEOUT, open)
        .await
        .map_err(|_| TransportError::Timeout("xhttp h3: waiting for a stream slot".into()))??;
    Ok((stream, status_rx))
}

impl XhttpH3Layer {
    /// The caller holds slot.dial for both credit admission and the complete
    /// open. Only a caller with a current configuration can replace a
    /// failed elastic connection; a reuse-only miss must precede any HEADERS.
    async fn reuse(
        &self,
        slot: &H3Slot,
        can_replace: bool,
    ) -> TransportResult<Option<Box<dyn Stream>>> {
        let needed = match XhttpMode::parse(&self.config.xhttp.mode) {
            Ok(XhttpMode::StreamUp | XhttpMode::PacketUp) if self.download.is_none() => 2,
            _ => 1,
        };
        let generation = slot.generation();
        let Some(connection) = slot.live(if self.single_connection { 0 } else { needed }) else {
            return Ok(None);
        };
        if self.single_connection {
            // The shared dial lock keeps other opens from racing this pair.
            // Register before reading credit so a concurrent MAX_STREAMS,
            // GOAWAY or reset cannot be lost between the check and await.
            loop {
                let changed = connection.shared.admission_changed.notified();
                if !slot
                    .live(0)
                    .is_some_and(|current| Arc::ptr_eq(&current, &connection))
                {
                    return Ok(None);
                }
                if connection
                    .shared
                    .credit
                    .load(std::sync::atomic::Ordering::Acquire)
                    >= needed
                {
                    break;
                }
                changed.await;
            }
        }
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        let mut submitted = false;
        let opened = self
            .open_on(Arc::clone(&connection), &factory, &mut submitted, false)
            .await;
        if slot.generation() != generation {
            // A split-mode GET may already be on the wire. Do not retry it.
            return Err(Self::reset_error());
        }
        match opened {
            // Packet-up sent only an empty, randomly named GET. No POST
            // or VLESS data can exist until we return the writer. Discard
            // that unused session on a refused path, retaining the slot
            // as recovery evidence for the serialized replacement dial.
            Ok(_)
                if can_replace
                    && self.config.dialer.is_none()
                    && XhttpMode::parse(&self.config.xhttp.mode)? == XhttpMode::PacketUp
                    && connection
                        .shared
                        .unresponsive
                        .load(std::sync::atomic::Ordering::Acquire) =>
            {
                Ok(None)
            }
            Ok(stream) => Ok(Some(stream)),
            Err(error) if self.single_connection => Err(error),
            Err(error) => {
                slot.forget(&connection);
                if can_replace && !submitted {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Open on an already authenticated ECH session without consulting DNS
    /// or starting a QUIC handshake. An explicit pool must go through normal
    /// reservation, expiry, rotation and accounting, even on a warm hit.
    pub(crate) async fn try_reuse_verified(&self) -> TransportResult<Option<Box<dyn Stream>>> {
        if self.pool.is_some()
            || self.config.dialer.is_some()
            || self.config.skip_cert_verify
            || !matches!(self.quic_tls, QuicTls::RequiredEch(Some(_)))
        {
            return Ok(None);
        }
        let slot = &self.slot;
        let generation = slot.generation();
        if slot.live(0).is_none() {
            return Ok(None);
        }
        let end = Instant::now() + H3_OPEN_TIMEOUT;
        let deadline = meow_common::dial::dial_deadline().map_or(end, |outer| outer.min(end));
        timeout_at(deadline, async {
            let _gate = slot.dial.lock().await;
            if slot.generation() != generation {
                return Ok(None);
            }
            self.reuse(slot, false).await
        })
        .await
        .map_err(|_| TransportError::Timeout("xhttp h3: reusing an authenticated stream".into()))?
    }

    /// Open a dedicated connection for a probe or a chained dial.
    pub async fn connect(&self, internal: bool) -> TransportResult<Box<dyn Stream>> {
        validate_config(&self.config.xhttp)?;
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        let connection = self.dial_fresh(internal).await?;
        self.open_on(connection, &factory, &mut false, internal)
            .await
    }

    /// Reuse a healthy connection and serialize concurrent cold dials.
    pub async fn connect_shared(&self) -> TransportResult<Box<dyn Stream>> {
        self.shared_stream().await.map(|(stream, _)| stream)
    }

    fn reset_error() -> TransportError {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "xhttp h3: network changed during setup",
        )
        .into()
    }

    /// Both attempts end before HTTP opens any streams. Dropping a pending
    /// dial cancels its driver. A second network change terminates this call.
    async fn dial_current(
        &self,
        slot: &H3Slot,
        deadline: Instant,
    ) -> TransportResult<(Arc<H3Connection>, u64)> {
        for _ in 0..2 {
            if Instant::now() >= deadline {
                return Err(Self::dial_timeout());
            }
            let (generation, reset) = slot.watch_reset();
            let repairing = slot.needs_recovery() && self.config.dialer.is_none();
            let dial = async {
                let mut result = self.dial_fresh(false).await;
                if repairing {
                    // Only a refused replacement QUIC handshake can retry.
                    // No HTTP headers or user bytes have been submitted.
                    for delay in [100, 250] {
                        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused)
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        result = self.dial_fresh(false).await;
                    }
                }
                result
            };
            let result = tokio::select! {
                biased;
                () = reset => continue,
                result = timeout_at(deadline, dial) => {
                    result.map_err(|_| Self::dial_timeout())?
                }
            };
            if slot.generation() == generation {
                if repairing && result.is_ok() && slot.needs_recovery() {
                    if let Some(clear) = &self.on_recovery {
                        clear();
                    }
                }
                return Ok((result?, generation));
            }
        }
        Err(Self::reset_error())
    }

    fn dial_timeout() -> TransportError {
        TransportError::Timeout("xhttp h3: shared QUIC handshake".into())
    }

    pub(crate) async fn shared_stream(&self) -> TransportResult<(Box<dyn Stream>, bool)> {
        validate_config(&self.config.xhttp)?;
        if let Some(pool) = &self.pool {
            let lease = pool.reserve();
            let (stream, reused) = self.shared_in(lease.slot()).await?;
            return Ok((lease.attach(stream), reused));
        }
        self.shared_in(&self.slot).await
    }

    async fn shared_in(&self, slot: &H3Slot) -> TransportResult<(Box<dyn Stream>, bool)> {
        let start = Instant::now();
        let limit = |deadline: Instant| {
            meow_common::dial::dial_deadline().map_or(deadline, |outer| outer.min(deadline))
        };
        // A follower queues behind either a cold QUIC handshake or a live
        // connection waiting for MAX_STREAMS. Only the latter spends credit
        // wait time. Never restart a dial budget when another caller fails.
        let deadline = limit(start + H3_CONNECT_TIMEOUT);
        let credit_timeout =
            || TransportError::Timeout("xhttp h3: waiting for shared stream credit".into());
        let warm = self.single_connection && slot.live(0).is_some();
        let _gate = if warm {
            timeout_at(limit(start + H3_OPEN_TIMEOUT), slot.dial.lock())
                .await
                .map_err(|_| credit_timeout())?
        } else {
            timeout_at(deadline, slot.dial.lock())
                .await
                .map_err(|_| Self::dial_timeout())?
        };
        let stream = if self.single_connection {
            let since = if warm { start } else { Instant::now() };
            timeout_at(limit(since + H3_OPEN_TIMEOUT), self.reuse(slot, true))
                .await
                .map_err(|_| credit_timeout())??
        } else {
            self.reuse(slot, true).await?
        };
        if let Some(stream) = stream {
            return Ok((stream, true));
        }
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        let (connection, generation) = self.dial_current(slot, deadline).await?;
        let stream = self
            .open_on(Arc::clone(&connection), &factory, &mut false, false)
            .await?;
        if !slot.set(connection, generation) {
            // Opening a stream can send HTTP headers. No retry past this point.
            return Err(Self::reset_error());
        }
        Ok((stream, false))
    }

    pub fn reset(&self) {
        if let Some(dl) = &self.download {
            dl.reset();
        }
        self.slot.clear();
        if let Some(pool) = &self.pool {
            pool.reset(H3Slot::clear);
        }
    }
}

#[async_trait::async_trait]
impl Download for XhttpH3Layer {
    async fn open(&self, id: &str, internal: bool) -> TransportResult<Reader> {
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        if internal || self.config.dialer.is_some() {
            let connection = self.dial_fresh(internal).await?;
            return self
                .get_on(id, &connection, &factory, &mut false, internal)
                .await;
        }
        let lease = self.pool.as_ref().map(|p| p.reserve());
        let slot = lease.as_ref().map_or(&self.slot, |r| r.slot());
        let deadline = Instant::now() + H3_CONNECT_TIMEOUT;
        let guard = timeout_at(deadline, slot.dial.lock())
            .await
            .map_err(|_| Self::dial_timeout())?;
        let (connection, generation) = match slot.live(1) {
            Some(c) => (c, slot.generation()),
            None => self.dial_current(slot, deadline).await?,
        };
        let stream = self
            .get_on(id, &connection, &factory, &mut false, false)
            .await?;
        if !slot.set(connection, generation) {
            return Err(Self::reset_error());
        }
        drop(guard);
        Ok(stream.reserved(lease))
    }
    fn reset(&self) {
        XhttpH3Layer::reset(self);
    }
}

#[cfg(test)]
mod reuse_tests {
    use super::*;
    use crate::http3_client::stream::WRITE_BUFFER_BYTES;
    use tokio::sync::{Notify, Semaphore};

    fn prepared(single: bool) -> (XhttpH3Layer, mpsc::Sender<Cmd>, mpsc::Receiver<Cmd>) {
        let layer = XhttpH3Layer::new(XhttpH3Config {
            xhttp: XhttpConfig {
                mode: "stream-up".into(),
                ..Default::default()
            },
            host: "127.0.0.1".into(),
            port: 443,
            server_name: "localhost".into(),
            skip_cert_verify: false,
            additional_roots: Vec::new(),
            dialer: None,
        })
        .unwrap()
        .with_reuse_settings(single, None);
        let (tx, rx) = mpsc::channel(1);
        let connection = Arc::new(H3Connection {
            cmd_tx: tx.clone(),
            shared: Arc::new(driver::Shared {
                unresponsive: false.into(),
                ceiling: 2.into(),
                credit: 2.into(),
                admission_changed: Notify::new(),
                closed: false.into(),
                accepting: true.into(),
            }),
        });
        assert!(layer.slot.set(connection, layer.slot.generation()));
        (layer, tx, rx)
    }

    #[tokio::test]
    async fn silent_session_stops_new_dials_without_retiring_established_streams() {
        use std::sync::atomic::Ordering;
        let (layer, _tx, mut rx) = prepared(false);
        let old = layer.slot.live(1).unwrap();
        old.shared.unresponsive.store(true, Ordering::Release);
        assert!(layer.slot.needs_recovery());
        assert!(layer.reuse(&layer.slot, false).await.unwrap().is_none());
        assert!(rx.try_recv().is_err());
        assert!(!old.shared.closed.load(Ordering::Acquire));
        old.shared.unresponsive.store(false, Ordering::Release);
        assert!(Arc::ptr_eq(&old, &layer.slot.live(1).unwrap()));
        layer.slot.clear();
        assert!(!layer.slot.needs_recovery());
    }

    #[tokio::test]
    async fn reuse_only_never_turns_a_partial_stream_up_open_into_a_miss() {
        partial_open(false, false).await;
    }

    #[tokio::test]
    async fn shared_stream_up_never_redials_after_get_even_when_post_is_refused() {
        partial_open(false, true).await;
        partial_open(true, true).await;
    }

    #[tokio::test]
    async fn packet_up_replaces_only_a_silent_empty_session_before_writer_handoff() {
        for (silent, can_replace, reset) in [
            (true, true, false),
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            let (mut layer, tx, mut rx) = prepared(false);
            layer.config.xhttp.mode = "packet-up".into();
            let connection = layer.slot.live(2).unwrap();
            let _gate = layer.slot.dial.lock().await;
            let opening = layer.reuse(&layer.slot, can_replace);
            tokio::pin!(opening);
            assert!(futures::poll!(&mut opening).is_pending());
            let Cmd::OpenStreaming {
                fin: true,
                stream_reply,
                status_reply: _status,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!("expected an empty GET");
            };
            let (read_tx, read_rx) = mpsc::channel(1);
            let stream = H3Stream::new(
                0,
                read_rx,
                Arc::new(Notify::new()),
                tx,
                Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
                Arc::new(false.into()),
            );
            connection
                .shared
                .unresponsive
                .store(silent, std::sync::atomic::Ordering::Release);
            if reset {
                layer.slot.clear();
            }
            assert!(stream_reply.send(Ok(stream)).is_ok());
            let result = opening.await;
            if reset {
                assert!(result.is_err(), "generation changes must cancel the dial");
            } else {
                let stream = result.unwrap();
                assert_eq!(stream.is_none(), silent && can_replace);
                assert_eq!(read_tx.is_closed(), stream.is_none());
                assert_eq!(layer.slot.needs_recovery(), silent);
            }
            tokio::task::yield_now().await;
            assert!(rx.try_recv().is_err(), "no POST or duplicate GET");
        }
    }

    async fn partial_open(single: bool, can_replace: bool) {
        // A miss from reuse() authorizes shared_in() to dial again.
        // Stop the driver at the POST after a successful GET.
        let (layer, tx, mut rx) = prepared(single);
        let _gate = layer.slot.dial.lock().await;
        let opening = layer.reuse(&layer.slot, can_replace);
        tokio::pin!(opening);
        assert!(futures::poll!(&mut opening).is_pending());
        let Cmd::OpenStreaming {
            fin: true,
            stream_reply,
            status_reply,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!("expected GET");
        };
        let (read_tx, read_rx) = mpsc::channel(1);
        let stream = H3Stream::new(
            0,
            read_rx,
            Arc::new(Notify::new()),
            tx,
            Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
            Arc::new(false.into()),
        );
        assert!(stream_reply.send(Ok(stream)).is_ok());
        status_reply.send(Ok(http::StatusCode::OK)).unwrap();
        assert!(futures::poll!(&mut opening).is_pending());
        let Cmd::OpenStreaming {
            fin: false,
            stream_reply,
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!("expected POST");
        };
        assert!(
            stream_reply
                .send(Err(io::Error::other("POST rejected")))
                .is_ok()
        );
        assert!(
            matches!(opening.await, Err(TransportError::Xhttp(s)) if s.contains("POST rejected"))
        );
        assert!(read_tx.is_closed(), "the orphaned GET must be cancelled");
        assert!(rx.try_recv().is_err(), "no further requests");
        assert_eq!(layer.slot.live(0).is_some(), single);
    }

    #[tokio::test(start_paused = true)]
    async fn shared_first_open_distinguishes_refusal_from_an_unknown_outcome() {
        enum Reply {
            GoAway,
            Lost,
            Timeout,
        }
        for reply in [Reply::GoAway, Reply::Lost, Reply::Timeout] {
            let (layer, _tx, mut rx) = prepared(false);
            let _gate = layer.slot.dial.lock().await;
            let opening = layer.reuse(&layer.slot, true);
            tokio::pin!(opening);
            assert!(futures::poll!(&mut opening).is_pending());
            let Cmd::OpenStreaming {
                fin: true,
                stream_reply,
                status_reply,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!("expected GET");
            };
            match reply {
                Reply::GoAway => {
                    let refused = io::Error::new(io::ErrorKind::ConnectionAborted, "GOAWAY");
                    assert!(stream_reply.send(Err(refused)).is_ok());
                    assert!(matches!(opening.await, Ok(None)));
                }
                Reply::Lost => {
                    drop(stream_reply);
                    assert!(matches!(opening.await, Err(TransportError::Xhttp(_))));
                }
                Reply::Timeout => {
                    tokio::time::advance(H3_OPEN_TIMEOUT + Duration::from_millis(1)).await;
                    assert!(matches!(opening.await, Err(TransportError::Timeout(_))));
                    assert!(stream_reply.is_closed());
                }
            }
            assert!(status_reply.is_closed());
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shared_open_timeout_before_driver_handoff_can_still_replace() {
        let (layer, tx, mut rx) = prepared(false);
        let _gate = layer.slot.dial.lock().await;
        // Reserve the only command slot without ever handing the GET off.
        let permit = tx.try_reserve().unwrap();
        let opening = layer.reuse(&layer.slot, true);
        tokio::pin!(opening);
        assert!(futures::poll!(&mut opening).is_pending());
        tokio::time::advance(H3_OPEN_TIMEOUT + Duration::from_millis(1)).await;
        assert!(matches!(opening.await, Ok(None)));
        drop(permit);
        assert!(rx.try_recv().is_err());
    }
}
