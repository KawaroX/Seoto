use crate::listeners::{Ingress, Listener, Protocol};
use crate::{Engine, flows::Guard, relay, runtime::Runtime, udp};
use anyhow::{Context, Result, bail, ensure};
use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Request, Response, StatusCode, header};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use meow_common::{ConnType, ProxyConn};
use smol_str::SmolStr;
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::either::Either;

// Keep the TLS state off the plaintext task and share a single HTTP/1 and
// SOCKS data path. The large handshake future exists only on encrypted ports.
type ProxySocket = Either<TcpStream, Box<tokio_rustls::server::TlsStream<TcpStream>>>;

const HANDSHAKE: Duration = Duration::from_secs(15);

// Darwin accepts this option on listening sockets. Changing it in place
// preserves the accept queue and avoids rebinding a live proxy port.
pub(crate) fn fast_open(socket: &TcpListener, enable: bool) -> std::io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;
        #[cfg(target_os = "macos")]
        let value = libc::c_int::from(enable);
        #[cfg(target_os = "linux")]
        let value: libc::c_int = if enable { libc::SOMAXCONN } else { 0 };
        // SAFETY: the listener owns a live descriptor for this entire call.
        // Both platforms take a single native int for TCP_FASTOPEN.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                (&raw const value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (socket, enable);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

pub async fn listen(
    listener: Arc<TcpListener>,
    runtime: Arc<Runtime>,
    address: SocketAddr,
) -> Result<()> {
    let mut alternate = false;
    loop {
        let (stream, src) = match listener.accept().await {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => continue,
            Err(e) if e.raw_os_error() == Some(libc::EMFILE) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let engine = runtime.current();
        let Some(listener) = engine
            .listeners
            .get(&address)
            .filter(|l| l.permits(src.ip()))
        else {
            continue;
        };
        // Pin only encrypted admissions. Do not retain a whole configuration
        // for idle plaintext sockets or look it up twice on each accept.
        let encrypted = (listener.tls.is_some()
            || matches!(listener.protocol, Protocol::Shadowsocks | Protocol::Vmess))
        .then(|| listener.clone());
        // Preserve the OS policy for accepted sockets unless the user
        // explicitly opted into tuning TCP keepalives.
        if let Some(config) = engine.keepalive {
            config.apply(&stream);
        }
        drop(engine);
        // Distribute complete connections, never individual packets. Rebind
        // the accepted socket exactly once before any reads or writes.
        if let Some(other) = &runtime.secondary {
            alternate = !alternate;
            if alternate {
                let app = runtime.clone();
                match stream.into_std() {
                    Ok(socket) => {
                        other.spawn(async move {
                            let result = async {
                                let stream = TcpStream::from_std(socket)?;
                                dispatch(stream, src, app, address, encrypted).await
                            }
                            .await;
                            if let Err(error) = result {
                                crate::diagnose(&error);
                            }
                        });
                    }
                    Err(e) => crate::diagnose(&e.into()),
                }
                continue;
            }
        }
        let runtime = runtime.clone();
        tokio::spawn(async move {
            if let Err(err) = dispatch(stream, src, runtime, address, encrypted).await {
                crate::diagnose(&err)
            }
        });
    }
}

fn inbound_ip(stream: &TcpStream, address: SocketAddr) -> io::Result<IpAddr> {
    if address.ip().is_unspecified() {
        Ok(stream.local_addr()?.ip())
    } else {
        Ok(address.ip())
    }
}

async fn dispatch(
    stream: TcpStream,
    src: SocketAddr,
    runtime: Arc<Runtime>,
    address: SocketAddr,
    encrypted: Option<Arc<Listener>>,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let tls = if let Some(listener) = encrypted {
        // A dedicated encrypted port must never try plaintext fallback.
        if listener.protocol == Protocol::Vmess {
            return Box::pin(vmess(stream, src, runtime, address, listener)).await;
        }
        if listener.protocol == Protocol::Shadowsocks {
            return Box::pin(shadowsocks(stream, src, runtime, address, listener)).await;
        }
        Some(listener.tls.clone().context("missing TLS listener")?)
    } else {
        None
    };
    let local_ip = inbound_ip(&stream, address)?;
    let (stream, first) = if let Some(config) = &tls {
        Box::pin(accept_tls(config, stream)).await?
    } else {
        let mut byte = [0];
        let n = timeout(HANDSHAKE, stream.peek(&mut byte)).await??;
        (Either::Left(stream), (n != 0).then_some(byte[0]))
    };
    let Some(first) = first else {
        return Ok(());
    };
    if first == 5 {
        socks(stream, src, runtime, address, local_ip, tls).await
    } else if first.is_ascii_uppercase() {
        ensure!(
            runtime.current().listeners.get(&address).is_some_and(
                |l| l.tls == tls && matches!(l.protocol, Protocol::Http | Protocol::Mixed)
            ),
            "HTTP disabled on this listener"
        );
        let service = service_fn(move |req| {
            let engine = runtime.current();
            let tls = tls.clone();
            async move {
                let resp =
                    match http_request(engine, src, address, local_ip, req, tls.as_deref()).await {
                        Ok(resp) => resp,
                        Err(e) => {
                            crate::diagnose(&e);
                            empty(StatusCode::BAD_GATEWAY)
                        }
                    };
                Ok::<_, Infallible>(resp)
            }
        });
        // Only HTTP clients need Hyper's connection state. Keep that
        // variant out of every long-lived SOCKS task on a mixed listener.
        Box::pin(
            hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HANDSHAKE)
                .max_buf_size(65536)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades(),
        )
        .await?;
        Ok(())
    } else {
        bail!("unsupported inbound")
    }
}

async fn accept_tls(
    config: &crate::listeners::tls::Tls,
    stream: TcpStream,
) -> Result<(ProxySocket, Option<u8>)> {
    timeout(HANDSHAKE, async {
        let mut tls = Box::new(config.acceptor.accept(stream).await?);
        // The rustls plaintext buffer is already a BufRead. Do not consume
        // the discriminator, copy a second buffer, or lose pipelined data.
        let first = tls.fill_buf().await?.first().copied();
        Ok((Either::Right(tls), first))
    })
    .await?
}

async fn vmess(
    stream: TcpStream,
    src: SocketAddr,
    runtime: Arc<Runtime>,
    address: SocketAddr,
    accepted: Arc<Listener>,
) -> Result<()> {
    ensure!(accepted.permits(src.ip()), "source denied");
    let local_ip = inbound_ip(&stream, address)?;
    let auth = accepted
        .vmess
        .as_ref()
        .context("VMess listener missing configuration")?;
    let request = timeout(HANDSHAKE, auth.server.accept(stream)).await??;
    let ingress = Ingress {
        address,
        local_ip,
        user: Some(auth.user.clone()),
        accepted,
    };
    let engine = runtime.current();
    drop(runtime);
    ensure!(
        engine.listeners.get(&address) == Some(&ingress.accepted),
        "VMess listener retired"
    );
    if request.udp {
        return udp::vmess(engine, src, ingress, request).await;
    }
    let meow_proxy::vmess::server::Accepted {
        host,
        port,
        mut reader,
        mut writer,
        ..
    } = request;
    let mut packet = Vec::new();
    let (prefix, hint, eof) = match engine.inspect_tcp(src, &host, port) {
        Some(inspect) => {
            engine
                .sniffer
                .as_deref()
                .context("sniffer unavailable")?
                .read_records(inspect, &mut reader, &mut packet)
                .await?
        }
        None => (Vec::new(), None, false),
    };
    let (remote, flow) = dial(
        &engine,
        src,
        &host,
        port,
        ConnType::Vmess,
        Some(&ingress),
        hint.as_ref(),
    )
    .await?;
    drop((engine, ingress, host, hint));
    let (mut down, mut up) = tokio::io::split(remote);
    let upload = async {
        if !prefix.is_empty() {
            up.write_all(&prefix).await?;
            up.flush().await?;
            flow.up.add(prefix.len());
        }
        drop(prefix);
        while !eof && reader.read_record(&mut packet).await? {
            up.write_all(&packet).await?;
            up.flush().await?;
            flow.up.add(packet.len());
            if packet.capacity() > 16384 {
                packet = Vec::new();
            }
        }
        up.shutdown().await
    };
    let download = async {
        let mut chunk = Vec::new();
        loop {
            relay::read_chunk(&mut down, &mut chunk, 16368).await?;
            if chunk.is_empty() {
                return writer.shutdown().await;
            }
            writer.write_record(&chunk).await?;
            flow.down.add(chunk.len());
        }
    };
    tokio::select! {
        result = async {tokio::try_join!(upload, download)} => {result?;}
        _ = flow.cancelled() => {}
    }
    Ok(())
}

async fn shadowsocks(
    stream: TcpStream,
    src: SocketAddr,
    runtime: Arc<Runtime>,
    address: SocketAddr,
    accepted: Arc<Listener>,
) -> Result<()> {
    ensure!(accepted.permits(src.ip()), "source denied");
    let local_ip = inbound_ip(&stream, address)?;
    let server = accepted
        .ss
        .as_ref()
        .context("SS listener missing configuration")?;
    let (mut stream, host, port) = timeout(HANDSHAKE, server.accept(stream)).await??;
    let ingress = Ingress {
        address,
        local_ip,
        accepted,
        user: None,
    };
    // A key rotation or ACL change while the peer is authenticating
    // invalidates the old admission. Established tunnels remain intact.
    let engine = runtime.current();
    drop(runtime);
    ensure!(
        engine.listeners.get(&address) == Some(&ingress.accepted),
        "SS listener retired"
    );
    if let Some(inspect) = engine.inspect_tcp(src, &host, port) {
        return inspect_and_forward(
            engine,
            stream,
            src,
            host,
            port,
            ConnType::Shadowsocks,
            Some(ingress),
            inspect,
        )
        .await;
    }
    let (mut remote, flow) = dial(
        &engine,
        src,
        &host,
        port,
        ConnType::Shadowsocks,
        Some(&ingress),
        None,
    )
    .await?;
    drop((host, ingress, engine));
    tokio::select! {
        r = relay::copy(&mut stream, &mut *remote, &flow.up, &flow.down, false) => r?,
        _ = flow.cancelled() => {}
    }
    Ok(())
}

fn authenticated(listener: &Listener, raw: &[u8]) -> Option<SmolStr> {
    let accepted = listener.auth.iter().fold(false, |ok, expected| {
        ok | bool::from(expected.as_bytes().ct_eq(raw))
    });
    if !accepted {
        return None;
    }
    let (user, _) = std::str::from_utf8(raw).ok()?.split_once(':')?;
    Some(user.into())
}
fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}
pub(crate) async fn dial(
    engine: &Engine,
    src: SocketAddr,
    host: &str,
    port: u16,
    kind: ConnType,
    ingress: Option<&Ingress>,
    hint: Option<&crate::sniff::Hint>,
) -> Result<(Box<dyn ProxyConn>, Guard)> {
    // Route lookup, DNS and outbound setup are the largest temporary
    // future in each TCP flow. Release it as soon as the relay takes over.
    Box::pin(meow_common::dial::with_dial_deadline(
        tokio::time::Instant::now() + Duration::from_secs(25),
        async {
            let (proxy, meta, rule) = engine
                .route_with_hint(src, host, port, kind, false, ingress, hint)
                .await?;
            let flow = engine
                .connections
                .track(engine, proxy, &meta, rule, ingress);
            let conn = tokio::select! {
                r=flow.dial(engine, proxy, proxy.dial_tcp(&meta))=>r?,
                _=flow.cancelled()=>bail!("closed by controller"),
            };
            Ok((conn, flow))
        },
    ))
    .await?
}

// Only enabled, eligible TCP requests enter this path. Take ownership of
// the selected engine and release it again before parking a long tunnel.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect_and_forward<S: AsyncRead + AsyncWrite + Unpin>(
    engine: Arc<Engine>,
    mut stream: S,
    src: SocketAddr,
    host: SmolStr,
    port: u16,
    kind: ConnType,
    ingress: Option<Ingress>,
    inspect: crate::sniff::Inspect,
) -> Result<()> {
    let (prefix, hint) = engine
        .sniffer
        .as_deref()
        .context("sniffer unavailable")?
        .read(inspect, &mut stream)
        .await?;
    let (mut remote, flow) = dial(
        &engine,
        src,
        &host,
        port,
        kind,
        ingress.as_ref(),
        hint.as_ref(),
    )
    .await?;
    drop((engine, ingress, host, hint));
    tokio::select! {
        result = relay::copy_with_prefix(&mut stream, &mut *remote, &flow.up, &flow.down, false, prefix) => result?,
        _ = flow.cancelled() => {}
    }
    Ok(())
}

fn strip_hop_headers(headers: &mut http::HeaderMap) {
    let extra: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|h| h.split(','))
        .filter_map(|s| s.trim().parse::<header::HeaderName>().ok())
        .collect();
    for h in extra {
        headers.remove(h);
    }
    for h in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(h);
    }
}
async fn http_request(
    engine: Arc<Engine>,
    src: SocketAddr,
    address: SocketAddr,
    local_ip: IpAddr,
    mut req: Request<Incoming>,
    tls: Option<&crate::listeners::tls::Tls>,
) -> Result<Response<Body>> {
    let listener = engine.listeners.get(&address).context("listener retired")?;
    // Recheck every request, including previously idle keep-alive connections.
    ensure!(
        listener.tls.as_deref() == tls,
        "listener TLS policy changed"
    );
    ensure!(listener.permits(src.ip()), "source denied");
    ensure!(
        matches!(listener.protocol, Protocol::Http | Protocol::Mixed),
        "HTTP disabled on this listener"
    );
    let mut ingress = Ingress {
        address,
        local_ip,
        accepted: listener.clone(),
        user: None,
    };
    if listener.requires_auth(src.ip()) {
        let credential = req
            .headers()
            .get(header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split_once(' '))
            .filter(|(scheme, value)| scheme.eq_ignore_ascii_case("basic") && !value.is_empty());
        let Some((_, credential)) = credential else {
            let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            response.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                header::HeaderValue::from_static("Basic"),
            );
            return Ok(response);
        };
        ingress.user = STANDARD
            .decode(credential)
            .ok()
            .and_then(|v| authenticated(listener, &v));
        if ingress.user.is_none() {
            return Ok(empty(StatusCode::FORBIDDEN));
        }
    }
    let connect = req.method() == http::Method::CONNECT;
    if !connect && req.uri().scheme_str() != Some("http") {
        return Ok(empty(StatusCode::BAD_REQUEST));
    }
    let authority = req.uri().authority().context("missing authority")?.clone();
    ensure!(!authority.as_str().contains('@'), "invalid authority");
    let port = authority
        .port_u16()
        .or_else(|| (!connect).then_some(80))
        .context("bad port")?;
    if connect && let Some(inspect) = engine.inspect_tcp(src, authority.host(), port) {
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(stream) = upgrade.await {
                let _ = inspect_and_forward(
                    engine,
                    TokioIo::new(stream),
                    src,
                    authority.host().into(),
                    port,
                    ConnType::Https,
                    Some(ingress),
                    inspect,
                )
                .await;
            }
        });
        return Ok(empty(StatusCode::OK));
    }
    let (mut remote, flow) = dial(
        &engine,
        src,
        authority.host(),
        port,
        if connect {
            ConnType::Https
        } else {
            ConnType::Http
        },
        Some(&ingress),
        None,
    )
    .await?;
    drop(engine);
    drop(ingress);
    if connect {
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(stream) = upgrade.await {
                let mut stream = TokioIo::new(stream);
                let coalesce = client_first(port, &*remote);
                tokio::select! {_=relay::copy(&mut stream,&mut *remote,&flow.up,&flow.down,coalesce)=>{},_=flow.cancelled()=>{}}
            }
        });
        return Ok(empty(StatusCode::OK));
    }
    strip_hop_headers(req.headers_mut());
    req.headers_mut()
        .insert(header::HOST, authority.as_str().parse()?);
    *req.uri_mut() = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .parse()?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(Metered(remote, flow.entry()))).await?;
    tokio::spawn(async move {
        tokio::select! {_=connection=>{},_=flow.cancelled()=>{}}
    });
    let mut resp = sender.send_request(req).await?;
    strip_hop_headers(resp.headers_mut());
    Ok(resp.map(Body::new))
}
pub async fn socks_reply(
    socket: &mut (impl AsyncWrite + Unpin),
    status: u8,
    bound: SocketAddr,
) -> Result<()> {
    let mut buf = [0; 22];
    buf[0] = 5;
    buf[1] = status;
    let end = match bound.ip() {
        IpAddr::V4(ip) => {
            buf[3] = 1;
            buf[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            buf[3] = 4;
            buf[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    buf[end..end + 2].copy_from_slice(&bound.port().to_be_bytes());
    socket.write_all(&buf[..end + 2]).await?;
    socket.flush().await?;
    Ok(())
}
async fn field(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let len = usize::from(stream.read_u8().await?);
    ensure!(len != 0, "empty field");
    let mut data = vec![0; len];
    stream.read_exact(&mut data).await?;
    Ok(data)
}
// Dispatch already peeked VER. Read only the lengths defined by SOCKS5.
// A client may pipeline its request and the first bytes of the tunnel.
async fn socks_method(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    method: u8,
    buf: &mut [u8; 257],
) -> Result<()> {
    stream.read_exact(&mut buf[..2]).await?;
    ensure!(buf[0] == 5, "bad version");
    let n = usize::from(buf[1]);
    ensure!(n != 0, "empty field");
    let methods = &mut buf[..n];
    stream.read_exact(methods).await?;
    if !methods.contains(&method) {
        stream.write_all(&[5, 255]).await?;
        stream.flush().await?;
        bail!("method unsupported")
    }
    stream.write_all(&[5, method]).await?;
    stream.flush().await?;
    Ok(())
}

async fn socks_request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    buf: &mut [u8; 257],
) -> Result<(u8, SmolStr, u16)> {
    let mut filled = 0;
    while filled < 4 {
        let n = stream.read(&mut buf[filled..4]).await?;
        ensure!(n != 0, "incomplete SOCKS request");
        filled += n;
        // Reject invalid prefixes immediately even when the sender stops here.
        ensure!(buf[0] == 5, "bad request version");
        ensure!(filled < 3 || buf[2] == 0, "bad reserved field");
    }
    let (cmd, kind) = (buf[1], buf[3]);
    let len = match kind {
        1 => 4,
        4 => 16,
        3 => {
            let n = usize::from(stream.read_u8().await?);
            ensure!(n != 0, "empty field");
            n
        }
        _ => {
            socks_reply(stream, 8, SocketAddr::from(([0; 4], 0))).await?;
            bail!("bad address")
        }
    };
    stream.read_exact(&mut buf[..len + 2]).await?;
    let host = match kind {
        1 => smol_str::format_smolstr!("{}", IpAddr::from(<[u8; 4]>::try_from(&buf[..len])?)),
        4 => smol_str::format_smolstr!("{}", IpAddr::from(<[u8; 16]>::try_from(&buf[..len])?)),
        _ => SmolStr::from_utf8(&buf[..len])?,
    };
    Ok((cmd, host, u16::from_be_bytes([buf[len], buf[len + 1]])))
}

async fn socks_header(
    stream: &mut ProxySocket,
    ingress: &mut Ingress,
    peer: IpAddr,
) -> Result<(u8, SmolStr, u16)> {
    let listener = &ingress.accepted;
    let mut buf = [0; 257]; // Largest domain name plus its two-byte port.
    let method = if listener.requires_auth(peer) { 2 } else { 0 };
    socks_method(stream, method, &mut buf).await?;
    if method == 2 {
        ensure!(stream.read_u8().await? == 1, "bad authentication");
        let mut user = field(stream).await?;
        ensure!(!user.contains(&b':'), "bad username");
        user.push(b':');
        user.extend(field(stream).await?);
        ingress.user = authenticated(listener, &user);
        let success = ingress.user.is_some();
        stream.write_all(&[1, (!success) as u8]).await?;
        stream.flush().await?;
        ensure!(success, "unauthorized");
    }
    socks_request(stream, &mut buf).await
}
async fn socks(
    mut socket: ProxySocket,
    src: SocketAddr,
    runtime: Arc<Runtime>,
    address: SocketAddr,
    local_ip: IpAddr,
    tls: Option<Arc<crate::listeners::tls::Tls>>,
) -> Result<()> {
    let listener = runtime
        .current()
        .listeners
        .get(&address)
        .context("listener retired")?
        .clone();
    ensure!(listener.tls == tls, "listener TLS policy changed");
    drop(tls);
    ensure!(listener.permits(src.ip()), "source denied");
    ensure!(
        matches!(listener.protocol, Protocol::Socks | Protocol::Mixed),
        "SOCKS disabled on this listener"
    );
    let mut ingress = Ingress {
        address,
        local_ip,
        accepted: listener,
        user: None,
    };
    let (cmd, host, port) =
        timeout(HANDSHAKE, socks_header(&mut socket, &mut ingress, src.ip())).await??;
    // A credential, certificate, or ACL reload while the client was
    // negotiating must not admit a new request on the previous policy.
    let engine = runtime.current();
    let listener = &ingress.accepted;
    ensure!(
        engine
            .listeners
            .get(&address)
            .is_some_and(|now| Arc::ptr_eq(now, listener) || now == listener),
        "listener changed during SOCKS negotiation"
    );
    if cmd == 3 && listener.udp {
        drop(engine);
        return Box::pin(udp::associate(socket, runtime, src.ip(), port, ingress)).await;
    }
    let none = SocketAddr::from(([0; 4], 0));
    if cmd != 1 {
        socks_reply(&mut socket, 7, none).await?;
        bail!("unsupported command")
    }
    if let Some(inspect) = engine.inspect_tcp(src, &host, port) {
        socks_reply(&mut socket, 0, none).await?;
        drop(runtime);
        return Box::pin(inspect_and_forward(
            engine,
            socket,
            src,
            host,
            port,
            ConnType::Socks5,
            Some(ingress),
            inspect,
        ))
        .await;
    }
    let (mut remote, flow) = match dial(
        &engine,
        src,
        &host,
        port,
        ConnType::Socks5,
        Some(&ingress),
        None,
    )
    .await
    {
        Ok(conn) => conn,
        Err(e) => {
            socks_reply(&mut socket, 5, none).await?;
            return Err(e);
        }
    };
    socks_reply(&mut socket, 0, none).await?;
    drop(host);
    drop(ingress);

    drop(engine);
    drop(runtime);
    let coalesce = client_first(port, &*remote);
    tokio::select! {r=relay::copy(&mut socket,&mut *remote,&flow.up,&flow.down,coalesce)=>r?,_=flow.cancelled()=>{}}
    Ok(())
}

fn client_first(port: u16, remote: &dyn ProxyConn) -> bool {
    matches!(port, 80 | 443 | 8080 | 8443) && remote.paced_request_header()
}

pub async fn transparent<S: AsyncRead + AsyncWrite + Unpin>(
    engine: Arc<Engine>,
    mut stream: S,
    src: SocketAddr,
    dst: SocketAddr,
    hijack: bool,
) -> Result<()> {
    if hijack {
        return Box::pin(async {
            loop {
                let n = timeout(Duration::from_secs(60), stream.read_u16()).await??;
                let _permit = engine.dns_limit.acquire().await?;
                let mut data = vec![0; n as usize];
                timeout(HANDSHAKE, stream.read_exact(&mut data)).await??;
                let answer =
                    meow_dns::DnsServer::handle_query_charged(&data, &engine.resolver, None)
                        .await
                        .map_err(anyhow::Error::from_boxed)?;
                stream.write_u16(answer.len().try_into()?).await?;
                stream.write_all(&answer).await?;
            }
        })
        .await;
    }
    let host = dst.ip().to_string();
    if let Some(inspect) = engine.inspect_tcp(src, &host, dst.port()) {
        return Box::pin(inspect_and_forward(
            engine,
            stream,
            src,
            host.into(),
            dst.port(),
            ConnType::Tun,
            None,
            inspect,
        ))
        .await;
    }
    let (mut remote, flow) =
        dial(&engine, src, &host, dst.port(), ConnType::Tun, None, None).await?;
    drop(host);
    drop(engine);
    tokio::select! {r=relay::copy(&mut stream,&mut *remote,&flow.up,&flow.down,false)=>r?,_=flow.cancelled()=>{}}
    Ok(())
}

use std::{
    io,
    pin::Pin,
    task::{Context as TaskCtx, Poll, ready},
};
struct Metered(Box<dyn ProxyConn>, Arc<crate::flows::Entry>);
impl AsyncRead for Metered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        self.1.down.add(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Metered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.0).poll_write(cx, buf))?;
        self.1.up.add(n);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod socks_tests {
    use super::*;

    #[test]
    fn parked_flow_layout() {
        // Measure the future held by Tokio for the entire connection, not
        // the short-lived allocations used only by the initial handshake.
        fn bytes<A, B, C, D, E, F: Future>(_: impl FnOnce(A, B, C, D, E) -> F) -> usize {
            size_of::<F>()
        }
        let mixed = bytes(dispatch);
        let tun = bytes(transparent::<tokio::io::DuplexStream>);
        eprintln!("parked task payload: mixed={mixed} tun={tun}");
        // Leave slack for compiler and platform differences. Inlining the
        // dial or HTTP state used to make these exceed 3 KiB and 2 KiB.
        assert!(mixed <= 2048, "mixed task retained {mixed} bytes");
        assert!(tun <= 1024, "transparent task retained {tun} bytes");
    }

    struct Input<'a> {
        bytes: &'a [u8],
        chunk: usize,
        reads: usize,
    }

    impl AsyncRead for Input<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut TaskCtx<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = self.chunk.min(self.bytes.len()).min(buf.remaining());
            buf.put_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            self.reads += 1;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn socks_reads_exact_frames_without_consuming_tunnel_data() {
        for (addr, expected, reads) in [
            (vec![1, 127, 0, 0, 1], "127.0.0.1".to_string(), 4),
            (
                [&[4][..], &std::net::Ipv6Addr::LOCALHOST.octets()].concat(),
                "::1".to_string(),
                4,
            ),
            ([&[3, 255][..], &[b'a'; 255]].concat(), "a".repeat(255), 5),
        ] {
            let frame = [&[5, 2, 2, 0, 5, 1, 0][..], &addr, &[0x12, 0x34]].concat();
            let bytes = [&frame[..], b"first payload"].concat();
            for chunk in [usize::MAX, 1, 3] {
                let input = Input {
                    bytes: &bytes,
                    chunk,
                    reads: 0,
                };
                let mut io = tokio::io::join(input, Vec::new());
                let mut scratch = [0; 257];
                socks_method(&mut io, 0, &mut scratch).await.unwrap();
                let (cmd, host, port) = socks_request(&mut io, &mut scratch).await.unwrap();
                assert_eq!((cmd, host.as_str(), port), (1, expected.as_str(), 0x1234));
                assert_eq!(io.writer(), &[5, 0]);
                assert_eq!(io.reader().bytes, b"first payload");
                if chunk == usize::MAX {
                    assert_eq!(io.reader().reads, reads);
                }
                if chunk == 1 {
                    assert_eq!(io.reader().reads, frame.len());
                }
            }
        }
    }

    #[tokio::test]
    async fn socks_replies_encode_exact_bound_endpoint() {
        for (bound, kind, n) in [("127.0.0.1:1234", 1, 10), ("[2001:db8::12]:5678", 4, 22)] {
            let bound: SocketAddr = bound.parse().unwrap();
            let mut out = Vec::new();
            socks_reply(&mut out, 7, bound).await.unwrap();
            assert_eq!(out.len(), n);
            assert_eq!(out[..4], [5, 7, 0, kind]);
            match bound.ip() {
                IpAddr::V4(ip) => assert_eq!(out[4..8], ip.octets()),
                IpAddr::V6(ip) => assert_eq!(out[4..20], ip.octets()),
            }
            assert_eq!(out[n - 2..], bound.port().to_be_bytes());
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod socket_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn inbound_tfo_updates_an_existing_listening_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        for enabled in [true, false, true] {
            fast_open(&listener, enabled).unwrap();
            let mut value = -1i32;
            let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
            // SAFETY: the socket owns a live FD and value is a writable int.
            let rc = unsafe {
                libc::getsockopt(
                    listener.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN,
                    (&raw mut value).cast(),
                    &raw mut length,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(value, i32::from(enabled));
            assert_eq!(listener.local_addr().unwrap(), addr);
            client.write_all(&[u8::from(enabled)]).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), u8::from(enabled));
        }
    }
}
