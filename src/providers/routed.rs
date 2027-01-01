//! HTTP/1.1 on an existing proxy stream. No socket to the origin, process
//! proxy settings, local forwarding port or alternate route is involved.
use super::source::{Step, response};
use anyhow::{Context, Result, anyhow, ensure};
use hyper::{Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use meow_common::{AdapterType, ConnType, Metadata, Network, Proxy, dial::with_dial_deadline};
use meow_transport::{
    Stream, Transport,
    tls::{TlsConfig, TlsLayer},
};
use reqwest::Url;
use std::{sync::Arc, time::Duration};

async fn connect(proxy: &Arc<dyn Proxy>, url: &Url) -> Result<Box<dyn Stream>> {
    let host = url.host_str().context("missing provider host")?;
    let literal = meow_common::metadata_ip_literal(host);
    let metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Http,
        host: if literal.is_some() {
            Default::default()
        } else {
            host.into()
        },
        dst_ip: literal,
        dst_port: url
            .port_or_known_default()
            .context("missing provider port")?,
        internal: true,
        ..Default::default()
    };
    // Pin each group's pick for this request. A selected DIRECT member
    // cannot bypass a named proxy requirement, even for load balancing.
    let mut hop = proxy.clone();
    for _ in 0..64 {
        if hop.adapter_type() == AdapterType::Relay {
            break;
        }
        let Some(next) = hop.unwrap_proxy(&metadata, false) else {
            break;
        };
        hop = next;
    }
    ensure!(
        !hop.terminal_is_local_resolution(&metadata),
        "download group resolved to DIRECT"
    );
    let stream: Box<dyn Stream> = Box::new(
        hop.dial_tcp(&metadata)
            .await
            .map_err(|_| anyhow!("provider proxy dial failed"))?,
    );
    if url.scheme() == "http" {
        return Ok(stream);
    }
    let sni = host.trim_start_matches('[').trim_end_matches(']');
    let mut config = TlsConfig::new(sni);
    config.alpn = vec!["http/1.1".into()];
    TlsLayer::with_system_roots(&config)
        .map_err(|_| anyhow!("invalid provider TLS settings"))?
        .connect(stream)
        .await
        .map_err(|_| anyhow!("provider TLS handshake failed"))
}

pub(super) async fn get(
    proxy: &Arc<dyn Proxy>,
    url: &Url,
    mut headers: header::HeaderMap,
    limit: u64,
) -> Result<Step> {
    let host = url.host_str().context("missing provider host")?;
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let mut target = url.path().to_string();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    headers.insert(
        header::HOST,
        authority.parse().context("invalid provider host")?,
    );
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    let mut request = Request::get(target)
        .body(axum::body::Body::empty())
        .map_err(|_| anyhow!("invalid provider request target"))?;
    *request.headers_mut() = headers;
    let stream = with_dial_deadline(
        tokio::time::Instant::now() + Duration::from_secs(8),
        connect(proxy, url),
    )
    .await
    .map_err(|_| anyhow!("provider proxy connection timed out"))??;
    let (mut tx, connection) = http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| anyhow!("provider HTTP client unavailable"))?;
    let read = async {
        let reply = tx
            .send_request(request)
            .await
            .map_err(|_| anyhow!("provider request failed"))?;
        response(reply.map(reqwest::Body::wrap).into(), url, limit).await
    };
    // Keep the transport scoped to this exchange, including cancellation.
    // A complete reply may already be queued when the peer closes.
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => result,
        _ = connection => read.await,
    }
}
