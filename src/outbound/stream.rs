//! HTTP CONNECT, Trojan and VMess, using the shared TCP dialer and TLS stack.
use super::{Endpoint, flag, integer, mapping, required, string, vless};
use anyhow::{Result, anyhow, bail, ensure};
use meow_common::ProxyAdapter;
use meow_proxy::{
    HttpAdapter, TransportChain, TrojanAdapter, TrojanTransportMode, VmessAdapter,
    vmess::header::{Security, auto_security},
};
use meow_transport::{
    grpc::{GrpcConfig, GrpcLayer},
    h2::{H2Config, H2Layer},
    tls::{EchOpts, TlsConfig, TlsLayer, ensure_ech_config_list_usable},
    ws::WsLayer,
};
use serde_json::Value;
use std::sync::Arc;

pub(super) fn fingerprint(node: &Value, global: Option<&str>) -> Result<Option<String>> {
    Ok(string(node, "client-fingerprint")?
        .filter(|s| !s.is_empty())
        .or(global)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(str::to_ascii_lowercase))
}

fn tls_config(
    node: &Value,
    e: &Endpoint<'_>,
    network: &str,
    global: Option<&str>,
    tls: bool,
) -> Result<Option<TlsConfig>> {
    let ech = mapping(node, "ech-opts")?;
    let required_ech = flag(ech, "enable", false)?;
    ensure!(!required_ech || tls, "ECH requires TLS");
    if !tls {
        return Ok(None);
    }
    let mut cfg = TlsConfig::new(e.sni);
    cfg.skip_cert_verify = e.skip_verify;
    cfg.fingerprint = fingerprint(node, global)?;
    let alpn = vless::strings(&node["alpn"])?;
    cfg.alpn = match network {
        "ws" | "http" => vec!["http/1.1".into()],
        "grpc" | "h2" => vec!["h2".into()],
        _ => alpn,
    };
    if required_ech {
        let Some(encoded) = string(ech, "config")? else {
            bail!("this transport requires inline ECH configuration")
        };
        let list = vless::decode(encoded)?;
        ensure_ech_config_list_usable(&list)
            .map_err(|_| anyhow!("invalid inline ECH configuration"))?;
        cfg.ech_required = true;
        cfg.ech = Some(EchOpts::Config(list));
    }
    Ok(Some(cfg))
}

fn http(node: &Value, e: Endpoint<'_>, https: bool) -> Result<Arc<dyn ProxyAdapter>> {
    let tls = flag(node, "tls", https)?;
    ensure!(!https || tls, "HTTPS requires TLS");
    ensure!(
        !flag(node, "udp", false)?,
        "HTTP CONNECT does not relay UDP"
    );
    ensure!(
        matches!(string(node, "network")?, None | Some("" | "tcp")),
        "unsupported HTTP transport"
    );
    let auth = match (string(node, "username")?, string(node, "password")?) {
        (None, None) => None,
        (Some(u), Some(p)) if !u.contains(':') => Some((u.to_owned(), p.to_owned())),
        _ => bail!("invalid HTTP proxy credentials"),
    };
    let headers = vless::headers(node)?;
    ensure!(
        headers.len() <= meow_transport::MAX_EXTRA_HEADERS,
        "too many HTTP headers"
    );
    HttpAdapter::validate_extra_headers(&headers)
        .map_err(|_| anyhow!("invalid HTTP CONNECT headers"))?;
    let cfg = tls_config(node, &e, "http", None, tls)?;
    let mut proxy = HttpAdapter::new(
        e.name,
        e.server,
        e.port,
        auth,
        false,
        e.skip_verify,
        headers,
        e.dialer,
    );
    if let Some(cfg) = cfg {
        proxy = proxy
            .with_tls_config(&cfg)
            .map_err(|_| anyhow!("invalid HTTPS settings"))?;
    }
    Ok(Arc::new(proxy))
}

fn authority(host: &str) -> Result<String> {
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    ensure!(
        !host.contains('@') && host.parse::<http::uri::Authority>().is_ok(),
        "invalid HTTP authority"
    );
    Ok(host)
}

pub(super) fn grpc(node: &Value, sni: &str) -> Result<GrpcConfig> {
    let opts = mapping(node, "grpc-opts")?;
    ensure!(
        !flag(opts, "grpc-multi-mode", false)?,
        "unsupported gRPC framing"
    );
    let service = string(opts, "grpc-service-name")?.unwrap_or("GunService");
    ensure!(
        !service
            .bytes()
            .any(|b| b <= 32 || b == 127 || matches!(b, b'?' | b'#')),
        "invalid gRPC service"
    );
    let cfg = GrpcConfig {
        authority: authority(string(opts, "grpc-authority")?.unwrap_or(sni))?,
        service_name: service.into(),
    };
    Ok(cfg)
}

pub(super) fn h2(node: &Value, sni: &str) -> Result<H2Config> {
    let opts = mapping(node, "h2-opts")?;
    let names = vless::strings(&opts["host"])?;
    let hosts = if names.is_empty() {
        vec![authority(sni)?]
    } else {
        names
            .iter()
            .map(|s| authority(s))
            .collect::<Result<Vec<_>>>()?
    };
    let path = string(opts, "path")?.unwrap_or("/");
    ensure!(
        path.starts_with('/') && path.parse::<http::uri::PathAndQuery>().is_ok(),
        "invalid H2 path"
    );
    Ok(H2Config {
        hosts,
        path: path.into(),
    })
}

fn add_transport(chain: &mut TransportChain, node: &Value, network: &str, sni: &str) -> Result<()> {
    match network {
        "" | "tcp" => {}
        "ws" => {
            let opts = mapping(node, "ws-opts")?;
            ensure!(
                !flag(opts, "v2ray-http-upgrade", false)?,
                "unsupported WebSocket upgrade mode"
            );
            let cfg = vless::websocket(opts, sni)?;
            chain.push(Box::new(
                WsLayer::new(cfg).map_err(|_| anyhow!("invalid WS settings"))?,
            ));
        }
        "grpc" => chain.push(Box::new(GrpcLayer::new(grpc(node, sni)?))),
        "h2" => chain.push(Box::new(H2Layer::new(h2(node, sni)?))),
        _ => bail!("unsupported stream transport"),
    }
    Ok(())
}

pub(super) fn build(
    kind: &str,
    node: &Value,
    e: Endpoint<'_>,
    global: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>> {
    ensure!(
        !flag(mapping(node, "smux")?, "enabled", false)?,
        "unsupported multiplexing settings"
    );
    if matches!(kind, "http" | "https") {
        return http(node, e, kind == "https");
    }
    let trojan = kind == "trojan";
    let tls = flag(node, "tls", trojan)?;
    ensure!(!trojan || tls, "Trojan requires TLS");
    let udp = flag(node, "udp", false)?;
    let network = string(node, "network")?.unwrap_or("tcp");
    let mut chain = TransportChain::empty();
    if let Some(cfg) = tls_config(node, &e, network, global, tls)? {
        chain.push(Box::new(
            TlsLayer::new(&cfg).map_err(|_| anyhow!("invalid TLS settings"))?,
        ));
    }
    add_transport(&mut chain, node, network, e.sni)?;
    if trojan {
        // Only WebSocket early-data needs a post-header flush.
        let mode = if network == "ws" {
            TrojanTransportMode::WebSocket
        } else {
            TrojanTransportMode::Tcp
        };
        return Ok(Arc::new(TrojanAdapter::with_transport_chain(
            e.name,
            e.server,
            e.port,
            required(node, "password")?,
            udp,
            chain,
            mode,
            e.dialer,
        )));
    }
    for key in ["alterId", "alter-id", "alterid"] {
        if !node[key].is_null() {
            ensure!(
                integer(&node[key])? == 0,
                "legacy VMess alterId is unsupported"
            );
        }
    }
    ensure!(
        !flag(node, "global-padding", false)? && !flag(node, "authenticated-length", false)?,
        "unsupported VMess framing"
    );
    let security = match string(node, "cipher")?.unwrap_or("auto") {
        "auto" => auto_security(),
        "aes-128-gcm" => Security::Aes128Gcm,
        "chacha20-poly1305" => Security::ChaCha20Poly1305,
        "none" if tls => Security::None,
        _ => bail!("unsupported VMess security"),
    };
    Ok(Arc::new(VmessAdapter::new(
        e.name,
        e.server,
        e.port,
        vless::uuid(node)?,
        security,
        udp,
        chain,
        e.dialer,
    )))
}
