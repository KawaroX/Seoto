mod download;
use super::{Dialer, EchDns, Endpoint, ech::H3Key, flag, integer, mapping, required, string};
use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use meow_common::{
    AdapterType, MeowError, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn,
};
use meow_proxy::{
    TransportChain, VlessAdapter, VlessEncryptionClient, VlessFlow, parse_client_encryption,
    vless_adapter::VlessTransport,
    xhttp_h3::{XhttpH3Config, XhttpH3Layer},
};
use meow_transport::{
    grpc::{GrpcConfig, GrpcLayer},
    h2::{H2Config, H2Layer},
    tls::{EchOpts, RealityConfig, TlsConfig, TlsLayer, ensure_ech_config_list_usable},
    ws::{WsConfig, WsLayer},
    xhttp::{ReuseSettings, XhttpConfig, XhttpLayer, validate_config},
};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

pub(super) fn decode(value: &str) -> Result<Vec<u8>> {
    [URL_SAFE_NO_PAD, URL_SAFE, STANDARD, STANDARD_NO_PAD]
        .iter()
        .find_map(|codec| codec.decode(value).ok())
        .ok_or_else(|| anyhow!("invalid base64 in transport configuration"))
}

fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    ensure!(
        value.is_ascii() && value.len().is_multiple_of(2) && value.len() <= N * 2,
        "invalid hex field length"
    );
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().take(value.len() / 2).enumerate() {
        let pair = &value[i * 2..i * 2 + 2];
        ensure!(
            pair.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid hex digit"
        );
        *byte = u8::from_str_radix(pair, 16)?;
    }
    Ok(bytes)
}

fn reality(opts: &Value) -> Result<RealityConfig> {
    let public_key = decode(required(opts, "public-key")?)?
        .try_into()
        .map_err(|_| anyhow!("invalid REALITY public key length"))?;
    let id = match &opts["short-id"] {
        Value::Null => String::new(),
        Value::String(id) => id.clone(),
        n if n.is_u64() => n.to_string(),
        _ => bail!("invalid REALITY short-id"),
    };
    let mldsa65_verify = string(opts, "mldsa65-verify")?
        .filter(|s| !s.is_empty())
        .map(|s| {
            decode(s)?
                .into_boxed_slice()
                .try_into()
                .map_err(|_| anyhow!("invalid REALITY verification key length"))
        })
        .transpose()?;
    Ok(RealityConfig {
        public_key,
        short_id: hex(&id)?,
        support_x25519_mlkem768: flag(opts, "support-x25519mlkem768", true)?,
        protocol_clock: Some(meow_common::protocol_now),
        mldsa65_verify,
    })
}

pub(super) fn strings(value: &Value) -> Result<Vec<String>> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(String::from)
                    .ok_or_else(|| anyhow!("expected a list of strings"))
            })
            .collect(),
        _ => bail!("expected a string or list of strings"),
    }
}

pub(super) fn headers(opts: &Value) -> Result<Vec<(String, String)>> {
    let fields = mapping(opts, "headers")?;
    let Some(map) = fields.as_object() else {
        return Ok(Vec::new());
    };
    map.iter()
        .map(|(key, val)| {
            Ok((
                key.clone(),
                val.as_str()
                    .ok_or_else(|| anyhow!("non-string header"))?
                    .to_owned(),
            ))
        })
        .collect()
}

pub(super) fn websocket(opts: &Value, sni: &str) -> Result<WsConfig> {
    let mut extra_headers = headers(opts)?;
    let mut host = string(opts, "host")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    for (k, v) in &extra_headers {
        if k.eq_ignore_ascii_case("host") {
            ensure!(host.is_none(), "duplicate WS Host header");
            host = Some(v.clone());
        }
    }
    extra_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("host"));
    let path = string(opts, "path")?.unwrap_or("/").to_owned();
    let early = opts
        .get("max-early-data")
        .map(integer)
        .transpose()?
        .unwrap_or(0);
    ensure!(
        early <= meow_transport::ws::MAX_WS_EARLY_DATA as u64,
        "invalid WS early-data size"
    );
    Ok(WsConfig {
        path,
        host_header: Some(host.unwrap_or_else(|| sni.to_owned())),
        extra_headers,
        max_early_data: early as usize,
        early_data_header_name: string(opts, "early-data-header-name")?.map(String::from),
    })
}

fn range(v: &Value) -> Result<(usize, usize)> {
    let (a, b) = if let Some((a, b)) = v.as_str().and_then(|s| s.split_once('-')) {
        (a.parse::<u64>()?, b.parse::<u64>()?)
    } else if let Some(pair) = v.as_array().filter(|pair| pair.len() == 2) {
        (integer(&pair[0])?, integer(&pair[1])?)
    } else if v.is_object() {
        (integer(&v["from"])?, integer(&v["to"])?)
    } else {
        let n = integer(v)?;
        (n, n)
    };
    Ok((a.try_into()?, b.try_into()?))
}

fn reuse_range(value: &Value) -> Result<(u32, u32)> {
    let (low, high) = if let Some(s) = value.as_str() {
        let s = s.trim();
        if s.is_empty() {
            return Ok((0, 0));
        }
        if let Some((a, b)) = s.split_once('-') {
            (a.trim().parse()?, b.trim().parse()?)
        } else {
            let v = s.parse()?;
            (v, v)
        }
    } else {
        let v = u32::try_from(integer(value)?)?;
        (v, v)
    };
    ensure!(low <= high, "inverted XHTTP reuse range");
    Ok((low, high))
}

fn reuse_settings(value: &Value) -> Result<(ReuseSettings, Option<Duration>)> {
    let mut settings = ReuseSettings::default();
    let mut keepalive = None;
    let fields = value
        .as_object()
        .ok_or_else(|| anyhow!("invalid reuse-settings"))?;
    let mut seen = 0u8;
    for (field, n) in fields {
        if n.is_null() {
            continue;
        }
        let (bit, destination) = match field.as_str() {
            "max-connections" | "maxConnections" => (1, &mut settings.max_connections),
            "max-concurrency" | "maxConcurrency" => (2, &mut settings.max_concurrency),
            "c-max-reuse-times" | "cMaxReuseTimes" => (4, &mut settings.max_reuse_times),
            "h-max-request-times" | "hMaxRequestTimes" => (8, &mut settings.max_request_times),
            "h-max-reusable-secs" | "hMaxReusableSecs" => (16, &mut settings.max_reusable_secs),
            "h-keep-alive-period" | "hKeepAlivePeriod" => {
                // mihomo accepts a signed value in seconds. Zero picks the
                // transport default, a negative value suppresses periodic PING.
                let seconds = n
                    .as_i64()
                    .or_else(|| n.as_str()?.trim().parse().ok())
                    .context("invalid XHTTP keepalive period")?;
                ensure!(
                    seconds <= i64::from(u32::MAX),
                    "XHTTP keepalive period too large"
                );
                let interval = match seconds {
                    0 => None,
                    ..0 => Some(Duration::ZERO),
                    n => Some(Duration::from_secs(n as u64)),
                };
                ensure!(
                    keepalive.is_none_or(|old| old == interval),
                    "conflicting XHTTP keepalive values"
                );
                keepalive = Some(interval);
                continue;
            }
            _ => bail!("unsupported XHTTP reuse setting"),
        };
        let range = reuse_range(n)?;
        ensure!(
            seen & bit == 0 || *destination == range,
            "conflicting XHTTP reuse values"
        );
        *destination = range;
        seen |= bit;
    }
    Ok((settings, keepalive.flatten()))
}

fn xhttp(opts: &Value, sni: &str, tls: bool, reality: bool, h3: bool, http1: bool) -> Result<Path> {
    let mut hosts = strings(&opts["host"])?;
    if hosts.is_empty() || hosts == [""] {
        hosts = vec![sni.to_owned()];
    }
    let mode = match string(opts, "mode")?.unwrap_or("auto") {
        "" | "auto" if reality && !download::fields(opts)?.is_null() => "stream-up",
        "" | "auto" if reality => "stream-one",
        "" | "auto" => "packet-up",
        mode => mode,
    };
    let mut config = XhttpConfig {
        hosts,
        mode: mode.to_owned(),
        scheme: if tls { "https" } else { "http" }.into(),
        path: string(opts, "path")?.unwrap_or("/").to_owned(),
        extra_headers: headers(opts)?,
        ..Default::default()
    };
    let mut reuse = None;
    let mut keepalive = None;
    if let Some(fields) = opts.as_object() {
        for (key, value) in fields {
            if value.is_null() {
                continue;
            }
            match key.as_str() {
                "host" | "path" | "mode" | "headers" | "download-settings" | "downloadSettings" => {
                    ()
                }
                "no-grpc-header" | "noGRPCHeader" => {
                    config.no_grpc_header = flag(opts, key, false)?
                }
                "x-padding-bytes" | "xPaddingBytes" => {
                    let padding = range(value)?;
                    if padding.1 != 0 {
                        config.x_padding_bytes = Some(padding);
                    }
                }
                "sc-max-each-post-bytes" | "scMaxEachPostBytes" => {
                    config.sc_max_each_post_bytes = range(value)?
                }
                "sc-min-posts-interval-ms" | "scMinPostsIntervalMs" => {
                    config.sc_min_posts_interval_ms = range(value)?
                }
                "reuse-settings" | "reuseSettings" | "xmux" => {
                    ensure!(reuse.is_none(), "duplicate XHTTP reuse settings");
                    let (limits, period) = reuse_settings(value)?;
                    reuse = Some(Box::new(limits));
                    keepalive = period;
                }
                _ => bail!("unsupported XHTTP option"),
            }
        }
    }
    validate_config(&config).map_err(|_| anyhow!("invalid XHTTP settings"))?;
    Ok(if h3 {
        Path::H3 {
            config,
            reuse,
            keepalive,
        }
    } else {
        Path::XhttpTcp(config, reuse, keepalive, http1)
    })
}

enum Path {
    Tcp,
    Ws(WsConfig),
    H2(H2Config),
    Grpc(GrpcConfig),
    XhttpTcp(
        XhttpConfig,
        Option<Box<ReuseSettings>>,
        Option<Duration>,
        bool,
    ),
    H3 {
        config: XhttpConfig,
        reuse: Option<Box<ReuseSettings>>,
        keepalive: Option<Duration>,
    },
}

struct Spec {
    name: String,
    server: String,
    port: u16,
    uuid: [u8; 16],
    udp: bool,
    flow: Option<VlessFlow>,
    encryption: Option<Arc<VlessEncryptionClient>>,
    dialer: Dialer,
    tls: Option<TlsConfig>,
    path: Path,
    download: Option<Arc<download::Settings>>,
}

impl Spec {
    fn instantiate(&self, ech: Option<Arc<[u8]>>) -> Result<VlessAdapter> {
        let download = self
            .download
            .as_ref()
            .map(|settings| settings.make(&self.dialer, ech.clone()))
            .transpose()?;
        let transport = match &self.path {
            Path::H3 {
                config,
                reuse,
                keepalive,
            } => {
                let tls = self
                    .tls
                    .as_ref()
                    .ok_or_else(|| anyhow!("H3 requires TLS"))?;
                let settings = XhttpH3Config {
                    xhttp: config.clone(),
                    host: self.server.clone(),
                    port: self.port,
                    server_name: tls.sni.clone().unwrap_or_else(|| self.server.clone()),
                    skip_cert_verify: tls.skip_cert_verify,
                    additional_roots: Vec::new(),
                    dialer: self.dialer.is_proxy().then(|| Arc::clone(&self.dialer)),
                };
                let h3 = if tls.ech_required {
                    XhttpH3Layer::new_with_shared_ech(settings, ech)
                } else {
                    XhttpH3Layer::new(settings)
                }
                .map_err(|_| anyhow!("invalid H3 TLS configuration"))?;
                let mut layer = if *keepalive == Some(Duration::ZERO) {
                    h3.without_keepalive()
                } else {
                    h3.with_reuse_settings(false, *keepalive)
                };
                if let Some(client) = self.encryption.clone() {
                    layer = layer.on_recovery(move || client.forget_ticket());
                }
                if let Some(config) = reuse {
                    layer = layer
                        .with_pool(**config)
                        .map_err(|_| anyhow!("invalid H3 reuse config"))?;
                }
                if let Some(dl) = download {
                    layer = layer.with_download(dl);
                }
                VlessTransport::XhttpH3(Box::new(layer))
            }
            other => {
                let mut chain = TransportChain::empty();
                if let Some(mut tls) = self.tls.clone() {
                    tls.ech = ech.clone().map(|list| EchOpts::Config(list.to_vec()));
                    chain.push(Box::new(
                        TlsLayer::new(&tls).map_err(|_| anyhow!("invalid TLS configuration"))?,
                    ));
                }
                match other {
                    Path::Tcp => (),
                    Path::Ws(ws) => chain.push(Box::new(
                        WsLayer::new(ws.clone())
                            .map_err(|_| anyhow!("invalid WebSocket settings"))?,
                    )),
                    Path::H2(cfg) => chain.push(Box::new(H2Layer::new(cfg.clone()))),
                    Path::Grpc(cfg) => chain.push(Box::new(GrpcLayer::new(cfg.clone()))),
                    Path::XhttpTcp(cfg, reuse, period, http1) => {
                        let mut layer = XhttpLayer::new(cfg.clone()).with_keepalive(*period);
                        if let Some(config) = reuse {
                            layer = layer
                                .with_reuse(**config)
                                .map_err(|_| anyhow!("invalid H2 reuse config"))?;
                        }
                        if *http1 {
                            let mut tls = self.tls.clone();
                            if let Some(t) = &mut tls {
                                t.ech = ech.map(|list| EchOpts::Config(list.to_vec()));
                            }
                            layer = layer.with_http1(download::connector(
                                self.server.clone(),
                                self.port,
                                self.dialer.clone(),
                                tls,
                            )?);
                        }
                        if let Some(dl) = download {
                            layer = layer.with_download(dl);
                        }
                        chain.push(Box::new(layer));
                    }
                    Path::H3 { .. } => unreachable!(),
                }
                VlessTransport::Tcp(chain)
            }
        };
        let mut proxy = VlessAdapter::new(
            &self.name,
            &self.server,
            self.port,
            self.uuid,
            self.flow,
            self.udp,
            transport,
            Arc::clone(&self.dialer),
        );
        proxy.set_encryption(self.encryption.clone());
        Ok(proxy)
    }
}

pub(super) fn uuid(node: &Value) -> Result<[u8; 16]> {
    let raw = required(node, "uuid")?.replace('-', "");
    ensure!(raw.len() == 32, "invalid UUID length");
    hex(&raw)
}

pub(super) fn build(
    node: &Value,
    e: Endpoint<'_>,
    global_fp: Option<&str>,
    dns: &Arc<EchDns>,
) -> Result<Arc<dyn ProxyAdapter>> {
    let uuid = uuid(node)?;
    let network = string(node, "network")?.unwrap_or("tcp");
    let tls = flag(node, "tls", false)?;
    let reality = mapping(node, "reality-opts")?;
    let ech = mapping(node, "ech-opts")?;
    let required_ech = flag(ech, "enable", false)?;
    ensure!(
        !required_ech || (tls && reality.is_null()),
        "ECH requires TLS without REALITY"
    );
    let encryption = parse_client_encryption(string(node, "encryption")?.unwrap_or("none"))
        .map_err(|_| anyhow!("invalid VLESS encryption"))?
        .map(Arc::new);
    let flow = match string(node, "flow")?.unwrap_or("") {
        "" => None,
        "xtls-rprx-vision" if tls && (network == "tcp" || encryption.is_some()) => {
            Some(VlessFlow::XtlsRprxVision)
        }
        _ => bail!("unsupported VLESS flow or incompatible transport"),
    };
    let alpn = strings(&node["alpn"])?;
    let h3 = network == "xhttp" && alpn == ["h3"];
    let http1 = network == "xhttp" && (alpn == ["http/1.1"] || (!tls && alpn.is_empty()));
    ensure!(
        reality.is_null() || (tls && !h3),
        "REALITY requires TLS over TCP"
    );
    ensure!(!h3 || tls, "H3 requires TLS");
    let path = match network {
        "tcp" => Path::Tcp,
        "ws" => Path::Ws(websocket(mapping(node, "ws-opts")?, e.sni)?),
        "grpc" => Path::Grpc(super::stream::grpc(node, e.sni)?),
        "h2" => Path::H2(super::stream::h2(node, e.sni)?),
        "xhttp" => {
            ensure!(
                h3 || http1
                    || alpn.is_empty()
                    || (alpn.iter().any(|s| s == "h2")
                        && alpn.iter().all(|s| s == "h2" || s == "http/1.1")),
                "unsupported XHTTP ALPN combination"
            );
            xhttp(
                mapping(node, "xhttp-opts")?,
                e.sni,
                tls,
                !reality.is_null(),
                h3,
                http1,
            )?
        }
        _ => bail!("unsupported VLESS network"),
    };
    let tls = if tls {
        let mut config = TlsConfig::new(e.sni);
        config.skip_cert_verify = e.skip_verify;
        config.ech_required = required_ech;
        config.alpn = match network {
            "ws" => vec!["http/1.1".into()],
            "xhttp" if http1 => vec!["http/1.1".into()],
            "xhttp" | "grpc" | "h2" if !h3 => vec!["h2".into()],
            _ => alpn,
        };
        if !h3 {
            config.fingerprint = string(node, "client-fingerprint")?
                .filter(|s| !s.is_empty())
                .or(global_fp)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(str::to_ascii_lowercase);
        }
        if !reality.is_null() {
            ensure!(
                config.fingerprint.is_some(),
                "REALITY requires a client fingerprint"
            );
            config.reality = Some(self::reality(reality)?);
        }
        Some(config)
    } else {
        None
    };
    let download = download::Settings::parse(node, &e, &path, tls.as_ref(), dns)?;
    // Recovery belongs to the physical proxy hop, never a named front,
    // a user-selected DIRECT target or an internal health check.
    let dialer = if !h3 && !e.dialer.is_proxy() {
        super::recover::TcpRecovery::dialer(encryption.clone())
    } else {
        e.dialer
    };
    let spec = Spec {
        name: e.name.into(),
        server: e.server.into(),
        port: e.port,
        udp: flag(node, "udp", false)?,
        uuid,
        flow,
        encryption,
        dialer,
        tls,
        path,
        download,
    };
    if required_ech {
        if let Some(raw) = string(ech, "config")? {
            let list = decode(raw)?;
            ensure_ech_config_list_usable(&list)
                .map_err(|_| anyhow!("invalid inline ECH configuration"))?;
            return Ok(Arc::new(spec.instantiate(Some(Arc::from(list)))?));
        }
        let name = string(ech, "query-server-name")?
            .filter(|s| !s.is_empty())
            .unwrap_or(e.sni);
        let query = dns.query(name)?;
        // Validate the transport now, even for offline profile checks. This
        // deliberately unusable placeholder is never retained or dialled.
        spec.instantiate(None)?;
        return Ok(Arc::new(Dynamic {
            overlap_peer: dns.can_overlap_peer(
                &spec.server,
                matches!(spec.path, Path::H3 { .. }) && !spec.dialer.is_proxy(),
            ),
            spec,
            addr: format!("{}:{}", e.server, e.port),
            dns: Arc::clone(dns),
            query,
            health: ProxyHealth::new(),
            adapter: Mutex::new(None),
        }));
    }
    Ok(Arc::new(spec.instantiate(None)?))
}

struct Dynamic {
    spec: Spec,
    addr: String,
    health: ProxyHealth,
    overlap_peer: bool,
    query: Arc<super::ech::Query>,
    dns: Arc<EchDns>,
    adapter: Mutex<Option<(Arc<[u8]>, Arc<VlessAdapter>)>>,
}

impl Dynamic {
    fn cold_named_peer(&self) -> bool {
        self.overlap_peer
            && self
                .adapter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none()
    }

    fn shared_h3_key(&self, m: &Metadata) -> Option<H3Key> {
        if matches!(self.spec.path, Path::H3 { .. })
            && !m.is_internal()
            && !self.spec.dialer.is_proxy()
        {
            self.query.h3_key()
        } else {
            None
        }
    }

    // Another node sharing the query may have rotated its answer since the
    // last use of this adapter. Never revive a layer for an older key.
    fn session_adapter(&self, list: &Arc<[u8]>) -> Option<Arc<VlessAdapter>> {
        self.adapter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(prev, _)| Arc::ptr_eq(prev, list) || prev == list)
            .map(|(_, adapter)| adapter.clone())
    }

    async fn dial_stream(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        let verbose = crate::VERBOSE.load(std::sync::atomic::Ordering::Relaxed);
        let start = verbose.then(std::time::Instant::now);
        let result = match self.shared_h3_key(m) {
            Some(H3Key::Current(list)) => self.adapter_for(list),
            Some(H3Key::SessionOnly(list)) => {
                if let Some(adapter) = self.session_adapter(&list)
                    && let Some(stream) = Box::pin(adapter.try_reuse_h3(m)).await?
                {
                    if let Some(start) = start {
                        eprintln!("seoto-stage ech_ms 0");
                        eprintln!("seoto-stage transport_ms {}", start.elapsed().as_millis());
                    }
                    return Ok(stream);
                }
                self.current().await
            }
            None => self.current().await,
        };
        if let Some(start) = start {
            eprintln!("seoto-stage ech_ms {}", start.elapsed().as_millis());
        }
        let adapter = result?;
        let start = verbose.then(std::time::Instant::now);
        let result = adapter.dial_tcp(m).await;
        if let Some(start) = start {
            eprintln!("seoto-stage transport_ms {}", start.elapsed().as_millis());
        }
        result
    }

    async fn dial_packet(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        if self.spec.udp && self.spec.flow.is_none() && m.network == Network::Udp {
            match self.shared_h3_key(m) {
                Some(H3Key::Current(list)) => return self.adapter_for(list)?.dial_udp(m).await,
                Some(H3Key::SessionOnly(list)) => {
                    if let Some(adapter) = self.session_adapter(&list)
                        && let Some(conn) = Box::pin(adapter.try_reuse_h3_udp(m)).await?
                    {
                        // The open may have waited for credit or encryption.
                        // A reset or key rotation during that wait must not
                        // expose this association or repeat its request.
                        if !matches!(self.shared_h3_key(m),
                            Some(H3Key::Current(key) | H3Key::SessionOnly(key)) if key == list)
                            || !self
                                .session_adapter(&list)
                                .is_some_and(|live| Arc::ptr_eq(&live, &adapter))
                        {
                            return Err(MeowError::Proxy(
                                "H3 session changed during UDP setup".into(),
                            ));
                        }
                        return Ok(conn);
                    }
                }
                None => {}
            }
        }
        self.current().await?.dial_udp(m).await
    }

    async fn current(&self) -> meow_common::Result<Arc<VlessAdapter>> {
        let list = self.query.resolve(&self.dns).await?;
        self.adapter_for(list)
    }

    fn adapter_for(&self, list: Arc<[u8]>) -> meow_common::Result<Arc<VlessAdapter>> {
        let mut cached = self
            .adapter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((prev, adapter)) = &*cached {
            if Arc::ptr_eq(prev, &list) || prev == &list {
                return Ok(Arc::clone(adapter));
            }
        }
        // Key rotation replaces only the transport. Existing streams keep
        // their handles, and the VLESS ticket cache survives DNS refreshes.
        let adapter = Arc::new(
            self.spec
                .instantiate(Some(Arc::clone(&list)))
                .map_err(|_| MeowError::Proxy("cannot install ECH configuration".into()))?,
        );
        *cached = Some((list, Arc::clone(&adapter)));
        Ok(adapter)
    }
}

#[async_trait]
impl ProxyAdapter for Dynamic {
    fn prepare_ech(&self) -> Option<futures::future::BoxFuture<'static, ()>> {
        if !matches!(self.spec.path, Path::H3 { .. }) {
            return None;
        }
        self.query.prepare(&self.dns)
    }
    fn name(&self) -> &str {
        &self.spec.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Vless
    }
    fn support_udp(&self) -> bool {
        self.spec.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn has_configured_dialer(&self) -> bool {
        self.spec.dialer.is_proxy()
    }
    fn dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        self.spec.dialer.front_proxy()
    }
    fn dialer_hop_network(&self, _: Network) -> Network {
        if matches!(self.spec.path, Path::H3 { .. }) {
            Network::Udp
        } else {
            Network::Tcp
        }
    }
    fn dialer_hop(&self, m: &Metadata) -> Option<Arc<dyn Proxy>> {
        self.spec.dialer.front_hop(
            &self.spec.server,
            self.spec.port,
            self.dialer_hop_network(m.network),
        )
    }
    async fn dial_tcp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        let dial = self.dial_stream(m);
        if self.cold_named_peer() {
            return Box::pin(self.query.overlap_peer(&self.dns, &self.spec.server, dial)).await;
        }
        dial.await
    }
    async fn dial_udp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        let dial = self.dial_packet(m);
        if self.cold_named_peer() {
            return Box::pin(self.query.overlap_peer(&self.dns, &self.spec.server, dial)).await;
        }
        dial.await
    }
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        m: &Metadata,
    ) -> meow_common::Result<Box<dyn ProxyConn>> {
        self.current().await?.connect_over(stream, m).await
    }
    fn reset_sessions(&self) {
        if let Some((_, adapter)) = self
            .adapter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            adapter.reset_sessions();
        }
    }
}

#[cfg(test)]
mod reuse_tests {
    use super::*;
    use meow_transport::xhttp::reuse::ReusePool;
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn h3_session_identity_rejects_key_rotation_and_reset() {
        use meow_dns::{DnsClient, Resolver};
        use meow_proxy::dialer::DirectDialer;

        // Only the config ID varies. No DNS lookup or handshake is needed
        // to check the cache shared by TCP and ordinary UDP associations.
        fn key(id: u8) -> Arc<[u8]> {
            let mut body = vec![id, 0, 32, 0, 32];
            body.extend_from_slice(&[0x11; 32]);
            body.extend_from_slice(&[0, 4, 0, 1, 0, 1, 32, 14]);
            body.extend_from_slice(b"public.example");
            body.extend_from_slice(&[0, 0]);
            let mut encoded = vec![0, body.len() as u8 + 4, 0xfe, 0x0d, 0, body.len() as u8];
            encoded.extend(body);
            encoded.into()
        }

        let client = Arc::new(DnsClient::udp("127.0.0.1:9".parse().unwrap()));
        let dns = EchDns::new(Arc::new(Resolver::from_clients(vec![client], false)), &[]).unwrap();
        let mut tls = TlsConfig::new("gateway.test");
        tls.ech_required = true;
        let node = Dynamic {
            query: dns.query("key.test").unwrap(),
            dns,
            spec: Spec {
                name: "test".into(),
                server: "127.0.0.1".into(),
                port: 443,
                uuid: [0; 16],
                udp: true,
                flow: None,
                encryption: None,
                dialer: Arc::new(DirectDialer),
                tls: Some(tls),
                download: None,
                path: Path::H3 {
                    config: XhttpConfig::default(),
                    reuse: None,
                    keepalive: None,
                },
            },
            addr: "127.0.0.1:443".into(),
            health: ProxyHealth::new(),
            overlap_peer: false,
            adapter: Mutex::new(None),
        };
        let first = node.adapter_for(key(1)).unwrap();
        assert!(Arc::ptr_eq(&first, &node.session_adapter(&key(1)).unwrap()));
        assert!(node.session_adapter(&key(2)).is_none());
        let second = node.adapter_for(key(2)).unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(node.session_adapter(&key(1)).is_none());
        assert!(Arc::ptr_eq(
            &second,
            &node.session_adapter(&key(2)).unwrap()
        ));
        node.reset_sessions();
        assert!(node.session_adapter(&key(2)).is_none());
        assert!(!Arc::ptr_eq(&second, &node.adapter_for(key(2)).unwrap()));
    }

    #[test]
    fn reuse_ranges_and_aliases_validate_before_connecting() {
        let (settings, keepalive) = reuse_settings(&json!({
            "maxConnections":" 2 - 4 ", "max-connections":"2-4",
            "maxConcurrency":3, "c-max-reuse-times":"6-7",
            "hMaxRequestTimes":8,"h-max-reusable-secs":"10", "hKeepAlivePeriod":9
        }))
        .unwrap();
        assert_eq!(settings.max_connections, (2, 4));
        assert_eq!(settings.max_concurrency, (3, 3));
        assert_eq!(settings.max_reuse_times, (6, 7));
        assert_eq!(settings.max_request_times, (8, 8));
        assert_eq!(settings.max_reusable_secs, (10, 10));
        assert_eq!(keepalive, Some(Duration::from_secs(9)));
        for bad in [
            json!({"max-connections":"3-2"}),
            json!({"maxConnections":"1","max-connections":"2"}),
            json!({"max-concurrency":-1}),
            json!({"c-max-reuse-times":"2-"}),
            json!({"h-max-request-times":4294967296u64}),
            json!({"h-keep-alive-period":0,"hKeepAlivePeriod":5}),
            json!({"h-keep-alive-period":"-1","hKeepAlivePeriod":0}),
            json!({"h-keep-alive-period":u64::MAX}),
            json!({"h-keep-alive-period":1.5}),
            json!({"unsupported":true}),
        ] {
            assert!(reuse_settings(&bad).is_err());
        }
    }

    #[test]
    fn keepalive_distinguishes_default_from_disabled() {
        for (value, period) in [
            (json!(0), None),
            (json!("-1"), Some(Duration::ZERO)),
            (json!(-10), Some(Duration::ZERO)),
            (json!("30"), Some(Duration::from_secs(30))),
        ] {
            assert_eq!(
                reuse_settings(&json!({"h-keep-alive-period":value}))
                    .unwrap()
                    .1,
                period
            );
        }
    }

    #[test]
    fn unconfigured_pool_has_no_extra_slots_and_invalid_ranges_never_panic() {
        assert!(
            ReusePool::<()>::new(ReuseSettings::default())
                .unwrap()
                .is_none()
        );
        let inverted = ReuseSettings {
            max_concurrency: (2, 1),
            ..Default::default()
        };
        assert!(ReusePool::<()>::new(inverted).is_err());
        let limits = ReuseSettings {
            max_connections: (u32::MAX, u32::MAX),
            ..Default::default()
        };
        let lazy = ReusePool::<()>::new(limits).unwrap().unwrap();
        assert!(lazy.existing().is_none());
        drop(lazy.reserve());
        assert!(lazy.existing().is_none());
    }

    #[tokio::test]
    async fn reuse_lease_survives_half_close_and_cancelled_open_refunds_capacity() {
        let limits = ReuseSettings {
            max_concurrency: (1, 1),
            max_reuse_times: (1, 1),
            ..Default::default()
        };
        let pool = ReusePool::<()>::new(limits).unwrap().unwrap();
        let (a, _peer) = tokio::io::duplex(64);
        let mut first = pool.reserve().attach(Box::new(a));
        first.shutdown().await.unwrap();
        assert!(pool.existing().is_none());
        drop(first);
        let cancelled = pool.existing().expect("slot available after close");
        drop(cancelled);
        let (b, _other_peer) = tokio::io::duplex(64);
        let last = pool
            .existing()
            .expect("cancellation should not spend a reuse")
            .attach(Box::new(b));
        drop(last);
        assert!(pool.existing().is_none(), "reuse limit ignored");
    }

    #[tokio::test]
    async fn session_ttl_retires_only_after_the_remaining_stream_finishes() {
        use tokio::io::AsyncReadExt;
        let pool = ReusePool::<()>::new(ReuseSettings {
            max_reusable_secs: (1, 1),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        let (client, mut peer) = tokio::io::duplex(8);
        let mut live = pool.reserve().attach(Box::new(client));
        assert!(pool.existing().is_some());
        tokio::time::sleep(Duration::from_millis(1010)).await;
        assert!(pool.existing().is_none());
        live.write_all(b"old").await.unwrap();
        let mut buf = [0; 3];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"old");
        drop(live);
        assert!(pool.existing().is_none());
    }
}
