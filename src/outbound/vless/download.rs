//! Resolve download settings separately. Each half has its own TLS policy,
//! connection pool and reset generation. They share the selected dialer.
use super::*;
use crate::outbound::ech::Query;
use meow_transport::{
    Transport, TransportError,
    xhttp::{Download, Reader, TcpDownload, XhttpConnector},
};

pub(super) fn connector(
    server: String,
    port: u16,
    dialer: Dialer,
    tls: Option<TlsConfig>,
) -> Result<XhttpConnector> {
    let tls = tls.as_ref().map(TlsLayer::new).transpose()?.map(Arc::new);
    let server = Arc::<str>::from(server);
    Ok(Arc::new(move |internal| {
        let (server, dialer, tls) = (server.clone(), dialer.clone(), tls.clone());
        Box::pin(async move {
            let raw = dialer.dial(&server, port, internal).await?;
            if let Some(tls) = tls {
                tls.connect(raw).await
            } else {
                Ok(raw)
            }
        })
    }))
}

pub(super) struct Settings {
    server: String,
    port: u16,
    config: XhttpConfig,
    tls: Option<TlsConfig>,
    http1: bool,
    h3: bool,
    reuse: Option<ReuseSettings>,
    period: Option<Duration>,
    query: Option<(Arc<Query>, Arc<EchDns>)>,
    inline: Option<Arc<[u8]>>,
}

pub(super) fn fields(opts: &Value) -> Result<&Value> {
    let a = mapping(opts, "download-settings")?;
    let b = mapping(opts, "downloadSettings")?;
    ensure!(
        a.is_null() || b.is_null(),
        "duplicate XHTTP download settings"
    );
    Ok(if a.is_null() { b } else { a })
}

impl Settings {
    pub(super) fn parse(
        node: &Value,
        endpoint: &Endpoint<'_>,
        path: &Path,
        up_tls: Option<&TlsConfig>,
        dns: &Arc<EchDns>,
    ) -> Result<Option<Arc<Self>>> {
        let (source, limits, period) = match path {
            Path::XhttpTcp(config, limits, period, _)
            | Path::H3 {
                config,
                reuse: limits,
                keepalive: period,
            } => (config, limits, period),
            _ => return Ok(None),
        };
        let opts = &node["xhttp-opts"];
        let ds = fields(opts)?;
        let Some(map) = ds.as_object() else {
            return Ok(None);
        };
        ensure!(
            !source.mode.eq_ignore_ascii_case("stream-one"),
            "stream-one cannot use download-settings"
        );
        for (k, v) in map {
            ensure!(
                v.is_null()
                    || matches!(
                        k.as_str(),
                        "server"
                            | "port"
                            | "tls"
                            | "host"
                            | "path"
                            | "headers"
                            | "servername"
                            | "sni"
                            | "alpn"
                            | "skip-cert-verify"
                            | "reality-opts"
                            | "client-fingerprint"
                            | "ech-opts"
                            | "reuse-settings"
                            | "reuseSettings"
                            | "xmux"
                    ),
                "unsupported XHTTP download setting"
            );
        }
        let server = string(ds, "server")?.unwrap_or(endpoint.server);
        ensure!(
            !server.is_empty() && server.len() <= 255 && !server.chars().any(char::is_whitespace),
            "invalid XHTTP download server"
        );
        let port = if ds["port"].is_null() {
            endpoint.port
        } else {
            u16::try_from(integer(&ds["port"])?)?
        };
        ensure!(port != 0, "invalid XHTTP download port");
        let sni = string(ds, "servername")?
            .or(string(ds, "sni")?)
            .or(string(node, "servername")?)
            .or(string(node, "sni")?)
            .filter(|s| !s.is_empty())
            .unwrap_or(server);
        let mut config = source.clone();
        if !ds["host"].is_null() {
            config.hosts = strings(&ds["host"])?;
        }
        if config.hosts.is_empty()
            || config.hosts == [""]
            || (ds["host"].is_null() && opts["host"].is_null())
        {
            config.hosts = vec![sni.to_owned()];
        }
        if let Some(path) = string(ds, "path")? {
            config.path = path.to_owned();
        }
        if !ds["headers"].is_null() {
            config.extra_headers = headers(ds)?;
        }
        let secure = flag(ds, "tls", up_tls.is_some())?;
        config.scheme = if secure { "https" } else { "http" }.into();
        validate_config(&config)?;
        let alpn = strings(if ds["alpn"].is_null() {
            &node["alpn"]
        } else {
            &ds["alpn"]
        })?;
        let h3 = alpn == ["h3"];
        let http1 = alpn == ["http/1.1"] || (!secure && alpn.is_empty());
        ensure!(
            h3 || alpn.iter().all(|s| matches!(s.as_str(), "h2" | "http/1.1")),
            "invalid XHTTP download ALPN"
        );
        let mut reuse = limits.as_deref().copied();
        let mut period = *period;
        let mut seen = false;
        for k in ["reuse-settings", "reuseSettings", "xmux"] {
            if !ds[k].is_null() {
                ensure!(!seen, "duplicate XHTTP download reuse settings");
                let (limits, keepalive) = reuse_settings(&ds[k])?;
                reuse = Some(limits);
                period = keepalive;
                seen = true;
            }
        }
        let ech = mapping(ds, "ech-opts")?;
        let reality_opts = mapping(ds, "reality-opts")?;
        let required = if ech.is_null() {
            up_tls.is_some_and(|t| t.ech_required)
        } else {
            flag(ech, "enable", false)?
        };
        let mut query = None;
        let mut inline = None;
        if required && !ech.is_null() {
            if let Some(raw) = string(ech, "config")? {
                let decoded = decode(raw)?;
                ensure_ech_config_list_usable(&decoded)?;
                inline = Some(Arc::from(decoded));
            } else {
                query = Some((
                    dns.query(
                        string(ech, "query-server-name")?
                            .filter(|v| !v.is_empty())
                            .unwrap_or(sni),
                    )?,
                    dns.clone(),
                ));
            }
        }
        let tls = if secure {
            let mut t = up_tls.cloned().unwrap_or_else(|| TlsConfig::new(sni));
            t.sni = Some(sni.to_owned());
            t.alpn = vec![
                if h3 {
                    "h3"
                } else if http1 {
                    "http/1.1"
                } else {
                    "h2"
                }
                .into(),
            ];
            t.skip_cert_verify = flag(ds, "skip-cert-verify", endpoint.skip_verify)?;
            t.ech_required = required;
            if let Some(fp) =
                string(ds, "client-fingerprint")?.or(string(node, "client-fingerprint")?)
            {
                t.fingerprint = (!h3 && !fp.is_empty() && !fp.eq_ignore_ascii_case("none"))
                    .then(|| fp.to_ascii_lowercase());
            }
            if !reality_opts.is_null() {
                t.reality = Some(reality(reality_opts)?);
            }
            ensure!(
                t.reality.is_none() || (!required && !h3 && t.fingerprint.is_some()),
                "invalid XHTTP download REALITY configuration"
            );
            Some(t)
        } else {
            ensure!(
                !h3 && !required
                    && reality_opts.is_null()
                    && up_tls.is_none_or(|t| t.reality.is_none()),
                "XHTTP download requires TLS"
            );
            None
        };
        Ok(Some(Arc::new(Self {
            server: server.into(),
            port,
            config,
            tls,
            http1,
            h3,
            reuse,
            period,
            query,
            inline,
        })))
    }

    pub(super) fn make(
        self: &Arc<Self>,
        dialer: &Dialer,
        ech: Option<Arc<[u8]>>,
    ) -> Result<Arc<dyn Download>> {
        if let Some((query, dns)) = &self.query {
            self.transport(dialer, None)?;
            return Ok(Arc::new(DynamicDownload {
                settings: self.clone(),
                query: query.clone(),
                dns: dns.clone(),
                dialer: dialer.clone(),
                cached: Mutex::new(None),
            }));
        }
        self.transport(dialer, self.inline.clone().or(ech))
    }

    fn transport(&self, dialer: &Dialer, ech: Option<Arc<[u8]>>) -> Result<Arc<dyn Download>> {
        if self.h3 {
            let tls = self.tls.as_ref().context("missing download TLS")?;
            let settings = XhttpH3Config {
                xhttp: self.config.clone(),
                host: self.server.clone(),
                port: self.port,
                server_name: tls.sni.clone().unwrap_or_else(|| self.server.clone()),
                skip_cert_verify: tls.skip_cert_verify,
                additional_roots: Vec::new(),
                dialer: dialer.is_proxy().then(|| dialer.clone()),
            };
            let layer = if tls.ech_required {
                XhttpH3Layer::new_with_shared_ech(settings, ech)?
            } else {
                XhttpH3Layer::new(settings)?
            };
            let mut layer = if self.period == Some(Duration::ZERO) {
                layer.without_keepalive()
            } else {
                layer.with_reuse_settings(false, self.period)
            };
            if let Some(settings) = self.reuse {
                layer = layer.with_pool(settings)?;
            }
            Ok(Arc::new(layer))
        } else {
            let mut tls = self.tls.clone();
            if let Some(t) = &mut tls {
                if t.ech_required {
                    t.ech = ech.map(|b| EchOpts::Config(b.to_vec()));
                }
            }
            let mut layer = XhttpLayer::new(self.config.clone()).with_keepalive(self.period);
            if let Some(settings) = self.reuse {
                layer = layer.with_reuse(settings)?;
            }
            Ok(Arc::new(TcpDownload {
                layer,
                http1: self.http1,
                share: !dialer.is_proxy(),
                connector: connector(self.server.clone(), self.port, dialer.clone(), tls)?,
            }))
        }
    }
}

struct DynamicDownload {
    settings: Arc<Settings>,
    query: Arc<Query>,
    dns: Arc<EchDns>,
    dialer: Dialer,
    cached: Mutex<Option<(Arc<[u8]>, Arc<dyn Download>)>>,
}
#[async_trait]
impl Download for DynamicDownload {
    async fn open(&self, id: &str, internal: bool) -> meow_transport::Result<Reader> {
        let ech = self
            .query
            .resolve(&self.dns)
            .await
            .map_err(|_| TransportError::Xhttp("download ECH unavailable".into()))?;
        let layer = {
            let mut cached = self
                .cached
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, layer)) = cached.as_ref().filter(|(list, _)| list == &ech) {
                layer.clone()
            } else {
                let layer = self
                    .settings
                    .transport(&self.dialer, Some(ech.clone()))
                    .map_err(|_| TransportError::Xhttp("download ECH transport invalid".into()))?;
                *cached = Some((ech, layer.clone()));
                layer
            }
        };
        layer.open(id, internal).await
    }
    fn reset(&self) {
        if let Some((_, layer)) = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            layer.reset();
        }
    }
}
