//! Keep the vendor replay protections intact without retaining a full replay
//! filter for every unused entry in a large subscription.
use super::{Dialer, Endpoint, flag, mapping, required, stream, string, vless};
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use meow_common::{
    AdapterType, MeowError, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn,
};
use meow_proxy::ShadowsocksAdapter;
use serde_json::Value;
use std::sync::{Arc, Mutex, OnceLock};

fn option(out: &mut String, key: &str, value: &str) -> Result<()> {
    ensure!(!value.chars().any(char::is_control), "invalid plugin value");
    if !out.is_empty() {
        out.push(';');
    }
    out.push_str(key);
    out.push('=');
    for c in value.chars() {
        if matches!(c, ';' | '=' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    Ok(())
}

// Only the three named in-process plugin implementations may be reached.
// Untrusted subscriptions never supply executable names or certificate paths.
fn plugin(node: &Value) -> Result<(Option<&'static str>, String)> {
    let name = match string(node, "plugin")?
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" => None,
        "obfs" | "simple-obfs" => Some("obfs"),
        "v2ray-plugin" => Some("v2ray-plugin"),
        _ => bail!("unsupported or external Shadowsocks plugin"),
    };
    let opts = mapping(node, "plugin-opts")?;
    let mut output = String::new();
    if let Some(fields) = opts.as_object() {
        for (k, v) in fields {
            match (name, k.as_str()) {
                (Some("obfs"), "mode" | "obfs" | "host" | "obfs-host") => {}
                (
                    Some("v2ray-plugin"),
                    "mode" | "tls" | "host" | "path" | "mux" | "skip-cert-verify" | "fingerprint"
                    | "name-cert-verify" | "v2ray-http-upgrade",
                ) => {}
                (Some("v2ray-plugin"), "headers") => {
                    let headers = vless::headers(opts)?;
                    ensure!(
                        headers.len() <= meow_transport::MAX_EXTRA_HEADERS,
                        "too many plugin headers"
                    );
                    for (key, value) in headers {
                        ensure!(
                            key.parse::<http::HeaderName>().is_ok(),
                            "invalid plugin header"
                        );
                        option(&mut output, "header", &format!("{key}:{value}"))?;
                    }
                    continue;
                }
                _ => bail!("unsupported Shadowsocks plugin option"),
            }
            match v {
                Value::String(s) => option(&mut output, k, s)?,
                Value::Number(_) | Value::Bool(_) => option(&mut output, k, &v.to_string())?,
                _ => bail!("invalid Shadowsocks plugin setting"),
            }
        }
    }
    Ok((name, output))
}

struct Pending {
    password: String,
    cipher: String,
    plugin: Option<&'static str>,
    options: String,
    fingerprint: Option<String>,
}

struct Lazy {
    name: String,
    server: String,
    addr: String,
    port: u16,
    udp: bool,
    dialer: Dialer,
    fingerprint: Option<String>,
    health: ProxyHealth,
    pending: Mutex<Option<Pending>>,
    live: OnceLock<Box<ShadowsocksAdapter>>,
}
impl Lazy {
    fn prepare(node: &Value, e: Endpoint<'_>, global: Option<&str>) -> Result<Self> {
        let (plugin, options) = plugin(node)?;
        ensure!(
            !flag(node, "tls", false)?,
            "Shadowsocks TLS must be configured on the plugin"
        );
        ensure!(
            !flag(node, "udp-over-tcp", false)? && !flag(mapping(node, "smux")?, "enabled", false)?,
            "unsupported Shadowsocks encapsulation"
        );
        let cipher = required(node, "cipher")?.to_ascii_lowercase();
        ensure!(
            matches!(
                cipher.as_str(),
                "aes-128-gcm"
                    | "aes-192-gcm"
                    | "aes-256-gcm"
                    | "chacha20-poly1305"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
            ),
            "unsupported Shadowsocks cipher"
        );
        let params = Pending {
            password: required(node, "password")?.to_owned(),
            cipher,
            plugin,
            options,
            fingerprint: stream::fingerprint(node, global)?,
        };
        let mut proxy = Self {
            name: e.name.to_owned(),
            server: e.server.to_owned(),
            addr: format!("{}:{}", e.server, e.port),
            port: e.port,
            udp: flag(node, "udp", false)? && plugin != Some("v2ray-plugin"),
            dialer: e.dialer,
            fingerprint: None,
            health: ProxyHealth::new(),
            pending: Mutex::new(None),
            live: OnceLock::new(),
        };
        // Eagerly reject invalid credentials, plugins and transport settings,
        // but release that unused context before validating the next node.
        proxy.fingerprint = proxy.make(&params)?.client_fingerprint().map(str::to_owned);
        proxy.pending = Mutex::new(Some(params));
        Ok(proxy)
    }
    fn make(&self, s: &Pending) -> Result<ShadowsocksAdapter> {
        ShadowsocksAdapter::new(
            &self.name,
            &self.server,
            self.port,
            &s.password,
            &s.cipher,
            self.udp,
            s.plugin,
            (!s.options.is_empty()).then_some(s.options.as_str()),
            s.fingerprint.as_deref(),
            self.dialer.clone(),
        )
        .map_err(|_| anyhow!("invalid Shadowsocks configuration"))
    }
    fn adapter(&self) -> meow_common::Result<&ShadowsocksAdapter> {
        if let Some(proxy) = self.live.get() {
            return Ok(proxy);
        }
        let failed = || MeowError::Proxy("Shadowsocks initialization failed".into());
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(spec) = pending.as_ref() {
            let proxy = self.make(spec).map_err(|_| failed())?;
            self.live.set(Box::new(proxy)).map_err(|_| failed())?;
            *pending = None;
        }
        self.live.get().map(Box::as_ref).ok_or_else(failed)
    }
}

#[async_trait]
impl ProxyAdapter for Lazy {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Shadowsocks
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn client_fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }
    fn has_configured_dialer(&self) -> bool {
        self.dialer.is_proxy()
    }
    fn dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        self.dialer.front_proxy()
    }
    fn dialer_hop_network(&self, flow: Network) -> Network {
        flow
    }
    fn dialer_hop(&self, m: &Metadata) -> Option<Arc<dyn Proxy>> {
        self.dialer.front_hop(&self.server, self.port, m.network)
    }
    fn support_udp(&self) -> bool {
        self.udp && (!self.dialer.is_proxy() || self.dialer.supports_udp())
    }
    fn reset_sessions(&self) {
        if let Some(proxy) = self.live.get() {
            proxy.reset_sessions()
        }
    }
    async fn dial_tcp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        self.adapter()?.dial_tcp(m).await
    }
    async fn dial_udp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        self.adapter()?.dial_udp(m).await
    }
    async fn connect_over(
        &self,
        s: Box<dyn ProxyConn>,
        m: &Metadata,
    ) -> meow_common::Result<Box<dyn ProxyConn>> {
        self.adapter()?.connect_over(s, m).await
    }
}

pub(super) fn build(
    node: &Value,
    e: Endpoint<'_>,
    global: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>> {
    Ok(Arc::new(Lazy::prepare(node, e, global)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn replay_state_is_created_once_per_used_node() {
        let e = Endpoint {
            name: "test",
            server: "192.0.2.1",
            port: 8388,
            sni: "test.example",
            skip_verify: false,
            dialer: Arc::new(meow_proxy::dialer::DirectDialer),
        };
        let proxy = Lazy::prepare(
            &json!({"password":"test","cipher":"aes-256-gcm","udp":true}),
            e,
            None,
        )
        .unwrap();
        assert!(proxy.support_udp());
        assert!(proxy.live.get().is_none());
        let first = proxy.adapter().unwrap();
        assert!(std::ptr::eq(first, proxy.adapter().unwrap()));
        assert!(proxy.pending.lock().unwrap().is_none());
    }

    #[test]
    fn plugin_options_remain_data_and_cannot_select_local_files() {
        let (_, escaped) =
            plugin(&json!({"plugin":"v2ray-plugin","plugin-opts":{"path":"/a;certificate=local"}}))
                .unwrap();
        assert_eq!(escaped, r"path=/a\;certificate\=local");
        assert!(plugin(&json!({"plugin":"external"})).is_err());
        assert!(
            plugin(&json!({"plugin":"v2ray-plugin","plugin-opts":{"private-key":"local"}}))
                .is_err()
        );
    }
}
