//! Construct the supported Clash outbounds directly from a single profile node.
//! All endpoints and credentials stay out of validation errors.
mod anytls;
mod ech;
mod recover;
mod shadowsocks;
mod ssh;
mod stream;
mod tuic;
mod vless;
mod wireguard;

use anyhow::{Result, anyhow, bail, ensure};
use meow_common::ProxyAdapter;
use meow_proxy::{
    Hy2Adapter, Hy2Obfs, Hy2Options, Socks5Adapter,
    dialer::{DialerTarget, DirectDialer, NamedProxyDialer, ProxyRegistry, TcpDialer},
};
use meow_transport::tls::TlsConfig;
use serde_json::Value;
use std::sync::Arc;

pub use ech::EchDns;
type Dialer = Arc<dyn TcpDialer>;

fn string<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => bail!("{key} must be a string"),
    }
}
fn required<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    string(v, key)?
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("missing {key}"))
}
fn flag(v: &Value, key: &str, default: bool) -> Result<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        _ => bail!("{key} must be a boolean"),
    }
}
fn integer(v: &Value) -> Result<u64> {
    v.as_u64()
        .or_else(|| v.as_str()?.parse().ok())
        .ok_or_else(|| anyhow!("expected an unsigned decimal integer"))
}
fn mapping<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    let opts = &v[key];
    ensure!(
        opts.is_object() || opts.is_null(),
        "{key} must be a mapping"
    );
    Ok(opts)
}

struct Endpoint<'a> {
    name: &'a str,
    server: &'a str,
    port: u16,
    sni: &'a str,
    skip_verify: bool,
    dialer: Dialer,
}

pub fn build(
    node: &Value,
    registry: &ProxyRegistry,
    global_fp: Option<&str>,
    ech: &Arc<EchDns>,
) -> Result<Arc<dyn ProxyAdapter>> {
    let name = required(node, "name")?;
    let server = required(node, "server")?;
    ensure!(
        server.len() <= 255 && !server.chars().any(char::is_whitespace),
        "invalid server"
    );
    let port = u16::try_from(integer(&node["port"])?).map_err(|_| anyhow!("invalid port"))?;
    ensure!(port != 0, "port cannot be zero");
    // Direct is a native path. A named front is looked up on every dial,
    // including its current group selection. The registry handle is weak.
    let dialer: Dialer = match string(node, "dialer-proxy")?.unwrap_or("") {
        "" | "DIRECT" => Arc::new(DirectDialer),
        front => {
            ensure!(front != name, "a proxy cannot dial itself");
            Arc::new(NamedProxyDialer::new(DialerTarget::new(front, registry)).owned_by(name))
        }
    };
    let sni = string(node, "servername")?
        .or(string(node, "sni")?)
        .filter(|s| !s.is_empty())
        .unwrap_or(server);
    let endpoint = Endpoint {
        name,
        server,
        port,
        sni,
        skip_verify: flag(node, "skip-cert-verify", false)?,
        dialer,
    };
    let kind = required(node, "type")?;
    if kind == "wireguard" {
        return wireguard::build(node, endpoint);
    }
    if kind == "ssh" {
        return ssh::build(node, endpoint);
    }
    for field in [
        "certificate",
        "private-key",
        "ca",
        "ca-str",
        "cert-fingerprint",
    ] {
        ensure!(
            node[field].is_null() || node[field].as_str() == Some(""),
            "unsupported TLS option {field}"
        );
    }
    if kind != "anytls" {
        ensure!(
            node["name-cert-verify"].is_null() || node["name-cert-verify"].as_str() == Some(""),
            "unsupported TLS verification name"
        );
    }
    if !matches!(kind, "hysteria2" | "hy2" | "anytls") {
        ensure!(
            node["fingerprint"].is_null() || node["fingerprint"].as_str() == Some(""),
            "unsupported certificate pin"
        );
    }
    if !matches!(kind, "vless" | "trojan" | "vmess" | "http" | "https") {
        let ech_opts = mapping(node, "ech-opts")?;
        let strict = matches!(kind, "anytls" | "tuic");
        ensure!(
            ech_opts.is_null() || !flag(ech_opts, "enable", strict)?,
            "unsupported ECH transport"
        );
        if strict {
            ensure!(flag(node, "tls", true)?, "this transport requires TLS");
        }
    }
    if kind != "vless" {
        ensure!(
            node["reality-opts"].is_null(),
            "REALITY is only supported on VLESS"
        );
    }
    match kind {
        "vless" => vless::build(node, endpoint, global_fp, ech),
        "http" | "https" | "trojan" | "vmess" => stream::build(kind, node, endpoint, global_fp),
        "ss" => shadowsocks::build(node, endpoint, global_fp),
        "anytls" => anytls::build(node, endpoint, global_fp),
        "tuic" => tuic::build(node, endpoint),
        "socks5" => socks(node, endpoint),
        "hysteria2" | "hy2" => hysteria(node, endpoint),
        _ => bail!("unsupported proxy type"),
    }
}

fn socks(node: &Value, e: Endpoint<'_>) -> Result<Arc<dyn ProxyAdapter>> {
    let auth = match (string(node, "username")?, string(node, "password")?) {
        (None, None) => None,
        (Some(u), Some(p)) if u.len() <= 255 && p.len() <= 255 => {
            Some((u.to_owned(), p.to_owned()))
        }
        _ => bail!("SOCKS5 requires a username and password of at most 255 bytes each"),
    };
    let mut proxy = Socks5Adapter::new(
        e.name,
        e.server,
        e.port,
        auth,
        false,
        e.skip_verify,
        e.dialer,
    )
    .with_udp(flag(node, "udp", false)?);
    if flag(node, "tls", false)? {
        let mut cfg = TlsConfig::new(e.sni);
        cfg.skip_cert_verify = e.skip_verify;
        proxy = proxy
            .with_tls_config(&cfg)
            .map_err(|_| anyhow!("invalid SOCKS5 TLS options"))?;
    }
    Ok(Arc::new(proxy))
}

fn hysteria(node: &Value, e: Endpoint<'_>) -> Result<Arc<dyn ProxyAdapter>> {
    let obfs = match string(node, "obfs")?.unwrap_or("") {
        "" => None,
        "salamander" => Some(Hy2Obfs::Salamander),
        _ => bail!("unsupported Hysteria2 obfuscation mode"),
    };
    for key in ["up", "down", "ports", "hop-interval"] {
        ensure!(node[key].is_null(), "unsupported Hysteria2 option {key}");
    }
    let options = Hy2Options {
        name: e.name.into(),
        server: e.server.into(),
        port: e.port,
        password: required(node, "password")?.into(),
        sni: Some(e.sni.into()),
        udp: flag(node, "udp", true)?,
        skip_cert_verify: e.skip_verify,
        fast_open: flag(node, "fast-open", false)?,
        obfs,
        obfs_password: string(node, "obfs-password")?.map(String::from),
        fingerprint: string(node, "fingerprint")?.map(String::from),
        up_bps: 0,
        down_bps: 0,
        ports: None,
        hop_interval: None,
        windows: Default::default(),
        quic_connections: None,
    };
    let adapter = Hy2Adapter::new(options, e.dialer.is_proxy().then_some(e.dialer))
        .map_err(|_| anyhow!("invalid Hysteria2 settings"))?;
    Ok(Arc::new(adapter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{AdapterType, Proxy};
    use meow_dns::{DnsClient, Resolver};
    use serde_json::json;

    fn bootstrap() -> Arc<EchDns> {
        let client = Arc::new(DnsClient::doh(
            "192.0.2.1:443".parse().unwrap(),
            "test.example",
            "/dns-query",
        ));
        let resolver = Arc::new(Resolver::from_clients(vec![client], false));
        EchDns::new(resolver, &["https://192.0.2.1/dns-query".into()]).unwrap()
    }
    fn xhttp() -> Value {
        json!({"name":"leaf","type":"vless","server":"192.0.2.20","port":443,
         "uuid":"00112233-4455-6677-8899-aabbccddeeff","tls":true,"servername":"private.example",
         "client-fingerprint":"chrome","network":"xhttp","alpn":["h3"],"udp":true,
         "ech-opts":{"enable":true,"query-server-name":"public.example"},
         "xhttp-opts":{"mode":"stream-up","path":"/t","host":"private.example",
         "reuse-settings":{"h-keep-alive-period":30,"max-connections":"1"}}})
    }
    fn fixture(kind: &str, extra: Value) -> Value {
        let mut node = json!({"name":"fixture","type":kind,"server":"192.0.2.7","port":443});
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        node
    }
    #[test]
    fn anytls_and_tuic_build_offline_with_their_dialer_options() {
        let registry = ProxyRegistry::default();
        let dns = bootstrap();
        let node = fixture(
            "anytls",
            json!({
                "password":"test","sni":"test.example","name-cert-verify":"other.example",
                "fingerprint":"ab".repeat(32),"alpn":["h2","http/1.1"],"udp":true,
                "dialer-proxy":"front","idle-session-timeout":120,"min-idle-session":1
            }),
        );
        let adapter = build(&node, &registry, Some("Chrome"), &dns).unwrap();
        assert_eq!(adapter.adapter_type(), AdapterType::Anytls);
        assert!(adapter.support_udp());
        assert_eq!(adapter.client_fingerprint(), Some("chrome"));
        let simple = fixture(
            "anytls",
            json!({"password":"test","client-fingerprint":"none"}),
        );
        let adapter = build(&simple, &registry, Some("chrome"), &dns).unwrap();
        assert!(!adapter.support_udp());
        assert!(adapter.client_fingerprint().is_none());

        let node = fixture(
            "tuic",
            json!({
                "server":"origin.example","ip":"[2001:db8::1]","sni":"tls.example",
                "uuid":"00112233-4455-6677-8899-aabbccddeeff","password":"test",
                "congestion-controller":"bbr","udp-relay-mode":"quic","alpn":"h3",
                "heartbeat-interval":10000,"reduce-rtt":true,"dialer-proxy":"front"
            }),
        );
        let adapter = build(&node, &registry, None, &dns).unwrap();
        assert_eq!(adapter.adapter_type(), AdapterType::Tuic);
        assert_eq!(adapter.addr(), "origin.example:443");
        assert!(adapter.support_udp());
        assert_eq!(
            adapter.dialer_hop_network(meow_common::Network::Tcp),
            meow_common::Network::Udp
        );
    }

    #[test]
    fn anytls_and_tuic_reject_missing_auth_and_tls_downgrades() {
        let registry = ProxyRegistry::default();
        let dns = bootstrap();
        for kind in ["anytls", "tuic"] {
            let mut node = fixture(kind, json!({"password":"sensitive-test-value"}));
            if kind == "tuic" {
                assert!(build(&node, &registry, None, &dns).is_err());
                node["uuid"] = json!("00112233445566778899aabbccddeeff");
            }
            assert!(build(&node, &registry, None, &dns).is_ok());
            let mut invalid = vec![
                json!({"password":null}),
                json!({"password":""}),
                json!({"tls":false}),
                json!({"disable-sni":true}),
                json!({"certificate":"unsupported"}),
                json!({"fingerprint":"bad"}),
                json!({"name-cert-verify":true}),
                json!({"ech-opts":{"enable":true}}),
                json!({"ech-opts":{"config":"bad"}}),
                json!({"alpn":[""]}),
            ];
            if kind == "tuic" {
                invalid.extend([
                    json!({"token":"legacy"}),
                    json!({"uuid":"bad"}),
                    json!({"ip":"example.invalid"}),
                    json!({"heartbeat-interval":0}),
                    json!({"congestion-controller":"unknown"}),
                    json!({"fingerprint":"ab".repeat(32)}),
                ]);
            }
            for patch in invalid {
                let mut bad = node.clone();
                bad.as_object_mut()
                    .unwrap()
                    .extend(patch.as_object().unwrap().clone());
                let error = build(&bad, &registry, None, &dns)
                    .err()
                    .expect("unsupported settings accepted");
                assert!(!error.to_string().contains("sensitive-test-value"));
            }
        }
    }

    #[tokio::test]
    async fn common_stream_transports_build_offline() {
        let registry = ProxyRegistry::default();
        let dns = bootstrap();
        for (kind, options, ty, udp) in [
            (
                "http",
                json!({"username":"alice","password":"test","headers":{"X-Foo":"one"}}),
                AdapterType::Http,
                false,
            ),
            (
                "https",
                json!({"sni":"edge.example"}),
                AdapterType::Http,
                false,
            ),
            (
                "http",
                json!({"tls":true,"servername":"edge.example"}),
                AdapterType::Http,
                false,
            ),
            (
                "trojan",
                json!({"password":"test","udp":true,"sni":"edge.example"}),
                AdapterType::Trojan,
                true,
            ),
            (
                "trojan",
                json!({"password":"test","network":"ws","ws-opts":{"path":"/socket","headers":{"Host":"edge.example"}}}),
                AdapterType::Trojan,
                false,
            ),
            (
                "trojan",
                json!({"password":"test","network":"grpc","grpc-opts":{"grpc-service-name":"TestService"}}),
                AdapterType::Trojan,
                false,
            ),
            (
                "vmess",
                json!({"alterId":"0","uuid":"00112233-4455-6677-8899-aabbccddeeff","cipher":"auto","udp":true}),
                AdapterType::Vmess,
                true,
            ),
            (
                "vmess",
                json!({"alterId":0,"uuid":"00112233445566778899aabbccddeeff","tls":true,"network":"ws","alpn":["h2","http/1.1"],"ws-opts":{"path":"/ws"}}),
                AdapterType::Vmess,
                false,
            ),
            (
                "vmess",
                json!({"uuid":"00112233445566778899aabbccddeeff","tls":true,"network":"h2","h2-opts":{"host":["a.example","b.example"]}}),
                AdapterType::Vmess,
                false,
            ),
            (
                "vless",
                json!({"uuid":"00112233445566778899aabbccddeeff","tls":true,"network":"grpc","grpc-opts":{"grpc-service-name":"svc","grpc-authority":"edge.example"}}),
                AdapterType::Vless,
                false,
            ),
            (
                "vless",
                json!({"uuid":"00112233445566778899aabbccddeeff","tls":true,"network":"h2","h2-opts":{"host":"edge.example","path":"/v"}}),
                AdapterType::Vless,
                false,
            ),
            (
                "ss",
                json!({"cipher":"chacha20-ietf-poly1305","password":"test","udp":true,"plugin":"obfs","plugin-opts":{"mode":"tls","host":"edge.example"}}),
                AdapterType::Shadowsocks,
                true,
            ),
            (
                "ss",
                json!({"cipher":"aes-128-gcm","password":"test","plugin":"v2ray-plugin","plugin-opts":{"mode":"websocket","tls":true,"host":"edge.example","path":"/"}}),
                AdapterType::Shadowsocks,
                false,
            ),
        ] {
            let adapter = build(&fixture(kind, options), &registry, None, &dns).unwrap();
            assert_eq!(adapter.adapter_type(), ty);
            assert_eq!(adapter.support_udp(), udp);
        }
    }
    #[test]
    fn malformed_transports_and_unsafe_downgrades_are_rejected() {
        let registry = ProxyRegistry::default();
        let dns = bootstrap();
        for (kind, options) in [
            ("http", json!({"username":"alice"})),
            ("https", json!({"tls":false})),
            (
                "vless",
                json!({"uuid":"00112233445566778899aabbccddeeff","tls":true,"network":"grpc","grpc-opts":{"grpc-multi-mode":true}}),
            ),
            (
                "http",
                json!({"headers":{"X-T":"test\r\nX-Injection: value"}}),
            ),
            ("trojan", json!({"password":"test","tls":false})),
            (
                "trojan",
                json!({"password":"test","ech-opts":{"enable":true}}),
            ),
            ("trojan", json!({"password":"test","network":"unknown"})),
            (
                "vmess",
                json!({"uuid":"00112233445566778899aabbccddeeff","cipher":"zero"}),
            ),
            (
                "vmess",
                json!({"uuid":"00112233445566778899aabbccddeeff","cipher":"none"}),
            ),
            (
                "vmess",
                json!({"uuid":"00112233445566778899aabbccddeeff","alterId":64}),
            ),
            ("ss", json!({"cipher":"none","password":"test"})),
            (
                "ss",
                json!({"cipher":"aes-128-gcm","password":"test","plugin":"untrusted"}),
            ),
            (
                "ss",
                json!({"cipher":"2022-blake3-aes-256-gcm","password":"invalid-psk"}),
            ),
        ] {
            assert!(
                build(&fixture(kind, options), &registry, None, &dns).is_err(),
                "{kind}"
            );
        }
    }
    #[tokio::test]
    async fn http_connect_transmits_configured_auth_and_preserves_immediate_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let node = fixture(
            "http",
            json!({"username":"test","password":"pass","headers":{"X-Test":"yes"}}),
        );
        let proxy = build(&node, &ProxyRegistry::default(), None, &bootstrap()).unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 4096);
                request.push(server.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("CONNECT origin.example:443 HTTP/1.1\r\n"));
            assert!(request.contains("\r\nProxy-Authorization: Basic dGVzdDpwYXNz\r\n"));
            assert!(request.contains("\r\nX-Test: yes\r\n"));
            server
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
                .await
                .unwrap();
        });
        let dest = meow_common::Metadata {
            host: "origin.example".into(),
            dst_port: 443,
            ..Default::default()
        };
        let mut tunnel = proxy
            .connect_over(meow_proxy::StreamConn::boxed(Box::new(client)), &dest)
            .await
            .unwrap();
        let mut reply = [0_u8; 5];
        tunnel.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello");
        peer.await.unwrap();
    }
    #[test]
    fn dynamic_ech_is_offline_and_resolves_live_front_groups() {
        let registry = ProxyRegistry::default();
        let mut node = xhttp();
        node["dialer-proxy"] = json!("group");
        let proxy = build(&node, &registry, None, &bootstrap()).unwrap();
        assert_eq!(proxy.adapter_type(), AdapterType::Vless);
        assert!(proxy.support_udp());
        assert!(proxy.has_configured_dialer());
        assert!(proxy.dialer_front().is_none());
        let group = Arc::new(meow_proxy::SelectorGroup::new("group", vec![])) as Arc<dyn Proxy>;
        registry.publish(Arc::new(std::collections::HashMap::from([(
            "group".into(),
            Arc::clone(&group),
        )])));
        assert!(Arc::ptr_eq(&proxy.dialer_front().unwrap(), &group));
        drop(registry);
        assert!(proxy.dialer_front().is_none());
    }
    #[test]
    fn xhttp_reuse_works_for_both_http_versions_and_static_or_dynamic_ech() {
        for alpn in ["h2", "h3"] {
            for dynamic in [false, true] {
                let mut node = xhttp();
                node["alpn"] = json!([alpn]);
                if !dynamic {
                    node.as_object_mut().unwrap().remove("ech-opts");
                }
                node["xhttp-opts"]["reuse-settings"] = json!({
                    "max-connections":"2-4","max-concurrency":"3","h-max-request-times":"5-8",
                    "c-max-reuse-times":9,"h-max-reusable-secs":"30-60"
                });
                for seconds in [-1, 0, 45] {
                    node["xhttp-opts"]["reuse-settings"]["h-keep-alive-period"] = json!(seconds);
                    build(&node, &ProxyRegistry::default(), None, &bootstrap()).unwrap();
                }
                node["xhttp-opts"]["xmux"] = json!({});
                assert!(build(&node, &ProxyRegistry::default(), None, &bootstrap()).is_err());
            }
        }
    }
    #[test]
    fn invalid_ech_or_vision_cannot_fall_back() {
        for (field, value) in [
            ("tls", json!(false)),
            ("flow", json!("xtls-rprx-vision")),
            ("ech-opts", json!({"enable":true,"config":"AAAA"})),
            ("alpn", json!(["h3", "h2"])),
        ] {
            let mut node = xhttp();
            node[field] = value;
            assert!(build(&node, &ProxyRegistry::default(), None, &bootstrap()).is_err());
        }
    }
    #[test]
    fn vless_encryption_error_does_not_expose_credentials() {
        let mut node = xhttp();
        node["encryption"] = json!("broken-secret-token");
        let error = build(&node, &ProxyRegistry::default(), None, &bootstrap())
            .err()
            .unwrap();
        assert!(!error.to_string().contains("secret-token"));
    }
}
