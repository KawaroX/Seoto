//! Subscription URI variants with protocol-specific credentials and options.
//! Only native transports are accepted. URI options never launch programs.
use super::subscription::decode_component;
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use reqwest::Url;
use serde_json::{Value, json};

pub(super) fn base64(raw: &[u8]) -> Result<Vec<u8>> {
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|c| c.decode(raw).ok())
        .context("invalid base64 subscription")
}

fn credentials(body: &str) -> Result<String> {
    let text = decode_component(body)?;
    String::from_utf8(base64(text.as_bytes())?).map_err(|_| anyhow!("invalid proxy URI encoding"))
}

/// Decode userinfo separately from query data. In particular '+' is literal
/// in a password and a trailing ':' is part of an AnyTLS password, even if
/// the URL parser has normalized away an empty password field.
pub(super) fn secure(line: &str, url: &Url, mut node: Value) -> Result<Value> {
    let tuic = url.scheme() == "tuic";
    ensure!(
        matches!(url.path(), "" | "/")
            && url.port().is_some_and(|p| p > 0)
            && url.host_str().is_some_and(meow_common::is_valid_host)
            && !line.chars().any(char::is_control),
        "invalid secure proxy endpoint"
    );
    let (auth, _) = line
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .and_then(|authority| authority.rsplit_once('@'))
        .context("missing proxy credentials")?;
    ensure!(!auth.contains('@'), "unescaped proxy credential delimiter");
    let password = if tuic {
        let (user, password) = auth
            .split_once(':')
            .context("TUIC requires UUID and password")?;
        let uuid = decode_component(user)?;
        ensure!(
            matches!(uuid.len(), 32 | 36)
                && uuid.bytes().enumerate().all(|(i, b)| {
                    if uuid.len() == 36 && matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                }),
            "invalid TUIC UUID"
        );
        node["uuid"] = json!(uuid);
        decode_component(password)?
    } else {
        decode_component(auth)?
    };
    ensure!(!password.trim().is_empty(), "missing proxy password");
    node["type"] = json!(url.scheme());
    node["password"] = Value::String(password);
    // Reject conflicting aliases and unknown security fields instead of
    // losing them during URL-to-YAML conversion. Decode each field once.
    for item in url
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|s| !s.is_empty())
    {
        let (key, value) = item
            .split_once('=')
            .context("missing proxy URI option value")?;
        let key = decode_component(key)?
            .to_ascii_lowercase()
            .replace('_', "-");
        let value = decode_component(&value.replace('+', " "))?;
        let value = value.trim();
        let flag = || -> Result<bool> {
            match value.to_ascii_lowercase().as_str() {
                "1" | "true" => Ok(true),
                "0" | "false" => Ok(false),
                _ => bail!("invalid proxy URI boolean"),
            }
        };
        let number = || {
            value
                .parse::<u64>()
                .map_err(|_| anyhow!("invalid proxy URI integer"))
        };
        let (field, parsed) = match key.as_str() {
            "sni" | "peer" | "servername" => {
                ensure!(meow_common::is_valid_host(value), "invalid TLS name");
                ("sni", json!(value))
            }
            "allowinsecure" | "allow-insecure" | "insecure" | "skip-cert-verify" => {
                ("skip-cert-verify", json!(flag()?))
            }
            "security" if value == "tls" => continue,
            "ech" if !flag()? => continue,
            "udp" => ("udp", json!(flag()?)),
            "alpn" => {
                let values: Vec<_> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                ensure!(
                    !values.is_empty() && values.iter().all(|s| s.len() <= 255),
                    "invalid proxy ALPN"
                );
                ("alpn", json!(values))
            }
            "type" if !tuic && value == "tcp" => continue,
            "fp" | "client-fingerprint" if !tuic => ("client-fingerprint", json!(value)),
            "pinsha256" | "pin-sha256" | "pcs" | "hpkp" | "fingerprint" if !tuic => {
                ensure!(!value.is_empty(), "missing certificate pin");
                ("fingerprint", json!(value))
            }
            "name-cert-verify" if !tuic && !value.is_empty() => ("name-cert-verify", json!(value)),
            "disable-reuse" if !tuic => ("disable-reuse", json!(flag()?)),
            "min-idle-session" | "idle-session-timeout" | "idle-session-check-interval"
                if !tuic =>
            {
                (key.as_str(), json!(number()?))
            }
            "ip" if tuic && meow_common::metadata_ip_literal(value).is_some() => {
                ("ip", json!(value))
            }
            "congestion-control" | "congestion-controller" if tuic => {
                ("congestion-controller", json!(value))
            }
            "udp-relay-mode" if tuic && matches!(value, "native" | "quic") => {
                ("udp-relay-mode", json!(value))
            }
            "disable-sni" | "reduce-rtt" | "udp-over-stream" if tuic => {
                (key.as_str(), json!(flag()?))
            }
            "udp-over-stream-version" | "heartbeat-interval" if tuic => {
                (key.as_str(), json!(number()?))
            }
            "version" if tuic && value == "5" => continue,
            _ => bail!("unsupported proxy URI option"),
        };
        ensure!(
            node[field].is_null() || node[field] == parsed,
            "conflicting proxy URI options"
        );
        node[field] = parsed;
    }
    ensure!(
        node["disable-sni"] != true || node["skip-cert-verify"] == true,
        "TUIC cannot disable SNI while verifying the certificate"
    );
    ensure!(
        node["udp-over-stream"] != true || node["udp-over-stream-version"] == 2,
        "TUIC requires explicit UDP-over-stream version 2"
    );
    Ok(node)
}

pub(super) fn shadowsocks(body: &str, index: usize) -> Result<Value> {
    let (link, name) = body.split_once('#').unwrap_or((body, ""));
    let (raw, query) = link.split_once('?').unwrap_or((link, ""));
    let (auth, endpoint) = if let Some((auth, host)) = raw.rsplit_once('@') {
        let auth = if auth.contains(':') {
            decode_component(auth)?
        } else {
            credentials(auth)?
        };
        (auth, host.trim_end_matches('/').to_owned())
    } else {
        let legacy = credentials(raw)?;
        let (auth, host) = legacy.rsplit_once('@').context("invalid SS URI")?;
        (auth.to_owned(), host.to_owned())
    };
    let (cipher, password) = auth.split_once(':').context("invalid SS credentials")?;
    ensure!(
        !cipher.is_empty() && !password.is_empty() && !endpoint.contains(['@', '/', '?', '#']),
        "invalid SS URI"
    );
    let url = Url::parse(&format!("ss://{endpoint}?{query}"))
        .map_err(|_| anyhow!("invalid SS endpoint"))?;
    let server = url
        .host_str()
        .context("missing SS host")?
        .trim_matches(['[', ']']);
    let port = url.port().context("missing SS port")?;
    let name = if name.is_empty() {
        format!("ss-{index}")
    } else {
        decode_component(name)?
    };
    let mut node = json!({"name":name,"type":"ss","server":server,"port":port,"cipher":cipher,"password":password,"udp":true});
    for (key, raw) in url.query_pairs() {
        if key != "plugin" {
            continue;
        }
        let mut parts = raw.split(';');
        let plugin = match parts.next().unwrap_or_default() {
            "obfs" | "simple-obfs" | "obfs-local" => "obfs",
            "v2ray-plugin" => "v2ray-plugin",
            _ => bail!("unsupported SS plugin"),
        };
        let mut opts = json!({});
        if plugin == "v2ray-plugin" {
            opts["mode"] = json!("websocket");
        }
        for part in parts.filter(|s| !s.is_empty()) {
            let (key, value) = part.split_once('=').unwrap_or((part, "true"));
            match (plugin, key) {
                ("obfs", "obfs" | "mode") => opts["mode"] = json!(value),
                ("obfs", "obfs-host" | "host") => opts["host"] = json!(value),
                ("v2ray-plugin", "path" | "host" | "mode") => opts[key] = json!(value),
                ("v2ray-plugin", "tls" | "mux" | "skip-cert-verify") => {
                    opts[key] = json!(match value {
                        "1" | "true" => true,
                        "0" | "false" => false,
                        _ => bail!("invalid SS plugin flag"),
                    })
                }
                _ => bail!("unsupported SS plugin option"),
            }
        }
        node["plugin"] = json!(plugin);
        node["plugin-opts"] = opts;
    }
    Ok(node)
}

pub(super) fn vmess(body: &str, index: usize) -> Result<Value> {
    let (raw, fragment) = body.split_once('#').unwrap_or((body, ""));
    let bytes = base64(raw.trim().as_bytes())?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid VMess subscription"))?;
    let text = |key: &str| v[key].as_str().unwrap_or("");
    let integer = |key: &str| v[key].as_u64().or_else(|| text(key).parse::<u64>().ok());
    let name = if !fragment.is_empty() {
        decode_component(fragment)?
    } else if text("ps").is_empty() {
        format!("vmess-{index}")
    } else {
        text("ps").to_owned()
    };
    let mut node = json!({
        "name":name,"type":"vmess","server":text("add").trim_matches(['[',']']),
        "port":integer("port").context("invalid VMess port")?,"uuid":text("id"),
        "alterId":integer("aid").unwrap_or(0),"udp":true,
        "cipher":if text("scy").is_empty(){"auto"}else{text("scy")},
    });
    node["tls"] = json!(match text("tls") {
        "" | "none" => false,
        "tls" => true,
        _ => bail!("unsupported VMess security"),
    });
    if !text("sni").is_empty() {
        node["servername"] = json!(text("sni"));
    }
    if !text("fp").is_empty() {
        node["client-fingerprint"] = json!(text("fp"));
    }
    if !text("alpn").is_empty() {
        node["alpn"] = json!(text("alpn").split(',').collect::<Vec<_>>());
    }
    if v["allowInsecure"] == true || matches!(text("allowInsecure"), "true" | "1") {
        node["skip-cert-verify"] = json!(true);
    }
    ensure!(
        text("net") != "tcp" || matches!(text("type"), "" | "none"),
        "unsupported TCP header"
    );
    transport(
        &mut node,
        text("net"),
        text("host"),
        text("path"),
        text("path"),
    );
    if text("net") == "grpc" && text("type") == "multi" {
        node["grpc-opts"]["grpc-multi-mode"] = json!(true);
    }
    Ok(node)
}

pub(super) fn transport(node: &mut Value, net: &str, host: &str, path: &str, service: &str) {
    let path = if path.is_empty() { "/" } else { path };
    let network = match net {
        "" | "raw" => "tcp",
        "ws" => {
            node["ws-opts"] = json!({"path":path});
            if !host.is_empty() {
                node["ws-opts"]["headers"] = json!({"Host":host});
            }
            "ws"
        }
        "grpc" => {
            node["grpc-opts"] = json!({});
            if !service.is_empty() {
                node["grpc-opts"]["grpc-service-name"] = json!(service.trim_start_matches('/'));
            }
            if !host.is_empty() {
                node["grpc-opts"]["grpc-authority"] = json!(host);
            }
            "grpc"
        }
        "h2" | "http" => {
            node["h2-opts"] = json!({"path":path});
            if !host.is_empty() {
                node["h2-opts"]["host"] = json!(host.split(',').collect::<Vec<_>>());
            }
            "h2"
        }
        n => n,
    };
    node["network"] = json!(network);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{Spec, source::Payload, subscription};

    fn parse(text: &str) -> Result<Vec<Value>> {
        subscription::parse(&Spec::default(), Payload::Bytes(text.as_bytes().to_vec()))
    }

    #[test]
    fn anytls_and_tuic_subscription_links_decode_once() {
        let pin = "ab".repeat(32);
        let text = format!(
            "anytls://p+%2B%40%23%2525:@[2001:db8::2]:8443/?sni=edge.example&hpkp={pin}&fp=chrome&alpn=h2%2Chttp%2F1.1#One%20Two\n\
             tuic://%300112233-4455-6677-8899-aabbccddeeff:p%40ss%3Aword@origin.example:443?ip=192.0.2.7&congestion_control=bbr&udp-relay-mode=quic&reduce_rtt=1&heartbeat_interval=8000&alpn=h3"
        );
        for raw in [&text, &STANDARD.encode(&text)] {
            let nodes = parse(raw).unwrap();
            assert_eq!(nodes.len(), 2);
            assert_eq!(nodes[0]["type"], "anytls");
            assert_eq!(nodes[0]["name"], "One Two");
            assert_eq!(nodes[0]["server"], "2001:db8::2");
            assert_eq!(nodes[0]["fingerprint"], pin);
            assert_eq!(nodes[0]["alpn"], json!(["h2", "http/1.1"]));
            assert_eq!(nodes[0]["client-fingerprint"], "chrome");
            assert!(nodes[0]["password"] == "p++@#%25:");
            assert_eq!(nodes[1]["name"], "tuic-2");
            assert_eq!(nodes[1]["uuid"], "00112233-4455-6677-8899-aabbccddeeff");
            assert!(nodes[1]["password"] == "p@ss:word");
            assert_eq!(nodes[1]["udp-relay-mode"], "quic");
            assert_eq!(nodes[1]["ip"], "192.0.2.7");
            assert_eq!(nodes[1]["congestion-controller"], "bbr");
            assert_eq!(nodes[1]["heartbeat-interval"], 8000);
            assert_eq!(nodes[1]["reduce-rtt"], true);
        }
    }

    #[test]
    fn secure_links_cannot_drop_authentication_or_security_options() {
        let uuid = "00112233445566778899aabbccddeeff";
        let tuic = format!("tuic://{uuid}:secret@test.example:443");
        let accepted = parse(&format!(
            "{tuic}?udp_over_stream=1&udp-over-stream-version=2"
        ))
        .unwrap();
        assert_eq!(accepted[0]["udp-over-stream-version"], 2);
        for line in [
            "anytls://@test.example:443".into(),
            "anytls://secret%gg@test.example:443".into(),
            "anytls://secret@test.example:443?insecure=0&allowInsecure=1".into(),
            "anytls://secret@test.example:443?ech=true".into(),
            "anytls://secret@test.example:443?certificate=unavailable".into(),
            "tuic://wrong:secret@test.example:443".into(),
            format!("tuic://{uuid}:@test.example:443"),
            format!("{tuic}?token=secret"),
            format!("{tuic}?disable_sni=1"),
            format!("{tuic}?pinSHA256=secret"),
            format!("{tuic}?udp_over_stream=1"),
            format!("{tuic}?udp_relay_mode=udp-over-stream"),
            format!("{tuic}?insecure=invalid"),
        ] {
            let error = parse(&line).err().expect("invalid link accepted");
            assert!(!format!("{error:#}").contains("secret"));
        }
    }
}
