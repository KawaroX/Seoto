use super::{Filter, Spec, links, pattern, source::Payload};
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(untagged)]
enum Document {
    Proxies { proxies: Vec<Value> },
    List(Vec<Value>),
}

pub(super) fn decode_component(s: &str) -> Result<String> {
    let mut bytes = s.as_bytes().iter().copied();
    let mut out = Vec::with_capacity(s.len());
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || {
                bytes
                    .next()
                    .and_then(|v| char::from(v).to_digit(16))
                    .context("invalid percent escape")
            };
            out.push((digit()? * 16 + digit()?) as u8);
        } else {
            out.push(b)
        }
    }
    String::from_utf8(out).map_err(|_| anyhow!("invalid UTF-8 in proxy URI"))
}

fn uri(line: &str, index: usize) -> Result<Value> {
    ensure!(line.len() <= 65536, "oversized provider URI");
    if let Some(raw) = line.strip_prefix("ss://") {
        return links::shadowsocks(raw, index);
    }
    if let Some(raw) = line.strip_prefix("vmess://") {
        return links::vmess(raw, index);
    }
    let u = Url::parse(line).map_err(|_| anyhow!("invalid provider URI"))?;
    let host = u
        .host_str()
        .context("missing provider URI server")?
        .trim_matches(['[', ']']);
    let port = u
        .port_or_known_default()
        .context("missing provider URI port")?;
    let name = decode_component(u.fragment().unwrap_or(""))?;
    let name = if name.is_empty() {
        format!("{}-{index}", u.scheme())
    } else {
        name
    };
    let mut node = json!({"name":name,"server":host,"port":port});
    if matches!(u.scheme(), "anytls" | "tuic") {
        return links::secure(line, &u, node);
    }
    node["udp"] = json!(true);
    let user = decode_component(u.username())?;
    let mut q = HashMap::new();
    for (k, v) in u.query_pairs() {
        q.insert(k.into_owned(), v.into_owned());
    }
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let flag = |k: &str| matches!(get(k), "true" | "1");
    if !get("sni").is_empty() {
        node["sni"] = json!(get("sni"));
    }
    if flag("insecure") || flag("allowInsecure") {
        node["skip-cert-verify"] = json!(true);
    }
    if !get("alpn").is_empty() {
        node["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>());
    }
    if !matches!(get("ech"), "" | "0" | "false") {
        let ech = get("ech");
        let mut opts = json!({"enable":true});
        if let Some(config) = ech.strip_prefix("config://") {
            opts["config"] = json!(config);
        } else if !matches!(ech, "1" | "true") {
            opts["query-server-name"] = json!(ech);
        }
        node["ech-opts"] = opts;
    }
    match u.scheme() {
        "trojan" => {
            ensure!(
                matches!(get("security"), "" | "tls" | "reality"),
                "unsupported Trojan security"
            );
            node["type"] = json!("trojan");
            node["password"] = json!(match u.password() {
                Some(p) => format!("{user}:{}", decode_component(p)?),
                None => user,
            });
            if get("security") == "reality" {
                node["reality-opts"] = json!({"public-key":get("pbk"),"short-id":get("sid")});
            }
            if !get("fp").is_empty() {
                node["client-fingerprint"] = json!(get("fp"));
            }
            links::transport(
                &mut node,
                get("type"),
                get("host"),
                get("path"),
                get("serviceName"),
            );
        }
        "vless" => {
            node["type"] = json!("vless");
            node["uuid"] = json!(user);
            let net = match get("type") {
                "" | "raw" => "tcp",
                v => v,
            };
            node["network"] = json!(net);
            for (key, field) in [
                ("fp", "client-fingerprint"),
                ("flow", "flow"),
                ("encryption", "encryption"),
            ] {
                if !get(key).is_empty() {
                    node[field] = json!(get(key))
                }
            }
            match get("security") {
                "" | "none" => {}
                "tls" => node["tls"] = json!(true),
                "reality" => {
                    node["tls"] = json!(true);
                    node["reality-opts"] = json!({"public-key":get("pbk"),"short-id":get("sid")});
                    if !get("pqv").is_empty() {
                        node["reality-opts"]["mldsa65-verify"] = json!(get("pqv"));
                    }
                }
                _ => bail!("unsupported URI security"),
            }
            let path = if get("path").is_empty() {
                "/"
            } else {
                get("path")
            };
            match net {
                "ws" | "grpc" | "h2" | "http" => {
                    links::transport(&mut node, net, get("host"), path, get("serviceName"))
                }
                "xhttp" => {
                    node["xhttp-opts"] = json!({"path":path,"mode":get("mode"),"host":get("host")});
                    if !get("extra").is_empty() {
                        let extra: Value = serde_json::from_str(get("extra"))
                            .map_err(|_| anyhow!("invalid XHTTP options"))?;
                        for (key, value) in extra.as_object().context("invalid XHTTP options")? {
                            node["xhttp-opts"][key] = value.clone();
                        }
                    }
                }
                _ => (),
            }
        }
        "hysteria2" | "hy2" => {
            node["type"] = json!("hysteria2");
            node["password"] = json!(match u.password() {
                Some(p) => format!("{user}:{}", decode_component(p)?),
                None => user,
            });
            for key in ["obfs", "obfs-password"] {
                if !get(key).is_empty() {
                    node[key] = json!(get(key));
                }
            }
            ensure!(
                get("pinSHA256").is_empty(),
                "unsupported Hysteria certificate pin"
            );
        }
        "socks5" | "socks" | "http" | "https" => {
            let http = matches!(u.scheme(), "http" | "https");
            node["type"] = json!(if http { "http" } else { "socks5" });
            if http {
                node["udp"] = json!(false);
            }
            if !user.is_empty() {
                node["username"] = json!(user);
                node["password"] = json!(decode_component(u.password().unwrap_or(""))?);
            }
            if u.scheme() == "https" || flag("tls") || get("security") == "tls" {
                node["tls"] = json!(true);
            }
        }
        _ => bail!("unsupported provider URI protocol"),
    }
    if node["network"] == "grpc" {
        if !get("authority").is_empty() {
            node["grpc-opts"]["grpc-authority"] = json!(get("authority"));
        }
        if get("mode") == "multi" {
            node["grpc-opts"]["grpc-multi-mode"] = json!(true);
        }
    }
    Ok(node)
}

fn decode(bytes: &[u8]) -> Result<Vec<Value>> {
    let text = std::str::from_utf8(bytes)
        .context("proxy provider is not UTF-8")?
        .trim_start_matches('\u{feff}')
        .trim();
    let decoded;
    let text = if text
        .as_bytes()
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || c.is_ascii_whitespace() || b"+/=_-".contains(c))
    {
        let compact: Vec<_> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        decoded = links::base64(&compact)?;
        std::str::from_utf8(&decoded)
            .context("invalid base64 subscription")?
            .trim()
    } else {
        text
    };
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .peekable();
    if lines.peek().is_some_and(|s| {
        s.split_once("://")
            .is_some_and(|(k, _)| k.bytes().all(|c| c.is_ascii_alphanumeric()))
    }) {
        return lines
            .enumerate()
            .map(|(i, line)| uri(line, i + 1))
            .collect();
    }
    match serde_saphyr::from_str::<Document>(text)
        .map_err(|_| anyhow!("invalid proxy provider YAML"))?
    {
        Document::Proxies { proxies } => Ok(proxies),
        Document::List(v) => Ok(v),
    }
}

pub(super) fn parse(spec: &Spec, payload: Payload) -> Result<Vec<Value>> {
    let filter = Filter::new(&spec.filter)?;
    let mut prefix = "";
    let mut suffix = "";
    let mut edits = Vec::new();
    let mut fields = Vec::new();
    for (k, v) in &spec.overrides {
        match k.as_str() {
            "additional-prefix" => prefix = v.as_str().context("bad provider name prefix")?,
            "additional-suffix" => suffix = v.as_str().context("bad provider name suffix")?,
            "proxy-name" => {
                for pair in v.as_array().context("expected proxy-name edits")? {
                    let re =
                        pattern(pair["pattern"].as_str())?.context("missing proxy-name pattern")?;
                    let replacement = pair["target"]
                        .as_str()
                        .context("missing proxy-name replacement")?;
                    ensure!(
                        replacement.len() <= 2048,
                        "oversized proxy-name replacement"
                    );
                    edits.push((re, replacement));
                }
            }
            "dialer-proxy" | "udp" | "tfo" | "mptcp" | "skip-cert-verify" | "ip-version"
            | "interface-name" | "client-fingerprint" | "up" | "down" | "name-cert-verify" => {
                fields.push((k.as_str(), v))
            }
            _ => bail!("unsupported provider override"),
        }
    }
    let nodes = match payload {
        Payload::Inline(nodes) => nodes,
        Payload::Bytes(bytes) => decode(&bytes)?,
    };
    ensure!(
        !nodes.is_empty() && nodes.len() <= 100_000,
        "invalid proxy provider size"
    );
    let mut output = Vec::new();
    let mut renamed = HashMap::new();
    for mut node in nodes {
        let original = node["name"]
            .as_str()
            .context("invalid provider proxy name")?;
        let kind = node["type"]
            .as_str()
            .context("invalid provider proxy type")?;
        ensure!(
            !original.is_empty() && original.len() <= 2048,
            "invalid provider proxy name"
        );
        if !filter.accepts(original, kind)? {
            continue;
        }
        let mut name = original.to_owned();
        for (regex, replace) in &edits {
            name = regex
                .try_replacen(&name, 0, *replace)
                .map_err(|_| anyhow!("provider rename failed"))?
                .into_owned();
            ensure!(name.len() <= 2048, "oversized renamed proxy");
        }
        let name = format!("{prefix}{name}{suffix}");
        ensure!(
            !name.trim().is_empty()
                && name.len() <= 2048
                && !name.contains([',', '\n', '\r', '\0']),
            "invalid renamed proxy"
        );
        if name != original {
            renamed.insert(original.to_string(), name.clone());
        }
        node["name"] = Value::String(name);
        if let Some(front) = &spec.dialer_proxy {
            node["dialer-proxy"] = json!(front);
        }
        for &(key, value) in &fields {
            node[key] = value.clone();
        }
        output.push(node);
    }
    ensure!(!output.is_empty(), "provider has no matching proxies");
    if spec.dialer_proxy.is_none() && !spec.overrides.contains_key("dialer-proxy") {
        for node in &mut output {
            if let Some(new) = node["dialer-proxy"]
                .as_str()
                .and_then(|key| renamed.get(key))
            {
                node["dialer-proxy"] = json!(new);
            }
        }
    }
    Ok(output)
}
