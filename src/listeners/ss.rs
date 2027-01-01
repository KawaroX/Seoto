//! Top-level ss-config is a local listener URI, not a remote subscription link.
use super::address;
use anyhow::{Context, Result, anyhow, ensure};
use std::net::SocketAddr;

// Do not derive Debug or Serialize for the password-bearing representation.
#[derive(PartialEq, Eq)]
pub(crate) struct Config {
    pub addr: SocketAddr,
    pub method: String,
    pub password: String,
    // Keep the spelling in the controller response when it differs from
    // the backend name. A case/alias-only change can still reuse the server.
    original_method: Option<String>,
}

impl Config {
    pub(crate) fn redacted(&self) -> String {
        serde_json::json!({
            "Enable": true,
            "Listen": self.addr,
            "Cipher": self.original_method.as_ref().unwrap_or(&self.method),
            "Udp": true,
        })
        .to_string()
    }
}

// Decode exactly once, after splitting the URI. A literal '+' in userinfo
// is not form-encoded whitespace. Never put credential bytes into errors.
fn component(raw: &str) -> Result<String> {
    let mut bytes = raw.bytes();
    let mut out = Vec::with_capacity(raw.len());
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut hex = || {
                bytes
                    .next()
                    .and_then(|v| char::from(v).to_digit(16))
                    .context("invalid ss-config percent escape")
            };
            out.push((hex()? * 16 + hex()?) as u8);
        } else {
            ensure!(
                b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b),
                "invalid ss-config userinfo"
            );
            out.push(b);
        }
    }
    let s = String::from_utf8(out).map_err(|_| anyhow!("invalid ss-config UTF-8"))?;
    ensure!(
        !s.is_empty() && !s.chars().any(char::is_control),
        "invalid ss-config userinfo"
    );
    Ok(s)
}

pub(crate) fn parse(raw: &str, lan: bool) -> Result<Option<Config>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let (userinfo, endpoint) = raw
        .strip_prefix("ss://")
        .and_then(|s| s.split_once('@'))
        .context("invalid ss-config URI")?;
    let (method, password) = userinfo
        .split_once(':')
        .context("missing ss-config credentials")?;
    let original = component(method)?;
    let method = [
        ("aes-128-gcm", "AEAD_AES_128_GCM"),
        ("aes-256-gcm", "AEAD_AES_256_GCM"),
        ("chacha20-ietf-poly1305", "AEAD_CHACHA20_POLY1305"),
    ]
    .into_iter()
    .find_map(|(name, alias)| {
        (original.eq_ignore_ascii_case(name) || original.eq_ignore_ascii_case(alias))
            .then_some(name)
    })
    .context("unsupported ss-config cipher")?;
    let (method, original_method) = if original == method {
        (original, None)
    } else {
        (method.to_owned(), Some(original))
    };

    // Keep numeric addresses literal. A URL parser could canonicalize abbreviated
    // IPv4 forms, remove dot segments, or otherwise drop an unsupported option.
    let (host, port) = endpoint
        .rsplit_once(':')
        .context("missing ss-config port")?;
    ensure!(
        port.bytes().all(|b| b.is_ascii_digit()),
        "invalid ss-config port"
    );
    let port: u16 = port.parse().context("invalid ss-config port")?;
    ensure!(port > 0, "zero ss-config port");
    let host = if let Some(v6) = host.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        ensure!(v6.contains(':'), "invalid ss-config IPv6 literal");
        v6
    } else {
        // The generic listener helper also accepts '*'. An ss-config host
        // must instead be empty or a numeric literal, with IPv6 in brackets.
        ensure!(
            host.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "invalid ss-config host"
        );
        host
    };
    let addr = SocketAddr::new(address(Some(host), lan)?, port);
    Ok(Some(Config {
        addr,
        method,
        password: component(password)?,
        original_method,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(endpoint: &str, lan: bool) -> Result<SocketAddr> {
        Ok(parse(&format!("ss://aes-128-gcm:fixture@{endpoint}"), lan)?
            .unwrap()
            .addr)
    }

    #[test]
    fn empty_disables_and_wildcards_obey_lan_policy() {
        assert!(parse("", false).unwrap().is_none());
        for (endpoint, local, lan) in [
            (":8388", "127.0.0.1:8388", "0.0.0.0:8388"),
            ("0.0.0.0:8388", "127.0.0.1:8388", "0.0.0.0:8388"),
            ("[::]:8388", "[::1]:8388", "[::]:8388"),
            ("[::1]:8388", "[::1]:8388", "[::1]:8388"),
        ] {
            assert_eq!(listener(endpoint, false).unwrap().to_string(), local);
            assert_eq!(listener(endpoint, true).unwrap().to_string(), lan);
        }
        for endpoint in ["192.0.2.3:8388", "[2001:db8::1]:8388"] {
            assert!(listener(endpoint, false).is_err());
            assert_eq!(listener(endpoint, true).unwrap().to_string(), endpoint);
        }
    }

    #[test]
    fn credentials_decode_once_and_only_public_fields_are_exposed() {
        let c = parse(
            "ss://AES%2D256-gcm:p%40ss+%2F:%2520%20%E2%9C%93@[::1]:8388",
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(c.password, "p@ss+/:%20 ✓");
        assert_eq!(c.method, "aes-256-gcm");
        let public: serde_json::Value = serde_json::from_str(&c.redacted()).unwrap();
        assert_eq!(
            public,
            serde_json::json!({
                "Enable": true, "Udp": true,
                "Listen": "[::1]:8388", "Cipher": "AES-256-gcm"
            })
        );
        for (method, canonical) in [
            ("chacha20-ietf-poly1305", "chacha20-ietf-poly1305"),
            ("AEAD_CHACHA20_POLY1305", "chacha20-ietf-poly1305"),
            ("AEAD_AES_128_GCM", "aes-128-gcm"),
            ("AEAD_AES_256_GCM", "aes-256-gcm"),
        ] {
            let c = parse(&format!("ss://{method}:test@:65535"), false)
                .unwrap()
                .unwrap();
            assert_eq!(c.method, canonical);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&c.redacted()).unwrap()["Cipher"],
                method
            );
        }
    }

    #[test]
    fn reject_other_link_formats_and_options_without_echoing_secrets() {
        for uri in [
            " ",
            "http://aes-128-gcm:secret@:1",
            "ss://secret@127.0.0.1:80",
            "ss://aes-128-gcm:@:1",
            "ss://:secret@:1",
            "ss://none:secret@:1",
            "ss://chacha20-poly1305:secret@:1",
            "ss://unknown-secret:pwd@:1",
            "ss://aes-128-gcm:secret%@:1",
            "ss://aes-128-gcm:secret%0X@:1",
            "ss://aes-128-gcm:secret%FF@:1",
            "ss://aes-128-gcm:secret%00@:1",
            "ss://aes-128-gcm:secret%0A@:1",
            "ss://aes-128-gcm:secret@other@:1",
            "ss://aes-128-gcm:secret?x@:1",
            "ss://aes-128-gcm:secret#x@:1",
            "ss://aes-128-gcm:secret/path@:1",
        ] {
            let error = parse(uri, true).err().expect("invalid URI was accepted");
            assert!(!format!("{error:#}").contains("secret"));
        }
        for endpoint in [
            "localhost:80",
            "*:80",
            "127.1:80",
            "127.0.0.1",
            "::1:80",
            "[127.0.0.1]:80",
            "[::1%en0]:80",
            "[]:80",
            ":0",
            ":65536",
            ":+80",
            ":80 ",
            ":80/",
            ":80?plugin=obfs",
            ":80#tag",
            ":80,81",
            ":80/../",
        ] {
            assert!(listener(endpoint, true).is_err(), "{endpoint}");
        }
    }
}
